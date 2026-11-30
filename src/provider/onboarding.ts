/** Party discovery, lookup and onboarding, shared by both wallet kinds. */

import { readPartyNamespace } from "@fairmint/canton-protocol/party";
import type { CantonPrivyCip103Account } from "../core/cip103-types.js";
import { hexToBytes } from "../core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorPhase,
} from "../core/errors.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import {
  type CantonPrivyPartyDiscovery,
  type CantonPrivyPartyResult,
  deriveCantonPrivyPartyId,
  suggestCantonPrivyPartyHint,
} from "../core/party.js";
import { deriveCantonPrivyStableId } from "../core/privy-keys.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import type {
  CantonPrivyCip103Client,
  CantonPrivyKnownParty,
  CantonPrivyPartyList,
} from "../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
  validatePreparedOperation,
} from "../internal/cip103.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../internal/keys.js";
import { CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS } from "../internal/lifetime.js";
import { parseCantonPrivyOperationReceipt } from "../internal/operation.js";
import type { Cip103SigningSeam } from "./core.js";
import {
  abortedBeforeDispatch,
  linkAbortSignal,
  signVerified,
  throwIfAborted,
  validateClient,
  validateIdentifier,
  validateRequestTtl,
  withoutBindingToken,
} from "./seam.js";

/** How many suggested hints (`base`, `base-2`, ...) one `listParties` call asks the backend to look up exactly. */
const SUGGESTED_HINT_LOOKUPS = 4;

/** How many such batches discovery asks for, at most, before it gives up confirming a free hint (16 hints). */
const MAX_SUGGESTION_BATCHES = 4;

/**
 * `partyHint` as onboarding accepts it: trimmed, bounded, without `::`, and a hint canton-protocol's
 * `buildExternalPartyId` accepts (Daml-LF Party characters, no trailing `:`, at most 185 characters).
 */
function validatePartyHint(value: unknown, publicKeyBase64: string): string {
  const partyHint = validateIdentifier(value, "partyHint");
  if (partyHint.includes("::")) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint must not contain the Canton party separator (::).",
    );
  }
  // The same checks, messages and 185-character limit as deriveCantonPrivyPartyId (canton-protocol's buildExternalPartyId).
  deriveCantonPrivyPartyId(publicKeyBase64, partyHint);
  return partyHint;
}

/**
 * The key's parties, from the backend's `listParties`, checked: each is in the key's namespace and its hint is the part
 * before `::`, and the answer carries nothing else. Any failure (-32601, 4100 and 4200 included) is thrown, marked not
 * submitted (a listing submits nothing).
 */
async function readPartyList(
  client: CantonPrivyCip103Client,
  publicKeyBase64: string,
  hints: readonly [string, ...string[]],
  signal: AbortSignal | undefined,
): Promise<CantonPrivyPartyList> {
  const fingerprint = cantonPublicKeyFingerprint(publicKeyBase64);
  // Any party ID in the key's namespace names the account; only its key counts. The first requested hint is a valid
  // suggestion, so its party ID always is.
  const account: CantonPrivyCip103Account = Object.freeze({
    partyId: `${hints[0]}::${fingerprint}`,
    publicKeyBase64,
  });
  let listed: unknown;
  try {
    listed = await client.call(
      "listParties",
      account,
      { hints: [...hints] },
      signal ? { signal } : {},
    );
  } catch (error) {
    if (error instanceof CantonPrivyCip103Error) {
      if (error.data?.["submitted"] === false) throw error;
      throw new CantonPrivyCip103Error(error.code, error.message, {
        ...error.data,
        submitted: false,
      });
    }
    throw error;
  }
  const invalid = () =>
    new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend's party list is invalid.",
    );
  if (
    !isRecord(listed) ||
    !hasOnlyKeys(listed, ["parties", "complete"]) ||
    !Array.isArray(listed["parties"]) ||
    typeof listed["complete"] !== "boolean"
  ) {
    throw invalid();
  }
  const parties: CantonPrivyKnownParty[] = [];
  const seen = new Set<string>();
  for (const entry of listed["parties"] as unknown[]) {
    if (
      !isRecord(entry) ||
      !isBoundedIdentifier(entry["partyId"]) ||
      typeof entry["partyHint"] !== "string" ||
      typeof entry["hostedHere"] !== "boolean" ||
      readPartyNamespace(entry["partyId"]) !== fingerprint ||
      entry["partyId"] !== `${entry["partyHint"]}::${fingerprint}`
    ) {
      throw invalid();
    }
    if (seen.has(entry["partyId"])) continue;
    seen.add(entry["partyId"]);
    parties.push(
      Object.freeze({
        partyId: entry["partyId"],
        partyHint: entry["partyHint"],
        hostedHere: entry["hostedHere"],
      }),
    );
  }
  return Object.freeze({
    parties: Object.freeze(parties),
    complete: listed["complete"],
  });
}

/**
 * What discovery found: the checked list and a hint confirmed free, or undefined when none could be confirmed (every
 * suggestion asked was taken).
 */
interface PartyDiscovery {
  readonly list: CantonPrivyPartyList;
  readonly suggestedHint: string | undefined;
}

/**
 * Reads the key's parties and a short hint confirmed free among them. Each `listParties` call asks the backend to look up
 * the next {@link SUGGESTED_HINT_LOOKUPS} suggestions (`base`, `base-2`, ...) exactly, so when the participant's list is
 * incomplete the suggestion is still one the backend checked: while every hint asked so far is taken, the next batch is
 * asked, up to {@link MAX_SUGGESTION_BATCHES}. With none confirmed free after that, `suggestedHint` is undefined and the
 * parties found so far are still returned (onboarding may recover one; listing throws `STATE_CONFLICT`). Any listing
 * failure is thrown. Read-only: the backend's `findParty` op, which may record a party, is never called here.
 */
async function discoverParties(
  client: CantonPrivyCip103Client,
  publicKeyBase64: string,
  hintBase: string | undefined,
  signal: AbortSignal | undefined,
): Promise<PartyDiscovery> {
  const baseOptions = hintBase !== undefined ? { base: hintBase } : {};
  const base = suggestCantonPrivyPartyHint(baseOptions);
  const found = new Map<string, CantonPrivyKnownParty>();
  const asked = new Set<string>();
  const sorted = () =>
    [...found.values()].sort((a, b) =>
      a.partyHint < b.partyHint ? -1 : a.partyHint > b.partyHint ? 1 : 0,
    );
  for (let batch = 0; batch < MAX_SUGGESTION_BATCHES; batch += 1) {
    const hintAt = (ordinal: number) =>
      ordinal === 1 ? base : `${base}-${ordinal}`;
    const first = batch * SUGGESTED_HINT_LOOKUPS + 1;
    const hints: readonly [string, ...string[]] = [
      hintAt(first),
      ...Array.from({ length: SUGGESTED_HINT_LOOKUPS - 1 }, (_, index) =>
        hintAt(first + index + 1),
      ),
    ];
    const list = await readPartyList(client, publicKeyBase64, hints, signal);
    for (const party of list.parties) found.set(party.partyId, party);
    for (const hint of hints) asked.add(hint);
    const parties = sorted();
    const suggestedHint = suggestCantonPrivyPartyHint({
      ...baseOptions,
      taken: parties.map((party) => party.partyHint),
    });
    if (list.complete || asked.has(suggestedHint)) {
      return Object.freeze({
        list: Object.freeze({
          parties: Object.freeze(parties),
          complete: list.complete,
        }),
        suggestedHint,
      });
    }
  }
  // Every suggestion asked was taken: keep what was found, confirm no hint.
  return Object.freeze({
    list: Object.freeze({
      parties: Object.freeze(sorted()),
      complete: false,
    }),
    suggestedHint: undefined,
  });
}

/**
 * Every party the key controls on this participant, and a short hint for another one that the backend confirmed free:
 * the shared core of `listCantonPrivyParties`. Read-only: nothing is approved, signed, submitted or recorded (the
 * backend's `findParty` op is never called). A listing failure is thrown, not submitted.
 */
export async function listPartiesCore(options: {
  readonly client: CantonPrivyCip103Client;
  readonly publicKeyBase64: string;
  readonly hintBase?: string;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyDiscovery> {
  throwIfAborted(options.signal, "transport");
  const client = validateClient(options.client);
  const publicKeyBase64 = canonicalCantonPublicKey(options.publicKeyBase64);
  if (options.hintBase !== undefined && typeof options.hintBase !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "hintBase must be a string.",
    );
  }
  const { list, suggestedHint } = await discoverParties(
    client,
    publicKeyBase64,
    options.hintBase,
    options.signal,
  );
  throwIfAborted(options.signal, "transport");
  if (suggestedHint === undefined) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "No free party hint could be confirmed for this key: pass partyHint.",
    );
  }
  return Object.freeze({
    parties: list.parties,
    complete: list.complete,
    suggestedHint,
  });
}

/**
 * What a lookup-only `findParty` answered: `found` (this participant has the party) or `not-found` (the backend answered
 * that it does not).
 */
export type CantonPrivyPartyLookup =
  | { readonly status: "found"; readonly partyId: string }
  | { readonly status: "not-found" };

/**
 * Looks up the exact party `partyHint::fingerprint` with the backend's `findParty`, and only that: the lookup-only half
 * of onboarding, for a recovery or a choice that must never approve, sign, prepare or allocate. Only a positive answer
 * is `not-found`; any lookup failure (-32601 included) is thrown, not submitted.
 */
export async function lookUpPartyCore(options: {
  readonly client: CantonPrivyCip103Client;
  readonly publicKeyBase64: string;
  readonly partyHint: string;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyLookup> {
  throwIfAborted(options.signal, "transport");
  const client = validateClient(options.client);
  const publicKeyBase64 = canonicalCantonPublicKey(options.publicKeyBase64);
  const partyHint = validatePartyHint(options.partyHint, publicKeyBase64);
  const partyId = `${partyHint}::${cantonPublicKeyFingerprint(publicKeyBase64)}`;
  const account: CantonPrivyCip103Account = Object.freeze({
    partyId,
    publicKeyBase64,
  });
  let answer: PartyLookupAnswer;
  try {
    answer = await findExistingParty(
      client,
      account,
      partyHint,
      options.signal,
    );
  } catch (error) {
    throwIfAborted(options.signal, "transport");
    throw error;
  }
  throwIfAborted(options.signal, "transport");
  if (answer === "found") return Object.freeze({ status: "found", partyId });
  return Object.freeze({ status: answer });
}

/** {@link lookUpPartyCore} as a party ID, or null when the backend answered not found. */
export async function findPartyCore(options: {
  readonly client: CantonPrivyCip103Client;
  readonly publicKeyBase64: string;
  readonly partyHint: string;
  readonly signal?: AbortSignal;
}): Promise<string | null> {
  const found = await lookUpPartyCore(options);
  return found.status === "found" ? found.partyId : null;
}

/**
 * Creates or recovers the party whose key is the seam's wallet.
 *
 * Which party: `partyHint` when given. Otherwise the backend's `listParties` is read first: a party this participant
 * hosts is recovered (the first by hint), and with none a new party is created under a short suggested hint
 * (`hintBase`, else `wallet`, made unique) when the list is complete. An incomplete list with no hosted party is read
 * once more; still incomplete with none hosted, onboarding rejects with `STATE_CONFLICT` (retryable) before anything is
 * prepared, approved or signed: list the parties and pass `partyHint`.
 *
 * Then backend `findParty` looks up the exact party `partyHint::fingerprint`: when it exists, it is returned as
 * `recovered` and nothing is approved, signed or submitted. Otherwise: backend `prepareParty`, check the prepared
 * topology, `authorize`, recheck, `sign`, recheck and verify, backend `allocateParty`. A lookup failure (-32601
 * included) is thrown, never followed by a creation.
 * Topology signing is outside CIP-0103; this is the one call that is not a provider method.
 */
export async function runOnboardingCore<TContext>(options: {
  readonly seam: Cip103SigningSeam<TContext>;
  readonly audience: string;
  readonly client: CantonPrivyCip103Client;
  /** Defaults to a stable ID of the audience and party, so a retry shares it. */
  readonly requestId?: string;
  /** Defaults to an existing hosted party of the key, else a short suggested hint (see above). */
  readonly partyHint?: string;
  /** The base of the suggested hint when `partyHint` is left out, for example the account's name. */
  readonly hintBase?: string;
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyResult> {
  const { seam } = options;
  const abortPhase: CantonPrivyErrorPhase =
    seam.kind === "privy-managed" ? "raw-sign" : "browser-sign";
  throwIfAborted(options.signal, abortPhase);
  const audience = validateIdentifier(options.audience, "audience");
  const client = validateClient(options.client);
  const publicKeyBase64 = canonicalCantonPublicKey(seam.publicKeyBase64);
  const givenHint =
    options.partyHint === undefined
      ? undefined
      : validatePartyHint(options.partyHint, publicKeyBase64);
  if (options.hintBase !== undefined && typeof options.hintBase !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "hintBase must be a string.",
    );
  }
  if (options.requestId !== undefined) {
    validateIdentifier(options.requestId, "requestId");
  }
  const maxPreparedTtlMs = validateRequestTtl(
    options.maxPreparedTtlMs ?? CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
  );
  const now = options.now ?? Date.now;
  const controller = new AbortController();
  const cleanup = linkAbortSignal(options.signal, controller);
  const signal = controller.signal;
  try {
    let partyHint: string;
    if (givenHint !== undefined) {
      partyHint = givenHint;
    } else {
      const discover = async (): Promise<PartyDiscovery> => {
        let discovery: PartyDiscovery;
        try {
          discovery = await discoverParties(
            client,
            publicKeyBase64,
            options.hintBase,
            signal,
          );
        } catch (error) {
          throwIfAborted(signal, abortPhase);
          throw error;
        }
        throwIfAborted(signal, abortPhase);
        return discovery;
      };
      // An incomplete list that shows no hosted party is scanned once more before onboarding gives up.
      const chosen =
        chooseDefaultHint(await discover()) ??
        chooseDefaultHint(await discover());
      if (chosen === undefined) {
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "This participant's party list is incomplete and shows no party of this key: list the parties (listCantonPrivyParties) and pass partyHint.",
          { retryable: true },
        );
      }
      partyHint = chosen;
    }
    const partyId = `${partyHint}::${cantonPublicKeyFingerprint(publicKeyBase64)}`;
    const requestId = validateIdentifier(
      options.requestId ??
        deriveCantonPrivyStableId("party", [audience, partyId]),
      "requestId",
    );
    const account: CantonPrivyCip103Account = Object.freeze({
      partyId,
      publicKeyBase64,
    });
    let exists: boolean;
    try {
      exists =
        (await findExistingParty(client, account, partyHint, signal)) ===
        "found";
    } catch (error) {
      // A cancelled lookup that rejects is a cancellation, not a backend failure.
      throwIfAborted(signal, abortPhase);
      throw error;
    }
    // A cancellation during the lookup wins over its answer, as it does on the missing-party path.
    throwIfAborted(signal, abortPhase);
    if (exists) {
      // Recovery signs nothing: no approval, no signature, no submission.
      return Object.freeze({
        walletKind: seam.kind,
        partyId,
        publicKeyBase64,
        outcome: "recovered",
        recovered: true,
      });
    }
    const expected = {
      audience,
      publicKeyBase64,
      maxTtlMs: maxPreparedTtlMs,
      now,
      purpose: "external-party-topology",
      requestId,
      partyId,
      partyHint,
    } as const;
    const prepared = validatePreparedOperation(
      await client.call(
        "prepareParty",
        account,
        { requestId, partyHint },
        {
          signal,
        },
      ),
      expected,
    );
    throwIfAborted(signal, abortPhase);
    const recheck = () => {
      validatePreparedOperation(prepared, expected);
    };
    const intent: CantonPrivySigningIntent = Object.freeze({
      kind: "party",
      partyId,
      partyHint,
      publicKeyBase64,
      prepared: withoutBindingToken(prepared),
    });
    const context = await seam.authorize(intent, { signal });
    throwIfAborted(signal, abortPhase);
    recheck();
    const signatureBase64 = await signVerified(seam, {
      bytes: hexToBytes(prepared.payloadHex),
      intent,
      context,
      expiresAtMs: Date.parse(prepared.expiresAt),
      signal,
      recheck,
      abortPhase,
    });
    let allocated: unknown;
    try {
      allocated = await client.call(
        "allocateParty",
        account,
        {
          operationId: prepared.operationId,
          requestId: prepared.requestId,
          bindingToken: prepared.bindingToken,
          publicKeyBase64,
          signatureBase64,
        },
        { signal },
      );
    } catch (error) {
      throw allocationFailure(error, partyId);
    }
    const receipt = parseCantonPrivyOperationReceipt(allocated);
    if (
      receipt.operationId !== prepared.operationId ||
      receipt.requestId !== prepared.requestId ||
      receipt.partyId !== prepared.partyId
    ) {
      throw new CantonPrivyError(
        "TRANSPORT_INVALID_RESPONSE",
        "transport",
        "The party receipt does not match the signed request.",
      );
    }
    return Object.freeze({
      walletKind: seam.kind,
      partyId,
      publicKeyBase64,
      outcome: receipt.outcome,
      recovered: false,
      receipt,
    });
  } finally {
    cleanup();
  }
}

/**
 * The hint onboarding uses when the app gave none: the first hosted party of the key by hint (so the pick is
 * deterministic); else, when the list is complete, the short new hint discovery confirmed free. Undefined when the list
 * is incomplete and shows no hosted party: another one may exist beyond it, so onboarding never creates a party then
 * (it scans again, then refuses with `STATE_CONFLICT`). Apps that let the user choose among several parties call
 * `listCantonPrivyParties` first and pass `partyHint`.
 */
function chooseDefaultHint(discovery: PartyDiscovery): string | undefined {
  const { list, suggestedHint } = discovery;
  const hosted = list.parties.find((party) => party.hostedHere);
  if (hosted !== undefined) return hosted.partyHint;
  if (!list.complete) return undefined;
  if (suggestedHint === undefined) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "No free party hint could be confirmed for this key: pass partyHint.",
    );
  }
  return suggestedHint;
}

type PartyLookupAnswer = "found" | "not-found";

/**
 * Whether the backend found the exact party. Any failure (-32601 included) is thrown, marked not submitted (a lookup
 * submits nothing), so a failed lookup never leads to a creation.
 */
async function findExistingParty(
  client: CantonPrivyCip103Client,
  account: CantonPrivyCip103Account,
  partyHint: string,
  signal: AbortSignal | undefined,
): Promise<PartyLookupAnswer> {
  let found: unknown;
  try {
    found = await client.call(
      "findParty",
      account,
      { partyHint },
      signal ? { signal } : {},
    );
  } catch (error) {
    if (error instanceof CantonPrivyCip103Error) {
      if (error.data?.["submitted"] === false) throw error;
      throw new CantonPrivyCip103Error(error.code, error.message, {
        ...error.data,
        submitted: false,
      });
    }
    throw error;
  }
  if (
    !isRecord(found) ||
    found["partyId"] !== account.partyId ||
    typeof found["exists"] !== "boolean"
  ) {
    throw new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend's party lookup does not match the party.",
    );
  }
  return found["exists"] ? "found" : "not-found";
}

/**
 * A failed `allocateParty`, as the caller should read it. It stays as it is when nothing was sent (the SDK's client
 * found the abort before dispatch) or the backend refused it before the ledger (`submitted: false`, not -32002).
 * Anything else (a cancellation or transport failure after dispatch, a timeout, -32002) may have allocated the party,
 * so it is -32002 outcome unknown: onboarding the same wallet again reports `already-existed` if it was allocated.
 */
function allocationFailure(error: unknown, partyId: string): unknown {
  if (abortedBeforeDispatch.has(error as object)) return error;
  if (
    error instanceof CantonPrivyCip103Error &&
    error.code !== CODES.resourceUnavailable &&
    error.data?.["submitted"] === false
  ) {
    return error;
  }
  return new CantonPrivyCip103Error(
    CODES.resourceUnavailable,
    "The party allocation's outcome is unknown: it may have been allocated. Onboard the same wallet again; it reports already-existed if so.",
    {
      partyId,
      ...(error instanceof CantonPrivyCip103Error
        ? { backendCode: error.code }
        : error instanceof CantonPrivyError
          ? { backendCode: error.code }
          : {}),
    },
  );
}
