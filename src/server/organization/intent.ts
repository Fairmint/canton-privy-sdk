/** Privy intents of an organization wallet: read, list and check against the proposal. */

import { CantonPrivyError } from "../../core/errors.js";
import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import { PRIVY_INTENT_EXPIRY_SKEW_MS } from "../../core/privy-limits.js";
import type { CantonPrivyPreparedOperation } from "../../core/wire.js";
import type { PrivyAuthorizationRequest } from "../../core/wire-organization.js";
import { MAX_MESSAGE_BYTES } from "../../internal/message-text.js";
import { readPrivyAuthorizationRequest } from "../../internal/organization-ticket.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { throwIfAborted } from "../../provider/seam.js";
import type {
  ManagedSpec,
  PrivyIntentApproval,
  PrivyKeyQuorumOwner,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyListedIntentType,
  PrivyRawSignIntentRecord,
} from "../managed/types.js";
import {
  canonicalP256Spki,
  MAX_QUORUM_MEMBERS,
  raceAbortSignal,
  wrapManagedError,
} from "../managed/wallet.js";
import { parseResourceChange, privyChangeRequest } from "../managed/change.js";
import type { OrganizationContext } from "./wallet.js";

/** The adapter's listing of one resource's intents, checked: each on that resource, at most 1,000. */
export async function listIntents(
  spec: ManagedSpec,
  query: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: PrivyListedIntentType;
  },
  signal: AbortSignal | undefined,
): Promise<readonly PrivyIntentRecord[]> {
  const raw = await callIntentAdapterRaw(
    () =>
      spec.privy.listIntents!.call(spec.privy, {
        ...query,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intents could not be listed.",
    "wallet",
  );
  if (!Array.isArray(raw) || raw.length > MAX_LISTED_INTENTS) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid intent listing.",
    );
  }
  const records = raw.map((entry: unknown) =>
    parseIntentRecord(entry, "wallet"),
  );
  if (
    records.some(
      (record) =>
        intentResourceId(record) !== query.resourceId ||
        (query.status !== undefined && record.status !== query.status),
    )
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy's intent listing names another resource or status.",
    );
  }
  return records;
}

/**
 * One page of the adapter's listing of one resource's intents (`listIntentPage`), checked: each on that resource and
 * of that status, at most {@link MAX_LISTED_INTENTS}, and a cursor that is one bounded line.
 */
export async function listIntentPage(
  spec: Pick<ManagedSpec, "privy">,
  query: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: PrivyListedIntentType;
    readonly cursor?: string;
  },
  signal: AbortSignal | undefined,
): Promise<{
  readonly intents: readonly PrivyIntentRecord[];
  readonly next?: string;
}> {
  const raw = await callIntentAdapterRaw(
    () =>
      spec.privy.listIntentPage!.call(spec.privy, {
        ...query,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intents could not be listed.",
    "wallet",
  );
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid intent listing.",
    );
  if (!isRecord(raw) || !hasOnlyKeys(raw, ["intents", "next"])) {
    throw invalid();
  }
  const listed = raw["intents"];
  const next = raw["next"];
  if (
    !Array.isArray(listed) ||
    listed.length > MAX_LISTED_INTENTS ||
    (next !== undefined &&
      (typeof next !== "string" ||
        next.length === 0 ||
        next.length > 1_024 ||
        /[\r\n]/u.test(next)))
  ) {
    throw invalid();
  }
  const intents = listed.map((entry: unknown) =>
    parseIntentRecord(entry, "wallet"),
  );
  if (
    intents.some(
      (record) =>
        intentResourceId(record) !== query.resourceId ||
        (query.status !== undefined && record.status !== query.status) ||
        (query.intentType !== undefined &&
          listedIntentType(record, query.intentType) !== query.intentType),
    )
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy's intent listing names another resource, status or type.",
    );
  }
  return Object.freeze({
    intents: Object.freeze(intents),
    ...(typeof next === "string" ? { next } : {}),
  });
}

/** The most pages of an organization wallet's pending raw-sign intents read when looking for one to reuse. */
const MAX_REUSE_PAGES = 5;

/**
 * A pending raw-sign intent already open for exactly this signature, to answer a retry with instead of a second intent
 * (Privy offers no idempotency key for intents, and approvals split between two intents count for neither). Read with
 * the adapter's `listIntentPage` (pending `RAW_SIGN` intents of the wallet, newest first, at most
 * {@link MAX_REUSE_PAGES} pages). An intent is reused only when all of these hold:
 *
 * - it is a raw-sign intent on `walletId`, still `pending`, over exactly `payloadHex`;
 * - its expiry is the requested one within {@link PRIVY_INTENT_EXPIRY_SKEW_MS} and still after `expiresAfterMs`
 *   (now, or later for a caller that needs time left to approve);
 * - it was opened under `quorum`: one of its approval entries has the quorum's threshold and exactly its members (user
 *   IDs canonical, keys as canonical SPKI), as Privy lists them from when the intent was opened. An entry that does not
 *   list its members never matches, and without a `quorum` nothing is reused.
 *
 * Of several, the one with the most approvals, then the newest. Undefined when none qualifies, when the adapter cannot
 * list, or when the listing fails or reads as invalid: the caller then opens a new intent, as it always did before this
 * lookup, so a listing outage costs a possible duplicate (harmless: both sign one operation, which executes at most
 * once) and never blocks a signature. Only a cancellation throws.
 */
export async function findReusableRawSignIntent(
  spec: Pick<ManagedSpec, "privy">,
  request: {
    readonly walletId: string;
    readonly payloadHex: string;
    readonly expiresAtMs: number;
    readonly quorum: PrivyKeyQuorumOwner | undefined;
    readonly expiresAfterMs: number;
  },
  signal: AbortSignal | undefined,
): Promise<PrivyRawSignIntentRecord | undefined> {
  const { quorum } = request;
  if (typeof spec.privy.listIntentPage !== "function" || quorum === undefined) {
    return undefined;
  }
  const hash = request.payloadHex.toLowerCase().replace(/^0x/u, "");
  const matches: PrivyRawSignIntentRecord[] = [];
  let cursor: string | undefined;
  for (let pages = 0; pages < MAX_REUSE_PAGES; pages += 1) {
    let page: Awaited<ReturnType<typeof listIntentPage>>;
    try {
      page = await listIntentPage(
        spec,
        {
          resourceId: request.walletId,
          status: "pending",
          intentType: "RAW_SIGN",
          ...(cursor !== undefined ? { cursor } : {}),
        },
        signal,
      );
    } catch {
      throwIfAborted(signal, "raw-sign");
      return undefined;
    }
    for (const record of page.intents) {
      if (
        record.intentType === "RAW_SIGN" &&
        record.walletId === request.walletId &&
        record.status === "pending" &&
        record.hashHex.toLowerCase().replace(/^0x/u, "") === hash &&
        Math.abs(record.expiresAtMs - request.expiresAtMs) <=
          PRIVY_INTENT_EXPIRY_SKEW_MS &&
        record.expiresAtMs > request.expiresAfterMs &&
        record.approvals.some((entry) => openedUnder(entry, quorum))
      ) {
        matches.push(record);
      }
    }
    if (page.next === undefined) break;
    cursor = page.next;
  }
  const approved = (record: PrivyRawSignIntentRecord) =>
    record.approvals.reduce((sum, entry) => sum + entry.approved, 0);
  return matches.sort(
    (a, b) => approved(b) - approved(a) || b.createdAtMs - a.createdAtMs,
  )[0];
}

/** Was this approval entry the quorum's: the same threshold and exactly its members (users canonical, keys as SPKI)? */
export function openedUnder(
  entry: PrivyIntentApproval,
  quorum: PrivyKeyQuorumOwner,
): boolean {
  if (
    entry.memberUserIds === undefined ||
    entry.memberAuthorizationPublicKeysDer === undefined ||
    entry.threshold !== quorum.threshold
  ) {
    return false;
  }
  const same = (left: readonly string[], right: readonly string[]) => {
    const a = new Set(left);
    const b = new Set(right);
    return a.size === b.size && [...a].every((item) => b.has(item));
  };
  const key = (value: string) => canonicalP256Spki(value) ?? value;
  return (
    same(
      entry.memberUserIds.map(canonicalPrivyUserId),
      quorum.userIds.map(canonicalPrivyUserId),
    ) &&
    same(
      entry.memberAuthorizationPublicKeysDer.map(key),
      quorum.authorizationPublicKeysDer.map(key),
    )
  );
}

/**
 * The request a member signs to approve `intentId` (the adapter's `intentAuthorizationRequest`), with the intent it was
 * built from, both checked: the request's shape (`readPrivyAuthorizationRequest`), its intent and timestamp the ones
 * asked for, and the intent's own ID. The caller checks the intent against the proposal.
 */
export async function requestIntentAuthorization(
  spec: ManagedSpec,
  intentId: string,
  timestamp: number,
  signal: AbortSignal | undefined,
): Promise<{
  readonly intent: PrivyIntentRecord;
  readonly request: PrivyAuthorizationRequest;
}> {
  const raw = await callIntentAdapterRaw(
    () =>
      spec.privy.intentAuthorizationRequest!.call(spec.privy, {
        intentId,
        timestamp,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent's approval request could not be built.",
    "raw-sign",
  );
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "The adapter returned an invalid approval request.",
    );
  if (!isRecord(raw) || !hasOnlyKeys(raw, ["intent", "request"])) {
    throw invalid();
  }
  const intent = parseIntentRecord(raw["intent"]);
  let request: PrivyAuthorizationRequest;
  try {
    request = readPrivyAuthorizationRequest(raw["request"]);
  } catch {
    throw invalid();
  }
  if (
    intent.intentId !== intentId ||
    request.intentId !== intentId ||
    request.input.timestamp !== timestamp
  ) {
    throw invalid();
  }
  return { intent, request };
}

export type IntentAdapterMethod =
  | "createRawSignIntent"
  | "createKeyQuorumUpdateIntent"
  | "createChangeIntent"
  | "getKeyQuorum"
  | "getPolicy"
  | "getIntent"
  | "authorizeIntent"
  | "rejectIntent"
  | "listIntents"
  | "listIntentPage"
  | "intentAuthorizationRequest";

export async function readIntent(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  signal: AbortSignal | undefined,
): Promise<PrivyRawSignIntentRecord> {
  const record = await callIntentAdapter(
    () =>
      org.adapter.getIntent!.call(org.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent could not be read.",
  );
  assertIntentMatches(record, org, ticket);
  return record;
}

/** Calls one intent method of the adapter: its answer parsed, or `PRIVY_UNAVAILABLE` with the cause. */
export async function callIntentAdapter(
  call: () => Promise<PrivyIntentRecord>,
  signal: AbortSignal | undefined,
  message: string,
  phase: "raw-sign" | "wallet" = "raw-sign",
): Promise<PrivyIntentRecord> {
  return parseIntentRecord(
    await callIntentAdapterRaw(call, signal, message, phase),
    phase,
  );
}

/**
 * Asks Privy to count one approval (`authorizeIntent`). Once the request may have left (the signal had not aborted
 * before it), the approval can have met the threshold and Privy can have signed, so no failure of it is `not-submitted`:
 * a lost answer, a cancellation mid-call or an answer that fails its checks is `unknown` (read the intent again with a
 * resume before proposing anything again).
 */
export async function authorizeAtPrivy<T>(
  signal: AbortSignal | undefined,
  phase: "raw-sign" | "wallet",
  call: () => Promise<T>,
): Promise<T> {
  throwIfAborted(signal, phase);
  try {
    return await call();
  } catch (error) {
    throw approvalOutcomeUnknown(error);
  }
}

/** `error` with outcome `unknown` when it said `not-submitted`; anything else unchanged. */
function approvalOutcomeUnknown(error: unknown): unknown {
  if (
    !(error instanceof CantonPrivyError) ||
    error.outcome !== "not-submitted"
  ) {
    return error;
  }
  return new CantonPrivyError(error.code, error.phase, error.message, {
    retryable: error.retryable,
    safeContext: error.safeContext,
    category: error.category,
    outcome: "unknown",
    ...(error.rpcCode !== undefined ? { rpcCode: error.rpcCode } : {}),
    ...(error.cantonErrorId !== undefined
      ? { cantonErrorId: error.cantonErrorId }
      : {}),
    ...(error.reason !== undefined ? { reason: error.reason } : {}),
    ...(error.retryAfterMs !== undefined
      ? { retryAfterMs: error.retryAfterMs }
      : {}),
    cause: error,
  });
}

/** Calls one intent method of the adapter: its raw answer, or `PRIVY_UNAVAILABLE` with the cause. */
export async function callIntentAdapterRaw(
  call: () => Promise<unknown>,
  signal: AbortSignal | undefined,
  message: string,
  phase: "raw-sign" | "wallet",
): Promise<unknown> {
  throwIfAborted(signal, phase);
  let raw: unknown;
  try {
    raw = await raceAbortSignal(call, signal, phase);
  } catch (cause) {
    throwIfAborted(signal, phase);
    throw wrapManagedError(cause, "PRIVY_UNAVAILABLE", phase, message, true);
  }
  throwIfAborted(signal, phase);
  return raw;
}

const INTENT_STATUSES: ReadonlySet<string> = new Set<PrivyIntentStatus>([
  "pending",
  "processing",
  "executed",
  "failed",
  "expired",
  "rejected",
  "dismissed",
]);

/** The most intents one listing may hold: more is refused rather than read in part. */
const MAX_LISTED_INTENTS = 1_000;

/**
 * An adapter's intent answer, checked: the fields every intent has, then the type's own (`RAW_SIGN`, `KEY_QUORUM`,
 * `CHANGE` or `OTHER`). `PRIVY_INVALID_RESPONSE` for anything else.
 */
export function parseIntentRecord(
  value: unknown,
  phase: "raw-sign" | "wallet" = "raw-sign",
): PrivyIntentRecord {
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      phase,
      "Privy returned an invalid intent.",
    );
  if (!isRecord(value)) throw invalid();
  const text = (field: unknown): string => {
    if (
      typeof field !== "string" ||
      !field.trim() ||
      field.length > 512 ||
      /[\r\n]/u.test(field)
    ) {
      throw invalid();
    }
    return field.trim();
  };
  const ids = (field: unknown): readonly string[] => {
    if (!Array.isArray(field) || field.length > 1_000) throw invalid();
    return Object.freeze(field.map(text));
  };
  const time = (field: unknown): number => {
    if (typeof field !== "number" || !Number.isFinite(field)) throw invalid();
    return field;
  };
  const status = value["status"];
  if (typeof status !== "string" || !INTENT_STATUSES.has(status)) {
    throw invalid();
  }
  const common = {
    intentId: text(value["intentId"]),
    status: status as PrivyIntentStatus,
    expiresAtMs: time(value["expiresAtMs"]),
    createdAtMs: time(value["createdAtMs"]),
  };
  // Who approved, per quorum: required for a raw-sign or key-quorum intent (the core counts it against the current
  // signers before it executes a signed intent), so an adapter that leaves it out is refused here, never read as
  // "nobody approved".
  const readApprovals = (): readonly PrivyIntentApproval[] => {
    const approvalsValue = value["approvals"];
    if (
      !Array.isArray(approvalsValue) ||
      approvalsValue.length > MAX_QUORUM_MEMBERS
    ) {
      throw invalid();
    }
    return Object.freeze(
      approvalsValue.map((entry: unknown): PrivyIntentApproval => {
        if (
          !isRecord(entry) ||
          !Number.isSafeInteger(entry["threshold"]) ||
          !Number.isSafeInteger(entry["approved"]) ||
          (entry["threshold"] as number) < 0 ||
          (entry["approved"] as number) < 0
        ) {
          throw invalid();
        }
        const keyQuorumId = entry["keyQuorumId"];
        const memberUserIds = entry["memberUserIds"];
        const memberKeys = entry["memberAuthorizationPublicKeysDer"];
        // Both or neither: one without the other cannot tell which signers the intent was opened under.
        if ((memberUserIds === undefined) !== (memberKeys === undefined)) {
          throw invalid();
        }
        return Object.freeze({
          threshold: entry["threshold"] as number,
          approved: entry["approved"] as number,
          ...(keyQuorumId !== undefined
            ? { keyQuorumId: text(keyQuorumId) }
            : {}),
          signedUserIds: ids(entry["signedUserIds"]),
          signedAuthorizationPublicKeysDer: ids(
            entry["signedAuthorizationPublicKeysDer"],
          ),
          ...(memberUserIds !== undefined
            ? {
                memberUserIds: ids(memberUserIds),
                memberAuthorizationPublicKeysDer: ids(memberKeys),
              }
            : {}),
        });
      }),
    );
  };
  // A raw-sign payload is a hash or a message's bytes (up to MAX_MESSAGE_BYTES), hex.
  const rawSignPayload = (field: unknown): string => {
    if (
      typeof field !== "string" ||
      field.length > 2 + 2 * MAX_MESSAGE_BYTES ||
      !/^(?:0x)?(?:[0-9a-fA-F]{2})+$/u.test(field)
    ) {
      throw invalid();
    }
    return field;
  };
  switch (value["intentType"]) {
    case "RAW_SIGN": {
      const signatureHex = value["signatureHex"];
      if (signatureHex !== undefined && typeof signatureHex !== "string") {
        throw invalid();
      }
      const actionStatusCode = value["actionStatusCode"];
      if (
        actionStatusCode !== undefined &&
        (typeof actionStatusCode !== "number" ||
          !Number.isSafeInteger(actionStatusCode))
      ) {
        throw invalid();
      }
      return Object.freeze({
        ...common,
        intentType: "RAW_SIGN",
        walletId: text(value["walletId"]),
        hashHex: rawSignPayload(value["hashHex"]),
        ...(signatureHex !== undefined ? { signatureHex } : {}),
        ...(actionStatusCode !== undefined ? { actionStatusCode } : {}),
        approvals: readApprovals(),
      });
    }
    case "KEY_QUORUM": {
      const update = value["update"];
      if (
        !isRecord(update) ||
        !hasOnlyKeys(update, [
          "threshold",
          "userIds",
          "authorizationPublicKeysDer",
          "nestedKeyQuorumIds",
          "displayName",
        ])
      ) {
        throw invalid();
      }
      const threshold = update["threshold"];
      if (
        threshold !== undefined &&
        (typeof threshold !== "number" || !Number.isSafeInteger(threshold))
      ) {
        throw invalid();
      }
      const displayName = update["displayName"];
      if (displayName !== undefined && typeof displayName !== "string") {
        throw invalid();
      }
      const actionStatusCode = value["actionStatusCode"];
      if (
        actionStatusCode !== undefined &&
        (typeof actionStatusCode !== "number" ||
          !Number.isSafeInteger(actionStatusCode))
      ) {
        throw invalid();
      }
      const executedAtMs = value["executedAtMs"];
      const optional = (key: string) =>
        update[key] === undefined ? {} : { [key]: ids(update[key]) };
      return Object.freeze({
        ...common,
        intentType: "KEY_QUORUM",
        keyQuorumId: text(value["keyQuorumId"]),
        update: Object.freeze({
          ...(threshold !== undefined ? { threshold } : {}),
          ...optional("userIds"),
          ...optional("authorizationPublicKeysDer"),
          ...optional("nestedKeyQuorumIds"),
          ...(displayName !== undefined ? { displayName } : {}),
        }),
        ...(actionStatusCode !== undefined ? { actionStatusCode } : {}),
        ...(executedAtMs !== undefined
          ? { executedAtMs: time(executedAtMs) }
          : {}),
        approvals: readApprovals(),
      });
    }
    case "CHANGE": {
      const privyIntentType = value["privyIntentType"];
      const change = parseResourceChange(value["change"]);
      const actionStatusCode = value["actionStatusCode"];
      const executedAtMs = value["executedAtMs"];
      if (
        (privyIntentType !== "WALLET" &&
          privyIntentType !== "POLICY" &&
          privyIntentType !== "RULE") ||
        change === undefined ||
        privyChangeRequest(change).privyIntentType !== privyIntentType ||
        (actionStatusCode !== undefined &&
          (typeof actionStatusCode !== "number" ||
            !Number.isSafeInteger(actionStatusCode)))
      ) {
        throw invalid();
      }
      return Object.freeze({
        ...common,
        intentType: "CHANGE",
        privyIntentType,
        resourceId: text(value["resourceId"]),
        change,
        ...(actionStatusCode !== undefined ? { actionStatusCode } : {}),
        ...(executedAtMs !== undefined
          ? { executedAtMs: time(executedAtMs) }
          : {}),
        approvals: readApprovals(),
      });
    }
    case "OTHER":
      return Object.freeze({
        ...common,
        intentType: "OTHER",
        privyIntentType: text(value["privyIntentType"]),
        resourceId: text(value["resourceId"]),
      });
    default:
      throw invalid();
  }
}

/**
 * A listed record's type, as the query names types: a raw sign or key quorum listing holds only records of that type;
 * a wallet, policy or rule listing holds changes and other intents of that Privy type (`privyIntentType`).
 */
function listedIntentType(
  record: PrivyIntentRecord,
  queried: PrivyListedIntentType,
): string {
  if (queried === "RAW_SIGN" || queried === "KEY_QUORUM") {
    return record.intentType;
  }
  return record.intentType === "CHANGE" || record.intentType === "OTHER"
    ? record.privyIntentType
    : record.intentType;
}

/**
 * The resource whose intents list this one: the wallet, the key quorum, a change's wallet or policy (a rule change is
 * listed among its policy's intents, as Privy lists it), or whatever Privy names. A change whose `resourceId` is neither
 * that resource nor, for a rule update or delete, the rule names no resource (undefined), and never matches a listing.
 */
function intentResourceId(record: PrivyIntentRecord): string | undefined {
  switch (record.intentType) {
    case "RAW_SIGN":
      return record.walletId;
    case "KEY_QUORUM":
      return record.keyQuorumId;
    case "CHANGE": {
      const { change } = record;
      const resource =
        change.type === "wallet.owner" ||
        change.type === "wallet.additionalSigners"
          ? change.walletId
          : change.policyId;
      return record.resourceId === resource ||
        ((change.type === "rule.update" || change.type === "rule.delete") &&
          record.resourceId === change.ruleId)
        ? resource
        : undefined;
    }
    case "OTHER":
      return record.resourceId;
  }
}

/** Privy's approvals as a status shows them: per quorum, its threshold and how many approved. */
export function approvalCounts(
  approvals: readonly PrivyIntentApproval[],
): readonly { readonly threshold: number; readonly approved: number }[] {
  return Object.freeze(
    approvals.map(({ threshold, approved }) =>
      Object.freeze({ threshold, approved }),
    ),
  );
}

/**
 * The intent must be the ticket's: the same ID, a raw-sign intent on this wallet, over exactly the prepared hash. A
 * mismatch is refused before anything is approved, rejected or executed.
 */
export function assertIntentMatches(
  record: PrivyIntentRecord,
  org: OrganizationContext,
  ticket: {
    readonly intentId?: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
): asserts record is PrivyRawSignIntentRecord {
  const mismatch = () =>
    new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "raw-sign",
      "The Privy intent is not this wallet's signature of the prepared operation.",
      { safeContext: { operationId: ticket.prepared.operationId } },
    );
  if (record.intentType !== "RAW_SIGN") throw mismatch();
  const hash = record.hashHex.toLowerCase().replace(/^0x/u, "");
  if (
    (ticket.intentId !== undefined && record.intentId !== ticket.intentId) ||
    record.walletId !== org.wallet.walletId ||
    hash !== ticket.prepared.payloadHex.toLowerCase()
  ) {
    throw mismatch();
  }
}
