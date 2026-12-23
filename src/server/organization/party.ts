/**
 * Organization parties: an organization wallet's own party, created once its members approved the topology through a
 * Privy intent, at whatever times they sign in.
 */

import { parsePartyId } from "@fairmint/canton-protocol/party";
import { CantonPrivyError } from "../../core/errors.js";
import { deriveCantonPrivyStableId } from "../../core/privy-keys.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type {
  CantonPrivyOperationReceipt,
  CantonPrivyPreparedOperation,
} from "../../core/wire.js";
import {
  hasOnlyKeys,
  isRecord,
  validatePreparedOperation,
} from "../../internal/cip103.js";
import { sameKey } from "../../internal/issuer.js";
import { cantonPublicKeyFingerprint } from "../../internal/keys.js";
import { parseCantonPrivyPreparedOperation } from "../../internal/operation.js";
import { throwIfAborted, validateIdentifier } from "../../provider/seam.js";
import {
  ORGANIZATION_PARTY_MAX_TTL_MS,
  type CantonPrivyBackend,
} from "../backend/options.js";
import { validateRequiredString } from "../ledger-shared.js";
import { readManagedPartyHint } from "../managed/onboarding.js";
import { authorizeManagedIntent } from "../managed/seam.js";
import type {
  CantonPrivyServerWalletAuth,
  ManagedWalletConfig,
} from "../managed/types.js";
import {
  assertApproverUnsigned,
  bindApprovalCredential,
  serializeApproval,
} from "./approval.js";
import {
  callIntentAdapter,
  findReusableRawSignIntent,
  type IntentAdapterMethod,
  readIntent,
} from "./intent.js";
import { organizationPartyStatus } from "./status.js";
import { authenticateOrganizationTicket } from "./ticket.js";
import {
  authorizeIntentFor,
  type CantonPrivyOrganizationApproval,
  MIN_ORGANIZATION_TTL_MS,
  readApprover,
  rejectAuthenticated,
} from "./transaction.js";
import {
  openOrganizationWallet,
  type OrganizationContext,
  organizationContext,
} from "./wallet.js";

/**
 * What a party proposal leaves with the app, to store next to the proposal and pass back to
 * `server.organization(spec).approve()`, `server.organization(spec).status()` or
 * `server.organization(spec).reject()` from any instance. It holds no secret: the prepared topology is the
 * backend's signed binding token, and every field is checked again on every call, against the backend's secret, the
 * wallet and Privy's intent. The party is `ticket.prepared.partyId`.
 */
export interface CantonPrivyOrganizationPartyTicket {
  readonly version: 1;
  readonly kind: "party";
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Privy's raw-sign intent for the topology's multi-hash. */
  readonly intentId: string;
  /** The prepared party topology (purpose `external-party-topology`). */
  readonly prepared: CantonPrivyPreparedOperation;
}

/** Where an organization's party proposal stands. A rejected, expired or failed one is thrown instead. */
export type CantonPrivyOrganizationPartyStatus =
  | {
      readonly status: "pending";
      readonly ticket: CantonPrivyOrganizationPartyTicket;
      readonly partyId: string;
      /** Privy's status: `pending` (waiting for approvals) or `processing` (signing). */
      readonly intentStatus: "pending" | "processing";
      /** When the proposal (and Privy's intent) expire, in Unix milliseconds. */
      readonly expiresAtMs: number;
      /** Per quorum Privy asks, its threshold and the approvals it has so far. */
      readonly approvals: readonly {
        readonly threshold: number;
        readonly approved: number;
      }[];
      /** How many of the wallet's current members signed, counted canonically. */
      readonly signed: number;
      /** The current quorum's threshold. */
      readonly required: number;
    }
  | {
      readonly status: "allocated";
      readonly partyId: string;
      /** The party's key, base64 DER. */
      readonly publicKeyDer: string;
      /**
       * `created` or `already-existed`: this call allocated the party (the ledger's answer). `recovered`: this call
       * allocated nothing, and the participant has the party (a proposal found it already there, or a later call found
       * the proposal already allocated or closed and the party on the participant).
       */
      readonly outcome: "created" | "already-existed" | "recovered";
      /** The proposal's ticket; absent when a proposal found the party already there and proposed nothing. */
      readonly ticket?: CantonPrivyOrganizationPartyTicket;
      /** The backend's allocation receipt, when this call allocated the party. */
      readonly receipt?: CantonPrivyOperationReceipt;
    };

/** What every organization party call takes: the wallet (with `keyQuorum`), the backend, and the caller. */
export interface CantonPrivyOrganizationPartyOptions<TAuth> {
  /** A `server` wallet with `keyQuorum`, and an adapter with the intent methods. */
  readonly wallet: ManagedWalletConfig;
  readonly audience: string;
  /** A server with `parties` and `organization`. */
  readonly backend: CantonPrivyBackend<TAuth>;
  /**
   * The caller acting now (the proposer, the approving member or delegate, or the job that resumes), as the backend's
   * `policy.account`, `policy.party.allow` and `policy.organization.actor` see it. Never derive it from request
   * input.
   */
  readonly auth: CantonPrivyServerWalletAuth<TAuth>;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/** The options of `server.organization(spec).propose({ kind: "party" })`. */
export type ProposeCantonPrivyOrganizationPartyOptions<TAuth> =
  CantonPrivyOrganizationPartyOptions<TAuth> & {
    /** How long the members have to approve: the proposal's lifetime and the intent's expiry. */
    readonly ttlMs: number;
    /**
     * Required: the party ID's hint, the part before `::`, checked before any Privy, policy or ledger call. It is public
     * and permanent on the Canton ledger: use an app label (`"treasury"`), never personal data.
     */
    readonly partyHint: string;
    /** Defaults to a random ID. Give each proposal its own. */
    readonly requestId?: string;
  };

/**
 * Proposes the organization wallet's party for its members' approval over time: backend `findParty` first (a party the
 * participant already has is returned `allocated` with outcome `recovered`, and nothing is proposed), then backend
 * `prepareParty` as an organization's proposal (asking `policy.organization.actor` for `propose`, kind `party`, and
 * `policy.party.allow`) with a lifetime of `ttlMs`, the wallet's policy (a `party` intent), and a Privy raw-sign
 * intent for the topology's exact multi-hash. Members approve it in their own time
 * (`server.organization(spec).approve()`, or Privy's dashboard); the approval that meets the threshold also
 * allocates the party. Server only.
 *
 * Returns `pending` with the ticket to store. `ttlMs` is required, from 1 minute to the backend's
 * `organization.maxPartyTtlMs` (72 hours at most: Privy refused a 7-day intent expiry on DevNet), and is also the
 * intent's expiry. Canton sets no deadline on a party topology, so the bound is only how long the members may take. Nothing is signed or allocated yet.
 *
 * The wallet must exist: create it first with `server.organization(spec).createWallet()`. A missing one is
 * `MANAGED_WALLET_REQUIRES_RECOVERY`, and nothing is created.
 */
export async function proposeCantonPrivyOrganizationParty<TAuth>(
  options: ProposeCantonPrivyOrganizationPartyOptions<TAuth>,
): Promise<CantonPrivyOrganizationPartyStatus> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { ttlMs } = options;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_ORGANIZATION_TTL_MS ||
    ttlMs > ORGANIZATION_PARTY_MAX_TTL_MS
  ) {
    throw invalid(
      "ttlMs must be an integer from 1 minute to 72 hours (Privy's longest intent expiry).",
    );
  }
  // Before any Privy, policy or ledger call, as for a synchronous managed onboarding.
  const partyHint = readManagedPartyHint(options.partyHint);
  const requestId = validateIdentifier(
    options.requestId ?? globalThis.crypto.randomUUID(),
    "requestId",
  );
  const opened = await openOrganizationWallet(options, [
    "createRawSignIntent",
    "getIntent",
  ]);
  const org = organizationContext(
    opened,
    `${partyHint}::${cantonPublicKeyFingerprint(opened.publicKeyDer)}`,
    options.auth,
  );
  const { partyId, publicKeyDer } = org.account;
  // Recovery proposes nothing: no policy, no intent, no allocation.
  if (
    (await lookupOrganizationParty(org, partyHint, options.signal)) === "found"
  ) {
    return Object.freeze({
      status: "allocated",
      partyId,
      publicKeyDer,
      outcome: "recovered",
    });
  }
  const preparedRaw = await org.client.call(
    "prepareParty",
    org.account,
    { requestId, partyHint, organization: { ttlMs } },
    options.signal ? { signal: options.signal } : {},
  );
  throwIfAborted(options.signal, "raw-sign");
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = validatePreparedOperation(preparedRaw, {
      audience: org.audience,
      publicKeyDer,
      maxTtlMs: ttlMs,
      now: org.now,
      purpose: "external-party-topology",
      requestId,
      partyId,
      partyHint,
    });
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The backend returned a different party topology; nothing was allocated.",
      { cause },
    );
  }
  const { bindingToken: _bindingToken, ...shown } = prepared;
  // The wallet's policy judges the exact topology, as for a synchronous onboarding.
  await authorizeManagedIntent(
    org.spec,
    Object.freeze({
      kind: "party",
      partyId,
      partyHint,
      publicKeyDer,
      ...(prepared.hosting !== undefined ? { hosting: prepared.hosting } : {}),
      prepared: Object.freeze(shown),
    } as const),
    options.signal,
  );
  // A retry answers with the intent already open for this exact signature, under the current signers, when Privy
  // lists one (see findReusableRawSignIntent); otherwise a new intent, as before.
  const reused = await findReusableRawSignIntent(
    org.spec,
    {
      walletId: org.wallet.walletId,
      payloadHex: prepared.payloadHex,
      expiresAtMs: Date.parse(prepared.expiresAt),
      quorum: org.spec.keyQuorum,
      expiresAfterMs: org.now(),
    },
    options.signal,
  );
  const record =
    reused ??
    (await callIntentAdapter(
      () =>
        org.adapter.createRawSignIntent!.call(org.spec.privy, {
          walletId: org.wallet.walletId,
          payloadHex: prepared.payloadHex,
          expiresAtMs: Date.parse(prepared.expiresAt),
          idempotencyKey: deriveCantonPrivyStableId(
            "privy_raw_sign_party_intent",
            [
              org.wallet.walletId,
              prepared.operationId,
              prepared.requestId,
              org.spec.policyId,
              prepared.payloadHex,
              prepared.expiresAt,
            ],
          ),
          ...(options.signal ? { signal: options.signal } : {}),
        }),
      options.signal,
      "The Privy intent could not be created.",
    ));
  const ticket: CantonPrivyOrganizationPartyTicket = Object.freeze({
    version: 1,
    kind: "party",
    walletId: org.wallet.walletId,
    intentId: record.intentId,
    prepared,
  });
  return organizationPartyStatus(org, ticket, record, options.signal);
}

/** The options of `server.organization(spec).status()`. */
export type ResumeCantonPrivyOrganizationPartyOptions<TAuth> =
  CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
  };

/**
 * Reads the organization's party proposal from Privy and, once the quorum approved it and Privy signed it, allocates
 * the party: the signature is verified against the wallet's key over the exact topology multi-hash, then backend
 * `allocateParty` (asking `policy.organization.actor` for `execute`, kind `party`) allocates it, claiming the
 * proposal in the replay store so it is allocated at most once. Server only; any instance holding the backend's
 * secret can resume any ticket.
 *
 * Returns `pending` until then, or `allocated`. Throws `USER_REJECTED`, `SIGNING_REQUEST_EXPIRED`,
 * `PRIVY_POLICY_DENIED` or `PRIVY_SIGNING_FAILED` as a transaction's resume does: nothing was allocated by this
 * proposal, and it can no longer be, so the organization may propose again. A resume after the allocation never
 * allocates again: the proposal is already claimed, so it is `allocated` with outcome `recovered` when the backend's
 * `findParty` finds the party on the participant, and -32002 (outcome unknown) when the lookup fails or does not find
 * it.
 */
export async function resumeCantonPrivyOrganizationParty<TAuth>(
  options: ResumeCantonPrivyOrganizationPartyOptions<TAuth>,
): Promise<CantonPrivyOrganizationPartyStatus> {
  const { org, ticket: stored } = await openOrganizationParty(options, [
    "getIntent",
  ]);
  return recoverOrganizationParty(org, stored, options.signal, async () => {
    const { ticket } = await authenticateOrganizationTicket(
      org,
      stored,
      "inspect",
      options.signal,
      "party",
    );
    const record = await readIntent(org, ticket, options.signal);
    return organizationPartyStatus(org, ticket, record, options.signal);
  });
}

/** The options of `server.organization(spec).approve()`. */
export type ApproveCantonPrivyOrganizationPartyOptions<TAuth> =
  CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
    readonly approval: CantonPrivyOrganizationApproval;
  };

/**
 * One member's approval of a party proposal, then `server.organization(spec).status()`'s answer (so the
 * approval that meets the threshold also allocates the party). The backend's `policy.organization.actor` must allow
 * `approve` (kind `party`) for `auth` first, and returns the topology the ticket's binding token authenticates: the
 * ticket must hold exactly that operation (`SIGNER_PARTY_MISMATCH` otherwise), and the intent is read and checked
 * against it (wallet and exact multi-hash) before Privy is asked to count the approval. A signature approval Privy
 * counts as another member's than the one it named is refused as a transaction's is (`APPROVAL_ATTRIBUTION_MISMATCH`):
 * the operation held at the backend before relay, the intent rejected while pending, the proposal closed, and the
 * party never allocated through the SDK. Server only.
 */
export async function approveCantonPrivyOrganizationParty<TAuth>(
  options: ApproveCantonPrivyOrganizationPartyOptions<TAuth>,
): Promise<CantonPrivyOrganizationPartyStatus> {
  const { org, ticket: stored } = await openOrganizationParty(options, [
    "getIntent",
    "authorizeIntent",
  ]);
  const approver = readApprover(org, options.approval);
  await bindApprovalCredential(
    org.adapter,
    org.spec.privy,
    approver,
    options.signal,
  );
  return recoverOrganizationParty(org, stored, options.signal, async () => {
    const { ticket } = await authenticateOrganizationTicket(
      org,
      stored,
      "approve",
      options.signal,
      "party",
      approver.approver,
    );
    // Read first: the member approves exactly this wallet's intent for exactly the authenticated hash, never another.
    // One approval of the intent at a time in this process, so Privy's answer differs from this read by it alone.
    const record = await serializeApproval(ticket.intentId, async (retain) => {
      const current = await readIntent(org, ticket, options.signal);
      if (current.status !== "pending") return current;
      assertApproverUnsigned(current, approver.approver);
      return authorizeIntentFor(
        org,
        ticket,
        approver,
        current,
        "party",
        options.signal,
        retain,
      );
    });
    return organizationPartyStatus(org, ticket, record, options.signal);
  });
}

/** The options of `server.organization(spec).reject()`. */
export type RejectCantonPrivyOrganizationPartyOptions<TAuth> =
  CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
  };

/**
 * Rejects a party proposal at Privy, so it can never be signed, and closes it at the backend, so it can never be
 * allocated either. As a transaction's reject: -32002 when the intent was already signed or
 * the proposal was already closed or allocated (a dangling `pending` intent is still rejected at Privy first). The
 * backend's `policy.organization.actor` must allow `reject` (kind `party`) for `auth` first. Server only.
 */
export async function rejectCantonPrivyOrganizationParty<TAuth>(
  options: RejectCantonPrivyOrganizationPartyOptions<TAuth>,
): Promise<void> {
  const { org, ticket: stored } = await openOrganizationParty(options, [
    "getIntent",
    "rejectIntent",
  ]);
  const { ticket, claimed } = await authenticateOrganizationTicket(
    org,
    stored,
    "reject",
    options.signal,
    "party",
  );
  await rejectAuthenticated(org, ticket, claimed, options.signal, "party");
}

/** Opens the wallet and the party a stored party ticket names, and checks the ticket against them. */
export async function openOrganizationParty<TAuth>(
  options: CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
  },
  methods: readonly IntentAdapterMethod[],
): Promise<{
  readonly org: OrganizationContext;
  readonly ticket: CantonPrivyOrganizationPartyTicket;
}> {
  const value = options.ticket as unknown;
  const prepared =
    isRecord(value) && isRecord(value["prepared"])
      ? value["prepared"]
      : undefined;
  const org = organizationContext(
    await openOrganizationWallet(options, methods),
    prepared?.["partyId"],
    options.auth,
  );
  return { org, ticket: parseOrganizationPartyTicket(value, org) };
}

/**
 * A stored party ticket, checked again: its shape, the wallet, and that the prepared operation is this audience's, this
 * party's and key's topology within the longest party proposal lifetime. Its expiry is judged with the intent's
 * status, and its binding token by the backend.
 */
export function parseOrganizationPartyTicket(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationPartyTicket {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "version",
      "kind",
      "walletId",
      "intentId",
      "prepared",
    ]) ||
    value["version"] !== 1 ||
    value["kind"] !== "party"
  ) {
    throw invalid("The organization party ticket is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalid("The organization party ticket names another wallet.");
  }
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = parseCantonPrivyPreparedOperation(value["prepared"]);
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The organization party ticket's prepared topology is invalid.",
      { cause },
    );
  }
  const lifetime =
    Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt);
  if (
    prepared.audience !== org.audience ||
    prepared.purpose !== "external-party-topology" ||
    prepared.partyId !== org.account.partyId ||
    !sameKey(prepared.publicKeyDer, org.account.publicKeyDer) ||
    !Number.isFinite(lifetime) ||
    lifetime <= 0 ||
    lifetime > ORGANIZATION_PARTY_MAX_TTL_MS
  ) {
    throw invalid(
      "The organization party ticket's prepared topology is not this wallet's party.",
    );
  }
  return Object.freeze({
    version: 1,
    kind: "party",
    walletId: org.wallet.walletId,
    intentId,
    prepared,
  });
}

/**
 * The backend's exact lookup of the party (`findParty`, which every onboarding backend offers): `found` or `not-found`.
 * A refusal or failure is thrown, never read as either. A lookup creates nothing.
 */
async function lookupOrganizationParty(
  org: OrganizationContext,
  partyHint: string,
  signal: AbortSignal | undefined,
): Promise<"found" | "not-found"> {
  const found: unknown = await org.client.call(
    "findParty",
    org.account,
    { partyHint },
    signal ? { signal } : {},
  );
  if (
    !isRecord(found) ||
    found["partyId"] !== org.account.partyId ||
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
 * Runs a party call, and reads an outcome-unknown answer (-32002: the proposal was already allocated or closed, or its
 * allocation's answer was lost) against the participant: when the backend's `findParty` finds the party, the answer is
 * `allocated` with outcome `recovered` (this call allocated nothing). Otherwise, or after a cancellation, the -32002
 * stands. Every other answer stands as it is.
 */
async function recoverOrganizationParty(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationPartyTicket,
  signal: AbortSignal | undefined,
  run: () => Promise<CantonPrivyOrganizationPartyStatus>,
): Promise<CantonPrivyOrganizationPartyStatus> {
  try {
    return await run();
  } catch (error) {
    if (
      !(error instanceof CantonProviderError) ||
      error.code !== CODES.resourceUnavailable ||
      signal?.aborted
    ) {
      throw error;
    }
    const partyHint = parsePartyId(ticket.prepared.partyId)?.partyHint;
    if (partyHint === undefined) throw error;
    let found: "found" | "not-found";
    try {
      found = await lookupOrganizationParty(org, partyHint, signal);
    } catch {
      throw error;
    }
    if (found !== "found") throw error;
    return Object.freeze({
      status: "allocated",
      partyId: org.account.partyId,
      publicKeyDer: org.account.publicKeyDer,
      outcome: "recovered",
      ticket,
    });
  }
}
