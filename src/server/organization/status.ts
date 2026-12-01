/** An organization proposal's status from its Privy intent, and closing it. */

import { bytesToBase64 } from "../../core/encoding.js";
import { CantonPrivyError } from "../../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type {
  CantonPrivyOperationReceipt,
  CantonPrivyPreparedOperation,
} from "../../core/wire.js";
import { isRecord } from "../../internal/cip103.js";
import { parseCantonPrivyOperationReceipt } from "../../internal/operation.js";
import {
  throwIfAborted,
  wasAbortedBeforeDispatch,
} from "../../provider/seam.js";
import { verifyHashSignature } from "../../internal/signature.js";
import type { CantonPrivyOrganizationOperationKind } from "../../core/policy-types.js";
import { signatureHexToBytes } from "../managed/seam.js";
import type {
  PrivyIntentRecord,
  PrivyRawSignIntentRecord,
} from "../managed/types.js";
import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import { canonicalP256Spki } from "../managed/wallet.js";
import { approvalAttributionMismatch } from "./approval.js";
import {
  approvalCounts,
  assertIntentMatches,
  callIntentAdapter,
} from "./intent.js";
import type {
  CantonPrivyOrganizationPartyStatus,
  CantonPrivyOrganizationPartyTicket,
} from "./party.js";
import type { CantonPrivyOrganizationTransactionTicket } from "./ticket.js";
import type { OrganizationContext } from "./wallet.js";

/**
 * The errors that end a proposal for good (the intent ended unsigned or was superseded, and the backend closed the
 * operation; or the ledger rejected the transaction). The facade's `status` returns them as its terminal states
 * instead of throwing them; every other error is thrown.
 */
const TERMINAL = new WeakSet<object>();

/** A proposal's final refusal, marked {@link terminal}. */
function terminalError(
  ...args: ConstructorParameters<typeof CantonPrivyError>
): CantonPrivyError {
  return terminal(new CantonPrivyError(...args));
}

/** Marks a proposal's final refusal (see {@link isTerminalError}), and returns it. */
export function terminal<E extends object>(error: E): E {
  TERMINAL.add(error);
  return error;
}

/** Whether the error is a proposal's final refusal: nothing was submitted, and nothing can be any more. */
export function isTerminalError(error: unknown): boolean {
  return typeof error === "object" && error !== null && TERMINAL.has(error);
}

/**
 * How many of the quorum's members signed the intent, counted as Privy names them (user IDs in one canonical form,
 * keys as canonical SPKI; each member once; a signer who is not a member never counts).
 */
export function signedMembers(
  quorum: {
    readonly userIds: readonly string[];
    readonly authorizationPublicKeysDer: readonly string[];
  },
  approvals: readonly {
    readonly signedUserIds: readonly string[];
    readonly signedAuthorizationPublicKeysDer: readonly string[];
  }[],
): number {
  const users = new Set(
    approvals.flatMap((entry) => entry.signedUserIds.map(canonicalPrivyUserId)),
  );
  const keys = new Set(
    approvals.flatMap((entry) =>
      entry.signedAuthorizationPublicKeysDer.map(
        (key) => canonicalP256Spki(key) ?? "",
      ),
    ),
  );
  const members = new Set(quorum.userIds.map(canonicalPrivyUserId));
  return (
    [...members].filter((userId) => users.has(userId)).length +
    quorum.authorizationPublicKeysDer.filter((key) =>
      keys.has(canonicalP256Spki(key) ?? key),
    ).length
  );
}

/** Where an organization's transaction stands. A rejected, expired or failed one is thrown instead (see below). */
export type OrganizationTransactionStatus =
  | {
      readonly status: "pending";
      readonly ticket: CantonPrivyOrganizationTransactionTicket;
      /** Privy's status: `pending` (waiting for approvals) or `processing` (signing). */
      readonly intentStatus: "pending" | "processing";
      /** When the prepared operation (and Privy's intent) expire, in Unix milliseconds. */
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
      readonly status: "executed";
      readonly ticket: CantonPrivyOrganizationTransactionTicket;
      readonly commandId: string;
      readonly updateId: string;
      readonly completionOffset: number;
    };

/** The status the party proposal's intent stands at: pending, or allocated (allocating it now), or the refusal. */
export async function organizationPartyStatus(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationPartyTicket,
  record: PrivyIntentRecord,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyOrganizationPartyStatus> {
  assertIntentMatches(record, org, ticket);
  const { prepared } = ticket;
  // As for a transaction: an unsigned end is reported only once the backend closed the proposal (its replay claim was
  // the first, so it was never allocated and never can be); otherwise the close is -32002 (outcome unknown).
  switch (record.status) {
    case "pending":
    case "processing":
      if (org.now() >= Date.parse(prepared.expiresAt)) {
        await closeOrganizationOperation(org, ticket, record, signal, "party");
        throw terminalError(
          "SIGNING_REQUEST_EXPIRED",
          "raw-sign",
          "The organization did not approve its party in time; nothing was allocated, and this proposal can no longer be.",
        );
      }
      return Object.freeze({
        status: "pending",
        ticket,
        partyId: prepared.partyId,
        intentStatus: record.status,
        expiresAtMs: Date.parse(prepared.expiresAt),
        approvals: approvalCounts(record.approvals),
        signed: signedMembers(org.spec.keyQuorum, record.approvals),
        required: org.spec.keyQuorum.threshold,
      });
    case "rejected":
      await closeOrganizationOperation(org, ticket, record, signal, "party");
      throw terminalError(
        "USER_REJECTED",
        "raw-sign",
        "The organization rejected its party; nothing was allocated, and this proposal can no longer be.",
      );
    case "expired":
      await closeOrganizationOperation(org, ticket, record, signal, "party");
      throw terminalError(
        "SIGNING_REQUEST_EXPIRED",
        "raw-sign",
        "The organization did not approve its party in time; nothing was allocated, and this proposal can no longer be.",
      );
    case "failed":
    case "dismissed":
      await closeOrganizationOperation(org, ticket, record, signal, "party");
      throw rawSignIntentFailed(
        record,
        "the party topology",
        "nothing was allocated, and this proposal can no longer be.",
      );
    case "executed":
      break;
  }
  if (record.signatureHex === undefined) {
    // Signed at Privy, and the operation stays open: another resume (or instance) can still run it.
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy reported the intent executed without its signature; its outcome is unknown.",
      { outcome: "unknown" },
    );
  }
  // Only the wallet's current signers' approval allocates (a signers change since the proposal supersedes it).
  if (!currentSignersApproved(org, record)) {
    return refuseUnapprovedSigners(org, ticket, record, signal, "party");
  }
  const signatureBase64 = bytesToBase64(
    signatureHexToBytes(record.signatureHex),
  );
  // Verified here against the wallet's key over the exact multi-hash, and again by the backend.
  if (
    !(await verifyHashSignature({
      publicKeyDer: org.account.publicKeyDer,
      payloadHex: prepared.payloadHex,
      signatureBase64,
    }))
  ) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy returned a signature that does not match the wallet.",
      { safeContext: { operationId: prepared.operationId } },
    );
  }
  throwIfAborted(signal, "raw-sign");
  let allocated: unknown;
  try {
    allocated = await org.client.call(
      "allocateParty",
      org.account,
      {
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyDer: org.account.publicKeyDer,
        signatureBase64,
        // Only an organization's proposal, so the backend asks `policy.organization.actor` and claims it once.
        organization: true,
      },
      signal ? { signal } : {},
    );
  } catch (error) {
    if (isSupersededRefusal(error)) {
      throw signersSuperseded(prepared.operationId, "party");
    }
    throw organizationAllocationFailure(error, prepared.partyId);
  }
  let receipt: CantonPrivyOperationReceipt | undefined;
  try {
    receipt = parseCantonPrivyOperationReceipt(allocated);
  } catch {
    receipt = undefined;
  }
  if (
    receipt === undefined ||
    receipt.operationId !== prepared.operationId ||
    receipt.requestId !== prepared.requestId ||
    receipt.partyId !== prepared.partyId
  ) {
    throw new CantonProviderError(
      CODES.resourceUnavailable,
      "The backend returned an invalid allocation receipt; the outcome is unknown.",
      { partyId: prepared.partyId },
    );
  }
  return Object.freeze({
    status: "allocated",
    partyId: prepared.partyId,
    publicKeyDer: org.account.publicKeyDer,
    outcome: receipt.outcome,
    ticket,
    receipt,
  });
}

/**
 * A failed organization `allocateParty`, as the caller should read it. It stays as it is when nothing was sent (the
 * client found the abort before dispatch), when it is already -32002, or when the backend refused it before the ledger
 * (`submitted: false`). Anything else, a cancellation or transport failure after dispatch included, may have allocated
 * the party: -32002, outcome unknown.
 */
function organizationAllocationFailure(
  error: unknown,
  partyId: string,
): unknown {
  if (wasAbortedBeforeDispatch(error)) return error;
  if (
    error instanceof CantonProviderError &&
    (error.code === CODES.resourceUnavailable ||
      error.data?.["submitted"] === false)
  ) {
    return error;
  }
  return new CantonProviderError(
    CODES.resourceUnavailable,
    "The party allocation's outcome is unknown: it may have been allocated.",
    { partyId },
  );
}

/**
 * Did the wallet's key quorum, as the app declares it now (and Privy confirmed it on opening the wallet), approve this
 * signed intent? Its user and key members who signed must meet its threshold, or one of the wallet's additional signers
 * must have met its own. After a signers change, an intent approved under the old signers (a removed member's approval
 * included, whether or not Privy still counts it) is not: it is closed and refused (see
 * {@link refuseUnapprovedSigners}), never executed.
 */
function currentSignersApproved(
  org: OrganizationContext,
  record: PrivyRawSignIntentRecord,
): boolean {
  const quorum = org.spec.keyQuorum;
  const { approvals } = record;
  const bySigner = approvals.some(
    (entry) =>
      entry.keyQuorumId !== undefined &&
      org.spec.additionalSignerIds.includes(entry.keyQuorumId) &&
      entry.threshold > 0 &&
      entry.approved >= entry.threshold,
  );
  if (bySigner) return true;
  // Privy names a member without `did:privy:` in an intent and with it in the quorum (seen live on DevNet): user IDs
  // are compared in one form, keys as canonical SPKI. Each current member counts once, and a signer who is not a
  // current member (removed since the proposal, or never one) never counts.
  return signedMembers(quorum, approvals) >= quorum.threshold;
}

/**
 * The error for a raw-sign intent Privy `failed` or `dismissed`; nothing was signed. A `failed` intent whose action
 * answered HTTP 400 is Privy's policy for the wallet (its `policy_ids`) refusing the signature, as seen live on DevNet:
 * `PRIVY_POLICY_DENIED`, never a transient failure. Any other is `PRIVY_SIGNING_FAILED`. Neither is retryable, and
 * `safeContext` carries Privy's intent status and the action's HTTP status when Privy gave one.
 */
function rawSignIntentFailed(
  record: PrivyRawSignIntentRecord,
  subject: string,
  outcome: string,
): CantonPrivyError {
  const status = record.actionStatusCode;
  const safeContext = {
    intentStatus: record.status,
    ...(status !== undefined ? { privyStatus: status } : {}),
  };
  if (record.status === "failed" && status === 400) {
    return terminalError(
      "PRIVY_POLICY_DENIED",
      "raw-sign",
      `Privy's policy for the wallet refused to sign ${subject} (HTTP 400); ${outcome}`,
      { safeContext },
    );
  }
  return terminalError(
    "PRIVY_SIGNING_FAILED",
    "raw-sign",
    `Privy ${record.status === "failed" ? "failed to sign" : "dismissed"} ${subject}; ${outcome}`,
    { safeContext },
  );
}

/**
 * A signed intent the current signers did not approve: the backend closes its operation (`close` with the executed
 * intent), and only that first claim reports `STATE_CONFLICT`, nothing submitted, propose it again. An operation already
 * claimed (it executed before the signers changed, its answer lost) is the backend's -32002, never "not submitted"; a
 * close the backend refuses (its `policy.organization.actor` for `close`, when the organization's signers did not change) is
 * thrown as it is, and the operation stays open and unsubmitted.
 */
async function refuseUnapprovedSigners(
  org: OrganizationContext,
  ticket: { readonly prepared: CantonPrivyPreparedOperation },
  record: PrivyRawSignIntentRecord,
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<never> {
  await closeOrganizationOperation(org, ticket, record, signal, kind);
  throw signersSuperseded(ticket.prepared.operationId, kind);
}

/** `STATE_CONFLICT` for an operation closed because the current signers did not (or could not) approve it. */
function signersSuperseded(
  operationId: string,
  kind: CantonPrivyOrganizationOperationKind,
): CantonPrivyError {
  return terminalError(
    "STATE_CONFLICT",
    "raw-sign",
    kind === "party"
      ? "The wallet's current signers did not approve this party proposal, or they changed since it was proposed; nothing was allocated, and this proposal can no longer be. Propose the party again."
      : "The wallet's current signers did not approve this intent, or they changed since it was proposed; nothing was submitted, and it can no longer be. Propose it again.",
    { safeContext: { operationId } },
  );
}

/** The backend closed the operation because the organization's signers changed since prepare (`superseded: true`). */
function isSupersededRefusal(error: unknown): boolean {
  return (
    error instanceof CantonProviderError &&
    error.data?.["superseded"] === true &&
    error.data["submitted"] === false
  );
}

/**
 * Asks the backend to close the ticket's operation after its intent ended unsigned (`organizationAction` `close`, with
 * the hash the intent was over). Returns once the backend's replay claim was the first; any other answer (-32002 when
 * the operation was already claimed, -32602 when the intent is not over its payload) is thrown as it is.
 * `attributionMismatch` closes it after a misattributed signature approval, whatever the intent's status (see
 * {@link refuseMisattributedApproval}).
 */
export async function closeOrganizationOperation(
  org: OrganizationContext,
  ticket: { readonly prepared: CantonPrivyPreparedOperation },
  record: PrivyRawSignIntentRecord,
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind = "transaction",
  attributionMismatch = false,
): Promise<void> {
  throwIfAborted(signal, "raw-sign");
  await org.client.call(
    "organizationAction",
    org.account,
    {
      action: "close",
      kind,
      operationId: ticket.prepared.operationId,
      requestId: ticket.prepared.requestId,
      bindingToken: ticket.prepared.bindingToken,
      payloadHex: record.hashHex.toLowerCase().replace(/^0x/u, ""),
      // An unsigned intent, or an executed one the current signers did not approve (never submitted by this SDK).
      intentStatus: record.status,
      ...(attributionMismatch ? { reason: "attribution-mismatch" } : {}),
    },
    signal ? { signal } : {},
  );
}

/**
 * Refuses a transaction or party proposal after Privy counted a signature approval as another member's than the one it
 * named ({@link approvalAttribution}): a still-pending intent is rejected at Privy (best effort: a failing reject is
 * tolerated), then the operation is closed in the backend's replay store (`close` with `reason:
 * "attribution-mismatch"`, which asks `policy.organization.actor` for `close` while the operation is live), so it is
 * never executed or allocated through the SDK, even when the misattributed approval met the threshold and Privy
 * signed: Privy's signature comes back to the SDK, which simply never submits it. Throws
 * `APPROVAL_ATTRIBUTION_MISMATCH`, outcome `not-submitted` once the close was the first claim, `unknown` otherwise (the
 * close was refused, failed or found the operation already claimed); `safeContext` names the intent, the operation, the
 * intent's last status and whether it was rejected and closed, never a credential or a user ID.
 */
export async function refuseMisattributedApproval(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  record: PrivyRawSignIntentRecord,
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<never> {
  let latest = record;
  let rejected = false;
  if (
    latest.status === "pending" &&
    typeof org.adapter.rejectIntent === "function"
  ) {
    try {
      const answer = await callIntentAdapter(
        () =>
          org.adapter.rejectIntent!.call(org.spec.privy, {
            intentId: ticket.intentId,
            ...(signal ? { signal } : {}),
          }),
        signal,
        "Privy could not reject the intent.",
      );
      assertIntentMatches(answer, org, ticket);
      latest = answer;
      rejected = answer.status === "rejected";
    } catch {
      // Tolerated: the operation is closed below all the same, and the refusal stands either way.
    }
  }
  let closed = false;
  try {
    await closeOrganizationOperation(org, ticket, latest, signal, kind, true);
    closed = true;
  } catch {
    // The refusal stands; the outcome is then unknown (see above).
  }
  throw approvalAttributionMismatch(
    "raw-sign",
    closed
      ? "Privy counted this signature approval as another member's than the one it named, so the proposal was refused and closed: nothing was submitted, and it can no longer be through this SDK."
      : "Privy counted this signature approval as another member's than the one it named, so the proposal was refused, but its operation could not be closed: its outcome is unknown.",
    {
      intentId: ticket.intentId,
      operationId: ticket.prepared.operationId,
      intentStatus: latest.status,
      rejected,
      closed,
    },
    closed ? "not-submitted" : "unknown",
  );
}

/** The status the intent stands at: pending, or executed (submitting it now), or the refusal for any other end. */
export async function organizationStatus(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationTransactionTicket,
  record: PrivyIntentRecord,
  signal: AbortSignal | undefined,
): Promise<OrganizationTransactionStatus> {
  assertIntentMatches(record, org, ticket);
  const { prepared } = ticket;
  // One intent's unsigned end does not prove the operation was never submitted: another signature of the same
  // payload (a duplicate intent) may have executed it, and a pending answer may be stale. Each such end is reported
  // only once the backend closed the operation (its replay claim was the first, so no execute was ever accepted and
  // none can be); otherwise the close is -32002 (outcome unknown).
  switch (record.status) {
    case "pending":
    case "processing":
      if (org.now() >= Date.parse(prepared.expiresAt)) {
        await closeOrganizationOperation(org, ticket, record, signal);
        throw terminalError(
          "SIGNING_REQUEST_EXPIRED",
          "raw-sign",
          "The organization did not approve the transaction in time; nothing was submitted, and it can no longer be.",
        );
      }
      return Object.freeze({
        status: "pending",
        ticket,
        intentStatus: record.status,
        expiresAtMs: Date.parse(prepared.expiresAt),
        approvals: approvalCounts(record.approvals),
        signed: signedMembers(org.spec.keyQuorum, record.approvals),
        required: org.spec.keyQuorum.threshold,
      });
    case "rejected":
      await closeOrganizationOperation(org, ticket, record, signal);
      throw terminalError(
        "USER_REJECTED",
        "raw-sign",
        "The organization rejected the transaction; nothing was submitted, and it can no longer be.",
      );
    case "expired":
      await closeOrganizationOperation(org, ticket, record, signal);
      throw terminalError(
        "SIGNING_REQUEST_EXPIRED",
        "raw-sign",
        "The organization did not approve the transaction in time; nothing was submitted, and it can no longer be.",
      );
    case "failed":
    case "dismissed":
      await closeOrganizationOperation(org, ticket, record, signal);
      throw rawSignIntentFailed(
        record,
        "the transaction",
        "nothing was submitted, and it can no longer be.",
      );
    case "executed":
      break;
  }
  if (record.signatureHex === undefined) {
    // Signed at Privy, and the operation stays open: another resume (or instance) can still run it.
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy reported the intent executed without its signature; its outcome is unknown.",
      { outcome: "unknown" },
    );
  }
  // Only the wallet's current signers' approval executes (a signers change since the proposal supersedes it).
  if (!currentSignersApproved(org, record)) {
    return refuseUnapprovedSigners(org, ticket, record, signal, "transaction");
  }
  const signatureBase64 = bytesToBase64(
    signatureHexToBytes(record.signatureHex),
  );
  // Verified here against the party's key over the exact prepared hash, and again by the backend.
  if (
    !(await verifyHashSignature({
      publicKeyDer: org.account.publicKeyDer,
      payloadHex: prepared.payloadHex,
      signatureBase64,
    }))
  ) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy returned a signature that does not match the wallet.",
      { safeContext: { operationId: prepared.operationId } },
    );
  }
  throwIfAborted(signal, "raw-sign");
  let executed: unknown;
  try {
    executed = await org.client.call(
      "execute",
      org.account,
      {
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyDer: org.account.publicKeyDer,
        signatureBase64,
        // Only an organization operation's token, so the backend asks `policy.organization.actor` for `execute`.
        organization: true,
      },
      signal ? { signal } : {},
    );
  } catch (error) {
    // The backend's own check: the organization's signers changed since prepare, and it closed the operation.
    if (isSupersededRefusal(error)) {
      throw signersSuperseded(prepared.operationId, "transaction");
    }
    throw organizationExecuteFailure(error, prepared.operationId);
  }
  const updateId = isRecord(executed) ? executed["updateId"] : undefined;
  const completionOffset = isRecord(executed)
    ? executed["completionOffset"]
    : undefined;
  const commandId = isRecord(executed) ? executed["commandId"] : undefined;
  if (
    typeof commandId !== "string" ||
    typeof updateId !== "string" ||
    updateId.length === 0 ||
    typeof completionOffset !== "number" ||
    !Number.isSafeInteger(completionOffset) ||
    completionOffset < 0
  ) {
    throw new CantonProviderError(
      CODES.resourceUnavailable,
      "The backend returned an invalid execution result; the outcome is unknown.",
    );
  }
  return Object.freeze({
    status: "executed",
    ticket,
    commandId,
    updateId,
    completionOffset,
  });
}

/**
 * A failed organization `execute`, as the caller should read it. It stays as it is when nothing was sent (the client
 * found the abort before dispatch), when the ledger rejected it (-32003), or when the backend refused it before the
 * ledger (`submitted: false`). Anything else, a cancellation or transport failure after dispatch included, may have
 * submitted the transaction, so it is -32002 outcome unknown and must not be proposed again automatically.
 */
function organizationExecuteFailure(
  error: unknown,
  operationId: string,
): unknown {
  if (wasAbortedBeforeDispatch(error)) return error;
  if (error instanceof CantonProviderError) {
    // The ledger's definite refusal ends the proposal: its operation is claimed, and nothing executed.
    if (error.code === CODES.transactionRejected) return terminal(error);
    if (
      error.code === CODES.resourceUnavailable ||
      error.data?.["submitted"] === false
    ) {
      return error;
    }
  }
  return new CantonProviderError(
    CODES.resourceUnavailable,
    "The transaction outcome is unknown; do not automatically resubmit.",
    { operationId },
  );
}
