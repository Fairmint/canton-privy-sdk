/**
 * Organization messages: text signed as the organization's party once its signers approve, through a Privy raw-sign
 * intent over the message's UTF-8 bytes. Nothing reaches the ledger, so there is no backend operation: the ticket is
 * checked against Privy's intent on every call, and the signature is returned only once it verifies against the
 * wallet's key.
 */

import { verifyEd25519Signature } from "@fairmint/canton-protocol/signature";
import { bytesToBase64 } from "../../core/encoding.js";
import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyOrganizationApprover } from "../../core/organization-types.js";
import type { CantonPrivyOrganizationChangeAction } from "../../core/policy-types.js";
import { deriveCantonPrivyStableId } from "../../core/privy-keys.js";
import { PRIVY_INTENT_MAX_TTL_MS } from "../../core/privy-limits.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { decodeCantonPublicKey } from "../../internal/keys.js";
import {
  MAX_MESSAGE_BYTES,
  MIN_MESSAGE_BYTES,
  messageTextBytes,
} from "../../internal/message-text.js";
import { bytesToHex, throwIfAborted } from "../../provider/seam.js";
import { validateRequiredString } from "../ledger-shared.js";
import {
  authorizeManagedIntent,
  signatureHexToBytes,
} from "../managed/seam.js";
import type {
  PrivyIntentRecord,
  PrivyRawSignIntentRecord,
} from "../managed/types.js";
import { raceAbortSignal } from "../managed/wallet.js";
import {
  assertApproverSigned,
  assertApproverUnsigned,
  bindApprovalCredential,
  type CantonPrivyOrganizationApproval,
  serializeApproval,
} from "./approval.js";
import {
  approvalCounts,
  authorizeAtPrivy,
  callIntentAdapter,
  findReusableRawSignIntent,
} from "./intent.js";
import {
  currentSignersApproved,
  rawSignIntentFailed,
  signedMembers,
  terminalError,
} from "./status.js";
import { readApprover } from "./transaction.js";
import type { OrganizationContext } from "./wallet.js";

/** The longest a message proposal waits for approvals (Privy's longest intent), and its default. */
export const ORGANIZATION_MESSAGE_MAX_TTL_MS = PRIVY_INTENT_MAX_TTL_MS;

/** The shortest approval window a message proposal may ask for. */
const MIN_MESSAGE_TTL_MS = 60_000;

/**
 * A message proposal's ticket: what the app stores and passes back to `status`, `approve` and `reject`. Plain JSON
 * with no secret; every field is checked again against Privy's intent (its wallet and the exact bytes) on every call.
 */
export interface CantonPrivyOrganizationMessageTicket {
  readonly version: 1;
  readonly kind: "message";
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Privy's raw-sign intent over the message's UTF-8 bytes. */
  readonly intentId: string;
  /** The organization's party the signature proves (its namespace is the wallet key's fingerprint). */
  readonly partyId: string;
  /** The exact text signed. */
  readonly message: string;
}

/** Where a message proposal stands. A rejected, expired or failed one is thrown, marked terminal. */
export type OrganizationMessageStatus =
  | {
      readonly status: "pending";
      readonly expiresAtMs: number;
      readonly approvals: readonly {
        readonly threshold: number;
        readonly approved: number;
      }[];
      readonly signed: number;
      readonly required: number;
    }
  | {
      readonly status: "signed";
      readonly partyId: string;
      readonly message: string;
      /** Ed25519 over the message's UTF-8 bytes by the party's key, base64 (as the provider's `signMessage`). */
      readonly signature: string;
    };

/** The app's `policy.organization.actor` for a message, bound to the caller by the facade. */
export type OrganizationMessageActor = (input: {
  readonly action: CantonPrivyOrganizationChangeAction;
  readonly message: string;
  readonly intentId?: string;
  readonly approver?: CantonPrivyOrganizationApprover;
}) => boolean | Promise<boolean>;

interface MessageCall {
  readonly org: OrganizationContext;
  readonly authorizeActor: OrganizationMessageActor;
  readonly signal?: AbortSignal;
}

/**
 * The message's bytes as hex, under the provider's `signMessage` rule (well-formed text of 64 to 8,192 bytes, no
 * control characters but tab and newline). The 64-byte minimum is what keeps a message from being a transaction or
 * topology hash this key also signs.
 */
export function organizationMessagePayloadHex(message: unknown): string {
  const bytes =
    typeof message === "string" ? messageTextBytes(message) : "text";
  if (typeof bytes === "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `An organization signs only well-formed text messages of ${String(MIN_MESSAGE_BYTES)}-${String(MAX_MESSAGE_BYTES)} bytes without control characters.`,
    );
  }
  return bytesToHex(bytes);
}

/**
 * Proposes a message: the app's actor hook (`propose`), then the wallet's policy (`intent.kind === "message"`), then a
 * Privy raw-sign intent over the bytes, expiring after `ttlMs`. Nothing is signed yet.
 */
export async function proposeOrganizationMessage(
  call: MessageCall & { readonly message: unknown; readonly ttlMs: number },
): Promise<CantonPrivyOrganizationMessageTicket> {
  const { org, signal } = call;
  const payloadHex = organizationMessagePayloadHex(call.message);
  const message = call.message as string;
  const { ttlMs } = call;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_MESSAGE_TTL_MS ||
    ttlMs > ORGANIZATION_MESSAGE_MAX_TTL_MS
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A message proposal's ttlMs must be an integer from 1 minute to 72 hours.",
    );
  }
  await askActor(call, { action: "propose", message });
  await authorizeManagedIntent(
    org.spec,
    Object.freeze({
      kind: "message",
      partyId: org.account.partyId,
      message,
    } as const),
    signal,
  );
  throwIfAborted(signal, "raw-sign");
  const expiresAtMs = org.now() + ttlMs;
  const reused = await findReusableRawSignIntent(
    org.spec,
    {
      walletId: org.wallet.walletId,
      payloadHex,
      expiresAtMs,
      quorum: org.spec.keyQuorum,
      expiresAfterMs: org.now(),
    },
    signal,
  );
  const record =
    reused ??
    (await callIntentAdapter(
      () =>
        org.adapter.createRawSignIntent!.call(org.spec.privy, {
          walletId: org.wallet.walletId,
          payloadHex,
          expiresAtMs,
          idempotencyKey: deriveCantonPrivyStableId(
            "privy_raw_sign_message_intent",
            [
              org.wallet.walletId,
              org.account.partyId,
              org.spec.policyId,
              payloadHex,
              new Date(expiresAtMs).toISOString(),
            ],
          ),
          ...(signal ? { signal } : {}),
        }),
      signal,
      "The Privy intent could not be created.",
    ));
  const ticket: CantonPrivyOrganizationMessageTicket = Object.freeze({
    version: 1,
    kind: "message",
    walletId: org.wallet.walletId,
    intentId: record.intentId,
    partyId: org.account.partyId,
    message,
  });
  assertMessageIntent(record, org, ticket);
  return ticket;
}

/** Reads the intent and answers where the message stands (`resume` asked first); the signature only once verified. */
export async function resumeOrganizationMessage(
  call: MessageCall & { readonly ticket: unknown },
): Promise<OrganizationMessageStatus> {
  const ticket = parseMessageTicket(call.ticket, call.org);
  await askActor(call, {
    action: "resume",
    message: ticket.message,
    intentId: ticket.intentId,
  });
  return messageStatus(
    call.org,
    ticket,
    await readMessageIntent(call.org, ticket, call.signal),
    call.signal,
  );
}

/**
 * One member's approval, then {@link resumeOrganizationMessage}'s answer. Only the app's key or a member's access token
 * (bound to its member before relay, and shown signed in Privy's answer): a signature approval cannot be attributed
 * before Privy counts it, and with no backend operation to hold, a misattributed one could release the signature.
 */
export async function approveOrganizationMessage(
  call: MessageCall & {
    readonly ticket: unknown;
    readonly approval: CantonPrivyOrganizationApproval;
  },
): Promise<OrganizationMessageStatus> {
  const { org, signal } = call;
  const ticket = parseMessageTicket(call.ticket, org);
  const approver = readApprover(org, call.approval);
  if ("signature" in approver.adapter) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A message is approved with a member's access token or the app's key, not a relayed signature.",
      { outcome: "not-submitted" },
    );
  }
  await bindApprovalCredential(org.adapter, org.spec.privy, approver, signal);
  await askActor(call, {
    action: "approve",
    message: ticket.message,
    intentId: ticket.intentId,
    approver: approver.approver,
  });
  const record = await serializeApproval(ticket.intentId, async () => {
    const current = await readMessageIntent(org, ticket, signal);
    // An expired intent takes no approval: messageStatus closes it instead.
    if (current.status !== "pending" || org.now() >= current.expiresAtMs) {
      return current;
    }
    assertApproverUnsigned(current, approver.approver);
    return authorizeAtPrivy(signal, "raw-sign", async () => {
      const answered = await callIntentAdapter(
        () =>
          org.adapter.authorizeIntent!.call(org.spec.privy, {
            intentId: ticket.intentId,
            ...approver.adapter,
            ...(signal ? { signal } : {}),
          }),
        signal,
        "Privy could not record the approval.",
      );
      assertMessageIntent(answered, org, ticket);
      assertApproverSigned(answered, approver.approver, "raw-sign");
      return answered;
    });
  });
  return messageStatus(org, ticket, record, signal);
}

/** Rejects the message's intent at Privy, so it can never be signed. `STATE_CONFLICT` once it is no longer pending. */
export async function rejectOrganizationMessage(
  call: MessageCall & { readonly ticket: unknown },
): Promise<void> {
  const { org, signal } = call;
  const ticket = parseMessageTicket(call.ticket, org);
  await askActor(call, {
    action: "reject",
    message: ticket.message,
    intentId: ticket.intentId,
  });
  const current = await readMessageIntent(org, ticket, signal);
  if (current.status === "rejected") return;
  const record =
    current.status === "pending"
      ? await callIntentAdapter(
          () =>
            org.adapter.rejectIntent!.call(org.spec.privy, {
              intentId: ticket.intentId,
              ...(signal ? { signal } : {}),
            }),
          signal,
          "Privy could not reject the intent.",
        )
      : current;
  assertMessageIntent(record, org, ticket);
  if (record.status !== "rejected") {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `The Privy intent is ${record.status} and was not rejected.`,
      { safeContext: { intentId: ticket.intentId } },
    );
  }
}

/** A stored message ticket, checked: its shape, this wallet and party, and signable text. */
export function parseMessageTicket(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationMessageTicket {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "version",
      "kind",
      "walletId",
      "intentId",
      "partyId",
      "message",
    ]) ||
    value["version"] !== 1 ||
    value["kind"] !== "message"
  ) {
    throw invalid("The organization ticket is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalid("The organization ticket names another wallet.");
  }
  if (value["partyId"] !== org.account.partyId) {
    throw invalid("The organization ticket names another party.");
  }
  organizationMessagePayloadHex(value["message"]);
  return Object.freeze({
    version: 1,
    kind: "message",
    walletId: org.wallet.walletId,
    intentId: validateRequiredString(value["intentId"], "ticket.intentId"),
    partyId: org.account.partyId,
    message: value["message"] as string,
  });
}

async function askActor(
  call: MessageCall,
  input: Parameters<OrganizationMessageActor>[0],
): Promise<void> {
  const { signal } = call;
  const denied = () =>
    new CantonPrivyError(
      "MANAGED_POLICY_DENIED",
      "policy",
      "The caller may not do this with the organization's message.",
      { safeContext: { action: input.action } },
    );
  throwIfAborted(signal, "policy");
  let allowed: unknown;
  try {
    allowed = await raceAbortSignal(
      async () => call.authorizeActor(Object.freeze({ ...input })),
      signal,
      "policy",
    );
  } catch {
    throwIfAborted(signal, "policy");
    throw denied();
  }
  if (allowed !== true) throw denied();
}

async function readMessageIntent(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationMessageTicket,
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
  assertMessageIntent(record, org, ticket);
  return record;
}

/** The intent must be the ticket's: a raw-sign intent on this wallet over exactly the message's bytes. */
function assertMessageIntent(
  record: PrivyIntentRecord,
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationMessageTicket,
): asserts record is PrivyRawSignIntentRecord {
  if (
    record.intentType !== "RAW_SIGN" ||
    record.intentId !== ticket.intentId ||
    record.walletId !== org.wallet.walletId ||
    record.hashHex.toLowerCase().replace(/^0x/u, "") !==
      organizationMessagePayloadHex(ticket.message)
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "raw-sign",
      "The Privy intent is not this wallet's signature of the message.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
}

/**
 * Rejects an expired, still pending intent at Privy and answers Privy's record. When the rejection fails, the intent is
 * read again: a final record (Privy expired, rejected or executed it meanwhile) is answered, and a still open one
 * rethrows the failure, which is not final.
 */
async function closeExpiredMessage(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationMessageTicket,
  record: PrivyRawSignIntentRecord,
  signal: AbortSignal | undefined,
): Promise<PrivyRawSignIntentRecord> {
  let closed: PrivyIntentRecord;
  try {
    closed = await callIntentAdapter(
      () =>
        org.adapter.rejectIntent!.call(org.spec.privy, {
          intentId: record.intentId,
          ...(signal ? { signal } : {}),
        }),
      signal,
      "Privy could not close the expired intent.",
    );
  } catch (error) {
    throwIfAborted(signal, "raw-sign");
    const reread = await readMessageIntent(org, ticket, signal);
    if (reread.status === "pending" || reread.status === "processing") {
      throw error;
    }
    return reread;
  }
  assertMessageIntent(closed, org, ticket);
  if (closed.status === "pending") {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy answered the rejection of an expired intent with a pending intent.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  return closed;
}

/**
 * Where the message stands. Privy's `processing` (the threshold is met and it is signing) is still pending, whatever the
 * time. A `pending` intent past its expiry is rejected at Privy before it is reported expired: with no backend operation
 * to close, Privy's rejection is what makes "can no longer be signed" true. If Privy executed it first, its signature
 * is returned.
 */
async function messageStatus(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationMessageTicket,
  record: PrivyRawSignIntentRecord,
  signal: AbortSignal | undefined,
): Promise<OrganizationMessageStatus> {
  const unsigned = "nothing was signed, and this proposal can no longer be.";
  const expired = () =>
    terminalError(
      "SIGNING_REQUEST_EXPIRED",
      "raw-sign",
      `The organization did not approve its message in time; ${unsigned}`,
    );
  if (record.status === "pending" && org.now() >= record.expiresAtMs) {
    const closed = await closeExpiredMessage(org, ticket, record, signal);
    if (closed.status === "rejected" || closed.status === "expired") {
      throw expired();
    }
    record = closed;
  }
  switch (record.status) {
    case "pending":
    case "processing":
      return Object.freeze({
        status: "pending",
        expiresAtMs: record.expiresAtMs,
        approvals: approvalCounts(record.approvals),
        signed: signedMembers(org.spec.keyQuorum, record.approvals),
        required: org.spec.keyQuorum.threshold,
      });
    case "rejected":
      // Privy keeps no rejection time or actor, and the SDK closes an expired intent by rejecting it. A rejected
      // intent read at or after its expiry therefore stays expired, so the outcome does not change between reads; a
      // member's rejection is read as rejected until the intent's expiry.
      if (org.now() >= record.expiresAtMs) throw expired();
      throw terminalError(
        "USER_REJECTED",
        "raw-sign",
        `The organization rejected its message; ${unsigned}`,
      );
    case "expired":
      throw expired();
    case "failed":
    case "dismissed":
      throw rawSignIntentFailed(record, "the message", unsigned);
    case "executed":
      break;
  }
  if (record.signatureHex === undefined) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy reported the intent executed without its signature.",
    );
  }
  // As for a transaction: only the wallet's current signers' approval counts (a signers change supersedes it).
  if (!currentSignersApproved(org, record)) {
    throw terminalError(
      "STATE_CONFLICT",
      "raw-sign",
      "The wallet's current signers did not approve this message, or they changed since it was proposed; propose it again.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  const signature = signatureHexToBytes(record.signatureHex);
  const verified =
    (await verifyEd25519Signature({
      message: new TextEncoder().encode(ticket.message),
      signature,
      publicKey: decodeCantonPublicKey(org.account.publicKeyDer),
    }).catch(() => false)) === true;
  if (!verified) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy returned a signature that does not match the wallet.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  return Object.freeze({
    status: "signed",
    partyId: ticket.partyId,
    message: ticket.message,
    signature: bytesToBase64(signature),
  });
}
