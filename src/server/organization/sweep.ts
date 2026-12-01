/**
 * An organization's intents beyond one ticket: the request a member signs to approve away from the server, the listing
 * a sweep (and a member's to-do list) reads, and the closing of proposals opened under the organization's old signers.
 */

import { CantonPrivyError } from "../../core/errors.js";
import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import { PRIVY_INTENT_MAX_TTL_MS } from "../../core/privy-limits.js";
import type { CantonPrivyOrganizationOperationKind } from "../../core/policy-types.js";
import type { PrivyAuthorizationRequest } from "../../core/wire-organization.js";
import type { CantonPrivyPreparedOperation } from "../../core/wire.js";
import { isRecord } from "../../internal/cip103.js";
import { throwIfAborted } from "../../provider/seam.js";
import {
  authorizationRequestHash,
  bindingTokenState,
} from "../../internal/organization-ticket.js";
import type {
  ManagedSpec,
  PrivyIntentApproval,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyKeyQuorumOwner,
  ManagedWalletConfig,
} from "../managed/types.js";
import { canonicalP256Spki, resolveManagedWallet } from "../managed/wallet.js";
import {
  assertIntentMatches,
  callIntentAdapter,
  listIntentPage,
  readIntent,
  requestIntentAuthorization,
} from "./intent.js";
import {
  assertSignersIntentMatches,
  keyQuorumDigest,
  organizationSpec,
  sameQuorum,
} from "./signers-intent.js";
import type { CantonPrivyOrganizationSignersTicket } from "./signers.js";
import { closeOrganizationOperation, signedMembers } from "./status.js";
import { authenticateOrganizationTicket } from "./ticket.js";
import type { OrganizationContext } from "./wallet.js";

/**
 * The request a member signs to approve a transaction or party proposal's intent (see
 * {@link PrivyAuthorizationRequest}): read from Privy, for exactly the intent over the authenticated payload, while it
 * is pending. `SIGNER_PARTY_MISMATCH` when the intent or its request is over another hash; `STATE_CONFLICT` when the
 * intent is no longer pending.
 */
export async function operationApprovalRequest(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  kind: CantonPrivyOrganizationOperationKind,
  signal: AbortSignal | undefined,
): Promise<PrivyAuthorizationRequest> {
  // The operation as the backend authenticates it; one already closed or submitted is -32002 here.
  const { ticket: authenticated } = await authenticateOrganizationTicket(
    org,
    ticket,
    "inspect",
    signal,
    kind,
  );
  const { intent, request } = await requestIntentAuthorization(
    org.spec,
    authenticated.intentId,
    org.now(),
    signal,
  );
  assertIntentMatches(intent, org, authenticated);
  requirePending(intent);
  if (
    request.input.method !== "POST" ||
    authorizationRequestHash(request) !==
      authenticated.prepared.payloadHex.toLowerCase()
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "raw-sign",
      "The Privy intent's request is not this wallet's signature of the prepared operation.",
      { safeContext: { operationId: authenticated.prepared.operationId } },
    );
  }
  return request;
}

/**
 * The request a current signer signs to approve a signers change's intent: read from Privy, for exactly the ticket's
 * change (its key quorum and whole end state), while it is pending.
 */
export async function signersApprovalRequest(
  spec: ManagedSpec,
  ticket: CantonPrivyOrganizationSignersTicket,
  now: () => number,
  signal: AbortSignal | undefined,
): Promise<PrivyAuthorizationRequest> {
  const { intent, request } = await requestIntentAuthorization(
    spec,
    ticket.intentId,
    now(),
    signal,
  );
  assertSignersIntentMatches(intent, ticket);
  requirePending(intent);
  const { body } = request.input;
  const target = isRecord(body)
    ? {
        keyQuorumId: ticket.to.keyQuorumId,
        threshold: body["authorization_threshold"],
        userIds: body["user_ids"],
        authorizationPublicKeysDer: body["public_keys"],
      }
    : undefined;
  if (
    request.input.method !== "PATCH" ||
    target === undefined ||
    typeof target.threshold !== "number" ||
    !isStrings(target.userIds) ||
    !isStrings(target.authorizationPublicKeysDer) ||
    !sameQuorum(target as PrivyKeyQuorumOwner, ticket.to)
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "wallet",
      "The Privy intent's request is not the ticket's signers change.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  return request;
}

function requirePending(intent: PrivyIntentRecord): void {
  if (intent.status !== "pending") {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `The Privy intent is ${intent.status}: there is nothing to approve.`,
      { safeContext: { intentStatus: intent.status } },
    );
  }
}

function isStrings(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) && value.every((item) => typeof item === "string")
  );
}

/**
 * Was this proposal prepared under other signers than the organization's current ones (its binding token's signers
 * digest against the wallet's `keyQuorum`)? A token without a digest reads as changed.
 */
export async function preparedUnderOtherSigners(
  prepared: CantonPrivyPreparedOperation,
  quorum: PrivyKeyQuorumOwner,
): Promise<boolean> {
  const recorded = bindingTokenState(prepared)?.["signers"];
  return recorded !== (await keyQuorumDigest(quorum));
}

/**
 * Closes a pending proposal opened under the organization's old signers (the sweep): the backend claims its operation
 * in the replay store (`organizationAction` `close` with the pending intent, which it accepts only once its own
 * declaration of the signers changed since the operation was prepared), so it can never execute; then its intent is
 * rejected at Privy, as cleanup that may fail (Privy keeps an intent pending across a signers change; the replay claim,
 * the signer count at execution and Privy's own refusal of a removed member are the guarantee). Returns false, with
 * nothing closed, when the proposal is current or its intent is no longer pending.
 */
export async function closeStaleProposal(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  kind: CantonPrivyOrganizationOperationKind,
  signal: AbortSignal | undefined,
): Promise<boolean> {
  const { ticket: authenticated } = await authenticateOrganizationTicket(
    org,
    ticket,
    "inspect",
    signal,
    kind,
  );
  if (
    !(await preparedUnderOtherSigners(
      authenticated.prepared,
      org.spec.keyQuorum,
    ))
  ) {
    return false;
  }
  const record = await readIntent(org, authenticated, signal);
  if (record.status !== "pending" && record.status !== "processing") {
    return false;
  }
  await closeOrganizationOperation(org, authenticated, record, signal, kind);
  try {
    await callIntentAdapter(
      () =>
        org.adapter.rejectIntent!.call(org.spec.privy, {
          intentId: authenticated.intentId,
          ...(signal ? { signal } : {}),
        }),
      signal,
      "Privy could not reject an intent opened under the old signers.",
    );
  } catch {
    // Cleanup only: the operation is closed, so the intent can never execute through this SDK. A cancellation still
    // surfaces, as `supersedeOldIntents` does; the close already landed, so a retry reads the operation closed.
    throwIfAborted(signal, "raw-sign");
  }
  return true;
}

/** What `server.organization(spec).listIntents()` takes. */
export interface CantonPrivyOrganizationListIntentsOptions {
  /** Only intents in this Privy status. */
  readonly status?: PrivyIntentStatus;
  /**
   * Only the pending intents this member of the organization's current signers has not approved yet (a Privy user ID,
   * with or without `did:privy:`), counted against the current signers: an intent opened under old signers is never
   * listed for anyone, and a former member has nothing to approve. Implies `status: "pending"`.
   */
  readonly pendingMemberId?: string;
  /** The `next` of the previous page. */
  readonly cursor?: string;
  /**
   * List intents opened under other signers than the current ones too (`superseded: true`). Default false: they are
   * omitted, since they can never execute; a sweep passes true to close them.
   */
  readonly includeSuperseded?: boolean;
  readonly signal?: AbortSignal;
}

/** One of an organization's Privy intents, as `server.organization(spec).listIntents()` reads it. */
export interface CantonPrivyOrganizationIntentSummary {
  readonly intentId: string;
  /** `signature`: a transaction or the party (a raw-sign intent on the wallet); `signers`: a signers change. */
  readonly kind: "signature" | "signers";
  /** Privy's status. */
  readonly status: PrivyIntentStatus;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  /** How many of the current signers approved it, counted canonically. */
  readonly approvals: number;
  /** The current signers' threshold. */
  readonly required: number;
  /** The current user members who have not approved it (canonical IDs, without `did:privy:`). */
  readonly pendingMemberIds: readonly string[];
  /**
   * Opened under other signers than the organization's current ones (Privy keeps an intent's members as they were
   * when it was opened), or Privy did not say whom: it can never execute through this SDK. A sweep resumes it to close
   * it.
   */
  readonly superseded: boolean;
}

/** A page of {@link CantonPrivyOrganizationIntentSummary}; `next` is the cursor of the following page, absent on the last. */
export interface CantonPrivyOrganizationIntentPage {
  readonly intents: readonly CantonPrivyOrganizationIntentSummary[];
  readonly next?: string;
}

/** How long after its expiry a sweep still lists an intent: Privy's longest intent, 72 hours. */
const SWEEP_HORIZON_MS = PRIVY_INTENT_MAX_TTL_MS;

/** The two listings a page walks, in order: the wallet's raw-sign intents, then its key quorum's updates. */
type Phase = "wallet" | "quorum";

/**
 * Lists an organization's Privy intents, newest first, a page at a time: its wallet's raw-sign intents (transactions
 * and the party), then its key quorum's updates (signers changes). Intents that expired more than 72 hours ago are left
 * out (a sweep closed them already). The wallet is found and checked at Privy first, as for any call.
 */
export async function listOrganizationIntents(
  wallet: ManagedWalletConfig,
  options: CantonPrivyOrganizationListIntentsOptions,
  now: () => number,
): Promise<CantonPrivyOrganizationIntentPage> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { status, pendingMemberId, cursor, signal } = options;
  if (
    pendingMemberId !== undefined &&
    (typeof pendingMemberId !== "string" ||
      pendingMemberId.length === 0 ||
      pendingMemberId.length > 256 ||
      /\s/u.test(pendingMemberId))
  ) {
    throw invalid("pendingMemberId must be a Privy user ID.");
  }
  if (
    pendingMemberId !== undefined &&
    status !== undefined &&
    status !== "pending"
  ) {
    throw invalid("pendingMemberId lists pending intents only.");
  }
  if (
    options.includeSuperseded !== undefined &&
    typeof options.includeSuperseded !== "boolean"
  ) {
    throw invalid("includeSuperseded must be a boolean.");
  }
  const position = readCursor(cursor);
  const spec = organizationSpec(wallet, ["listIntentPage"]);
  const resolved = await resolveManagedWallet(spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  const quorum = spec.keyQuorum;
  const page = await listIntentPage(
    spec,
    {
      resourceId:
        position.phase === "wallet"
          ? resolved.wallet.walletId
          : quorum.keyQuorumId,
      intentType: position.phase === "wallet" ? "RAW_SIGN" : "KEY_QUORUM",
      ...(pendingMemberId !== undefined
        ? { status: "pending" as const }
        : status !== undefined
          ? { status }
          : {}),
      ...(position.privyCursor !== undefined
        ? { cursor: position.privyCursor }
        : {}),
    },
    signal,
  );
  const member =
    pendingMemberId === undefined
      ? undefined
      : canonicalPrivyUserId(pendingMemberId);
  const horizon = now() - SWEEP_HORIZON_MS;
  const intents = page.intents
    .filter((record) => record.expiresAtMs >= horizon)
    .map((record) => summarize(record, quorum))
    .filter(
      (summary) =>
        (options.includeSuperseded === true || !summary.superseded) &&
        (member === undefined ||
          (!summary.superseded && summary.pendingMemberIds.includes(member))),
    );
  const next =
    page.next !== undefined
      ? `${position.phase === "wallet" ? "w" : "q"}:${page.next}`
      : position.phase === "wallet"
        ? "q:"
        : undefined;
  return Object.freeze({
    intents: Object.freeze(intents),
    ...(next !== undefined ? { next } : {}),
  });
}

/** A page cursor: `w:` or `q:` and Privy's own cursor for that listing (empty: its first page). */
function readCursor(cursor: unknown): {
  readonly phase: Phase;
  readonly privyCursor?: string;
} {
  if (cursor === undefined) return { phase: "wallet" };
  if (
    typeof cursor !== "string" ||
    cursor.length > 1_026 ||
    !/^[wq]:[^\r\n]*$/u.test(cursor)
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "cursor must be the previous page's next.",
    );
  }
  const privyCursor = cursor.slice(2);
  return {
    phase: cursor.startsWith("w:") ? "wallet" : "quorum",
    ...(privyCursor.length > 0 ? { privyCursor } : {}),
  };
}

function summarize(
  record: PrivyIntentRecord,
  quorum: PrivyKeyQuorumOwner,
): CantonPrivyOrganizationIntentSummary {
  const approvals = record.intentType === "OTHER" ? [] : record.approvals;
  const signedUsers = new Set(
    approvals.flatMap((entry) => entry.signedUserIds.map(canonicalPrivyUserId)),
  );
  const members = [...new Set(quorum.userIds.map(canonicalPrivyUserId))];
  return Object.freeze({
    intentId: record.intentId,
    kind: record.intentType === "KEY_QUORUM" ? "signers" : "signature",
    status: record.status,
    createdAtMs: record.createdAtMs,
    expiresAtMs: record.expiresAtMs,
    approvals: signedMembers(quorum, approvals),
    required: quorum.threshold,
    pendingMemberIds: Object.freeze(
      members.filter((userId) => !signedUsers.has(userId)),
    ),
    superseded: !approvals.some((entry) => openedUnder(entry, quorum)),
  });
}

/** Was this approval entry the quorum's: the same threshold and exactly its members (users canonical, keys as SPKI)? */
function openedUnder(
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
