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
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyKeyQuorumOwner,
  ManagedWalletConfig,
} from "../managed/types.js";
import { resolveManagedWallet } from "../managed/wallet.js";
import {
  assertIntentMatches,
  callIntentAdapter,
  listIntentPage,
  openedUnder,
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
  /** Aborts the read. */
  readonly signal?: AbortSignal;
}

/** One of an organization's Privy intents, as `server.organization(spec).listIntents()` reads it. */
export interface CantonPrivyOrganizationIntentSummary {
  /** Privy's intent ID: pass it to `resumeByIntent`. */
  readonly intentId: string;
  /**
   * `signature`: a transaction or the party (a raw-sign intent on the wallet); `signers`: a signers change; `change`: a
   * change of the wallet's owner or additional signers, or of one of its policies (`propose({ kind: "change" })`).
   */
  readonly kind: "signature" | "signers" | "change";
  /** Privy's status. */
  readonly status: PrivyIntentStatus;
  /** When it was opened, in Unix milliseconds. */
  readonly createdAtMs: number;
  /** When it expires, in Unix milliseconds. */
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
  /** The page's intents, newest first within each listing. */
  readonly intents: readonly CantonPrivyOrganizationIntentSummary[];
  /** The cursor of the following page, absent on the last. */
  readonly next?: string;
}

/** How long after its expiry a sweep still lists an intent: Privy's longest intent, 72 hours. */
const SWEEP_HORIZON_MS = PRIVY_INTENT_MAX_TTL_MS;

/**
 * The listings a page walks, in order: the wallet's raw-sign intents, its wallet changes, each of its policies'
 * changes (by the policy's index in the wallet's `policyIds`), then its key quorum's updates.
 */
type Phase =
  | { readonly phase: "wallet" }
  | { readonly phase: "change" }
  | { readonly phase: "policy"; readonly index: number }
  | { readonly phase: "quorum" };

/**
 * Lists an organization's Privy intents, newest first, a page at a time: its wallet's raw-sign intents (transactions
 * and the party), its wallet's changes (owner, additional signers), each of its policies' changes (the policy, its
 * owner and its rules: the intents Privy lists on the policy), then its key quorum's updates (signers changes). Only
 * intents the SDK reads as one of these are listed: a raw sign of `bytes`, a key-quorum delete or another wallet or
 * policy request, opened by something else with the app's secret, is left out. Intents that expired more than 72
 * hours ago are left out (a sweep closed them already). The wallet is found and checked at Privy first, as for any call.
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
  const spec = organizationSpec(wallet, ["listIntentPage"]);
  const position = readCursor(cursor, spec.policyIds.length);
  const resolved = await resolveManagedWallet(spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  const quorum = spec.keyQuorum;
  const { phase } = position.at;
  const page = await listIntentPage(
    spec,
    {
      resourceId:
        phase === "wallet" || phase === "change"
          ? resolved.wallet.walletId
          : position.at.phase === "policy"
            ? (spec.policyIds[position.at.index] as string)
            : quorum.keyQuorumId,
      ...(phase === "policy"
        ? {}
        : {
            intentType:
              phase === "wallet"
                ? ("RAW_SIGN" as const)
                : phase === "change"
                  ? ("WALLET" as const)
                  : ("KEY_QUORUM" as const),
          }),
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
  const listed =
    phase === "wallet"
      ? "RAW_SIGN"
      : phase === "quorum"
        ? "KEY_QUORUM"
        : "CHANGE";
  const intents = page.intents
    .filter((record) => record.expiresAtMs >= horizon)
    // An intent the SDK does not read as its own kind was not made by it, and nothing here can act on it.
    .filter((record) => record.intentType === listed)
    .map((record) => summarize(record, quorum))
    .filter(
      (summary) =>
        (options.includeSuperseded === true || !summary.superseded) &&
        (member === undefined ||
          (!summary.superseded && summary.pendingMemberIds.includes(member))),
    );
  const following = nextPhase(position.at, spec.policyIds.length);
  const next =
    page.next !== undefined
      ? `${phaseTag(position.at)}:${page.next}`
      : following !== undefined
        ? `${phaseTag(following)}:`
        : undefined;
  return Object.freeze({
    intents: Object.freeze(intents),
    ...(next !== undefined ? { next } : {}),
  });
}

function phaseTag(at: Phase): string {
  switch (at.phase) {
    case "wallet":
      return "w";
    case "change":
      return "c";
    case "policy":
      return `p${String(at.index)}`;
    case "quorum":
      return "q";
  }
}

function nextPhase(at: Phase, policies: number): Phase | undefined {
  switch (at.phase) {
    case "wallet":
      return { phase: "change" };
    case "change":
      return policies > 0 ? { phase: "policy", index: 0 } : { phase: "quorum" };
    case "policy":
      return at.index + 1 < policies
        ? { phase: "policy", index: at.index + 1 }
        : { phase: "quorum" };
    case "quorum":
      return undefined;
  }
}

/**
 * A page cursor: the listing's tag (`w`, `c`, `p<index>` or `q`), a colon and Privy's own cursor for that listing
 * (empty: its first page).
 */
function readCursor(
  cursor: unknown,
  policies: number,
): {
  readonly at: Phase;
  readonly privyCursor?: string;
} {
  if (cursor === undefined) return { at: { phase: "wallet" } };
  const match =
    typeof cursor === "string" && cursor.length <= 1_030
      ? /^(w|c|q|p(0|[1-9][0-9]{0,2})):([^\r\n]*)$/u.exec(cursor)
      : null;
  const index = match?.[2] !== undefined ? Number(match[2]) : undefined;
  if (match === null || (index !== undefined && index >= policies)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "cursor must be the previous page's next.",
    );
  }
  const tag = match[1];
  const privyCursor = match[3] ?? "";
  return {
    at:
      index !== undefined
        ? { phase: "policy", index }
        : tag === "w"
          ? { phase: "wallet" }
          : tag === "c"
            ? { phase: "change" }
            : { phase: "quorum" },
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
    kind:
      record.intentType === "KEY_QUORUM"
        ? "signers"
        : record.intentType === "CHANGE"
          ? "change"
          : "signature",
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
