/**
 * Organization signers: change who approves for an organization wallet (its key quorum's users, keys and threshold),
 * approved by the current signers through a Privy key-quorum update intent.
 */

import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyOrganizationApprover } from "../../core/organization-types.js";
import type { CantonPrivyOrganizationChangeAction } from "../../core/policy-types.js";
import { PRIVY_INTENT_MAX_TTL_MS } from "../../core/privy-limits.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { requireWalletKind } from "../../provider/seam.js";
import { assertManagedWallet } from "../managed/records.js";
import type {
  ManagedWalletConfig,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumUpdateIntentRecord,
} from "../managed/types.js";
import {
  findManagedWallet,
  resolveManagedWallet,
  validateKeyQuorumOwner,
} from "../managed/wallet.js";
import { authorizeAtPrivy, callIntentAdapter, listIntents } from "./intent.js";
import {
  assertSignersIntentMatches,
  assertSignersWallet,
  authorizeSignersActor,
  openSigners,
  organizationSpec,
  parseSignersTicket,
  hookApprover,
  readSignersApproval,
  readSignersIntent,
  attributeLostWalletApproval,
  refuseMisattributedWalletApproval,
  refuseFinalSignatureApproval,
  refuseUncheckedApproval,
  requireFoundWallet,
  sameQuorum,
  signersStatus,
  updateTarget,
} from "./signers-intent.js";
import {
  type AdapterApproval,
  approvalAttribution,
  assertApproverSigned,
  assertApproverUnsigned,
  bindApprovalCredential,
  serializeApproval,
} from "./approval.js";
import {
  type CantonPrivyOrganizationApproval,
  MIN_ORGANIZATION_TTL_MS,
} from "./transaction.js";

/**
 * The key quorum an organization moves to: its whole end state, every user and key member and the threshold (the
 * quorum ID stays the same). The SDK enforces no signer policy: whether a single signer, a threshold of one or the
 * app's key as a member is acceptable is the app's call, through `authorizeActor`. A single signer (or a threshold
 * every member must meet) is discouraged: losing one signer then loses the wallet, its party and everything it holds,
 * since the party's key can never be rotated.
 */
export interface CantonPrivyOrganizationSigners {
  /** How many members must approve each signature (Privy's `authorization_threshold`), from 1 to the member count. */
  readonly threshold: number;
  /** The Privy user IDs (DIDs) that are members. */
  readonly userIds: readonly string[];
  /** The P-256 authorization keys that are members, SPKI DER base64 (the app's own key, when it is one). */
  readonly authorizationPublicKeysDer: readonly string[];
}

/**
 * What a signers proposal leaves with the app, to store next to the proposal and pass back from any instance. It holds
 * no secret. `from` is the key quorum the app declared when it proposed, `to` the one it moves to (same quorum ID).
 */
export interface CantonPrivyOrganizationSignersTicket {
  readonly version: 1;
  readonly kind: "signers";
  readonly walletId: string;
  /** Privy's key-quorum update intent. */
  readonly intentId: string;
  readonly from: PrivyKeyQuorumOwner;
  readonly to: PrivyKeyQuorumOwner;
}

/** Where a signers change stands. A rejected, expired, failed or dismissed one is thrown instead. */
export type CantonPrivyOrganizationSignersStatus =
  | {
      readonly status: "pending";
      readonly ticket: CantonPrivyOrganizationSignersTicket;
      /** Privy's status: `pending` (waiting for approvals) or `processing` (applying the update). */
      readonly intentStatus: "pending" | "processing";
      /** When Privy's intent expires, in Unix milliseconds. */
      readonly expiresAtMs: number;
      /** Per quorum Privy asks, its threshold and the approvals it has so far. */
      readonly approvals: readonly {
        readonly threshold: number;
        readonly approved: number;
      }[];
      /** How many members of `ticket.from` signed, counted canonically. */
      readonly signed: number;
      /** `ticket.from`'s threshold. */
      readonly required: number;
    }
  | {
      readonly status: "executed";
      readonly ticket: CantonPrivyOrganizationSignersTicket;
      /**
       * `ticket.to`, read back from Privy through the wallet: from now on the wallet's `keyQuorum`. Store it as the
       * organization's declaration (and only after this answer).
       */
      readonly keyQuorum: PrivyKeyQuorumOwner;
      /**
       * The pending intents this adoption rejected at Privy because they were opened under the old signers (on the
       * wallet, its key quorum and its policies): other proposals of the organization, which must be proposed again.
       * Empty when the app's declaration was already `to`.
       */
      readonly supersededIntentIds: readonly string[];
    };

/** What a signers change's `authorizeActor` judges. */
export interface OrganizationSignersHookInput {
  readonly action: CantonPrivyOrganizationChangeAction;
  readonly walletId: string;
  /** The signers now (for `propose`, the app's declaration). */
  readonly from: PrivyKeyQuorumOwner;
  /** The signers proposed. */
  readonly to: PrivyKeyQuorumOwner;
  /** Privy's intent, for every action but `propose`. */
  readonly intentId?: string;
  /** For `approve`: whose approval it is (never the token or signature). */
  readonly approver?: CantonPrivyOrganizationApprover;
}

/** What every signers call takes. */
export interface CantonPrivyOrganizationSignersOptions {
  /**
   * A `server` wallet whose `keyQuorum` is the app's current declaration of the organization's signers, and an
   * adapter with the intent methods (`createKeyQuorumUpdateIntent`, `getIntent`, `authorizeIntent`, `rejectIntent`,
   * `listIntents`, as each call needs them).
   */
  readonly wallet: ManagedWalletConfig;
  /**
   * Required, deny by default: may the caller acting now take `action`? The app's own signer policy goes here (who may
   * propose, approve or reject, a minimum threshold, a backup signer, whether a member may veto their own removal).
   * Asked before any Privy write; only exactly true allows, and false or a throw is `MANAGED_POLICY_DENIED`. Privy
   * checks only that each approval is a member's.
   */
  readonly authorizeActor: (
    input: OrganizationSignersHookInput,
    options: { readonly signal?: AbortSignal },
  ) => boolean | Promise<boolean>;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/**
 * The longest a signers change may wait for approval: 72 hours ({@link PRIVY_INTENT_MAX_TTL_MS}). Nothing on the ledger
 * bounds it; Privy honoured a 72-hour intent `request_expiry` on DevNet and refused 7 days with HTTP 400.
 */
export const ORGANIZATION_SIGNERS_MAX_TTL_MS = PRIVY_INTENT_MAX_TTL_MS;

/** The options of `server.organization(spec).propose({ kind: "signers" })`. */
export type ProposeCantonPrivyOrganizationSignersOptions =
  CantonPrivyOrganizationSignersOptions & {
    readonly to: CantonPrivyOrganizationSigners;
    readonly ttlMs: number;
  };

/**
 * Proposes a change of an organization wallet's signers (users, keys and threshold): checks Privy holds the app's
 * declaration (`wallet.keyQuorum`) now, asks `authorizeActor` for `propose`, then creates Privy's key-quorum update
 * intent with the whole end state, which the current signers approve in their own time (Privy's dashboard, or
 * `server.organization(spec).approve()`). Server only.
 *
 * `ttlMs` (from 1 minute to 72 hours) is the intent's expiry. Refused before Privy is asked: a `to` equal to the current
 * signers, invalid members or threshold, and a quorum of exactly one key and no users at threshold 1 (Privy's wallet
 * then reads as a single-key owner, which an organization wallet can never adopt). Returns `pending` with the ticket to
 * store; the change applies at Privy once the current quorum's threshold approved it. Keep the declaration (`from`)
 * until a call answers `executed`.
 */
export async function proposeCantonPrivyOrganizationSigners(
  options: ProposeCantonPrivyOrganizationSignersOptions,
): Promise<CantonPrivyOrganizationSignersStatus> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const ctx = openSigners(options, [
    "createKeyQuorumUpdateIntent",
    "getIntent",
    "rejectIntent",
    "listIntents",
  ]);
  const { ttlMs } = options;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_ORGANIZATION_TTL_MS ||
    ttlMs > ORGANIZATION_SIGNERS_MAX_TTL_MS
  ) {
    throw invalid(
      "ttlMs must be an integer from 1 minute to 72 hours (Privy's longest intent expiry).",
    );
  }
  const to: unknown = options.to;
  if (
    !isRecord(to) ||
    !hasOnlyKeys(to, ["threshold", "userIds", "authorizationPublicKeysDer"])
  ) {
    throw invalid(
      "to must be { threshold, userIds, authorizationPublicKeysDer }.",
    );
  }
  const from = ctx.spec.keyQuorum;
  const target = validateKeyQuorumOwner(
    { ...to, keyQuorumId: from.keyQuorumId },
    "to",
  );
  if (
    target.userIds.length === 0 &&
    target.authorizationPublicKeysDer.length === 1 &&
    target.threshold === 1
  ) {
    throw invalid(
      "to must not be exactly one key and no users at threshold 1: Privy's wallet would read as a single-key owner, never an organization's.",
    );
  }
  if (sameQuorum(target, from)) {
    throw invalid("to is the wallet's current signers.");
  }
  const { signal } = options;
  // Privy holds the declaration now (WALLET_OWNERSHIP_MISMATCH otherwise), before the actor is asked or any intent made.
  const { wallet } = await resolveManagedWallet(ctx.spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  await authorizeSignersActor(
    ctx,
    { action: "propose", walletId: wallet.walletId, from, to: target },
    signal,
  );
  const expiresAtMs = ctx.now() + ttlMs;
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.createKeyQuorumUpdateIntent!.call(ctx.spec.privy, {
        keyQuorumId: target.keyQuorumId,
        threshold: target.threshold,
        userIds: [...target.userIds],
        authorizationPublicKeysDer: [...target.authorizationPublicKeysDer],
        expiresAtMs,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy key-quorum intent could not be created.",
    "wallet",
  );
  const ticket: CantonPrivyOrganizationSignersTicket = Object.freeze({
    version: 1,
    kind: "signers",
    walletId: wallet.walletId,
    intentId: record.intentId,
    from,
    to: target,
  });
  try {
    assertSignersIntentMatches(record, ticket);
  } catch (error) {
    // Not the change asked for: it must never be approved. Best effort; the refusal stands either way.
    try {
      await ctx.adapter.rejectIntent!.call(ctx.spec.privy, {
        intentId: record.intentId,
      });
    } catch {
      // The intent stays as Privy has it; the app never received a ticket for it.
    }
    throw error;
  }
  return signersStatus(ctx, ticket, record, signal);
}

/** The options of `server.organization(spec).approve()`. */
export type ApproveCantonPrivyOrganizationSignersOptions =
  CantonPrivyOrganizationSignersOptions & {
    readonly ticket: CantonPrivyOrganizationSignersTicket;
    readonly approval: CantonPrivyOrganizationApproval;
  };

/**
 * One current signer's approval of a signers change, then `server.organization(spec).status()`'s answer (so the
 * approval that meets the threshold also adopts the change). `approval` is a member of `ticket.from`: a user's Privy
 * access token (`{ userId, jwt }`; a member being added cannot approve their own addition), a user's signature
 * (`{ userId, signature, timestamp }`) or the app's key (`{ authorizationKey: true }`, only when it is a member). A
 * signature Privy counts as another member's than `userId` is refused (`APPROVAL_ATTRIBUTION_MISMATCH`, the intent
 * rejected while pending). Privy applies the change itself once the threshold is met, so a signature approval that
 * could meet it (the current members' approvals counted canonically from the intent read just before) is refused before
 * Privy is asked (`INVALID_SIGNING_REQUEST`, outcome `not-submitted`): the final approval is a token or the app's key,
 * which the SDK binds to its member before relay. `authorizeActor` is asked for `approve` before Privy is asked
 * anything; the intent is read and must be exactly the ticket's change (`SIGNER_PARTY_MISMATCH` otherwise)
 * before the approval is counted. The token goes to the adapter only. Server only.
 */
export async function approveCantonPrivyOrganizationSigners(
  options: ApproveCantonPrivyOrganizationSignersOptions,
): Promise<CantonPrivyOrganizationSignersStatus> {
  const ctx = openSigners(options, [
    "getIntent",
    "authorizeIntent",
    "rejectIntent",
    "listIntents",
  ]);
  const ticket = parseSignersTicket(options.ticket, ctx, true);
  const approval = readSignersApproval(ctx, ticket.from, options.approval);
  const { signal } = options;
  if (!("authorizationKey" in approval)) {
    await bindApprovalCredential(ctx.adapter, ctx.spec.privy, approval, signal);
  }
  await authorizeSignersActor(
    ctx,
    {
      action: "approve",
      walletId: ticket.walletId,
      from: ticket.from,
      to: ticket.to,
      intentId: ticket.intentId,
      approver: hookApprover(approval),
    },
    signal,
  );
  // One approval of the intent at a time in this process, so Privy's answer differs from this read by it alone.
  const record = await serializeApproval(ticket.intentId, async () => {
    const current = await readSignersIntent(ctx, ticket, signal);
    if (current.status !== "pending") return current;
    await refuseUncheckedApproval(ctx, current, "signers change");
    return countSignersApproval(ctx, ticket, approval, current, signal);
  });
  return signersStatus(ctx, ticket, record, signal);
}

/** Counts one approval of a pending signers change at Privy (see {@link approveCantonPrivyOrganizationSigners}). */
async function countSignersApproval(
  ctx: Parameters<typeof readSignersIntent>[0],
  ticket: CantonPrivyOrganizationSignersTicket,
  approval: ReturnType<typeof readSignersApproval>,
  current: PrivyKeyQuorumUpdateIntentRecord,
  signal: AbortSignal | undefined,
): Promise<PrivyKeyQuorumUpdateIntentRecord> {
  if (!("authorizationKey" in approval)) {
    assertApproverUnsigned(current, approval.approver);
  }
  if (!sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "The wallet's declared signers are not the ticket's from: an approval counts only while the change is pending under them.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  // Privy applies the change itself once the threshold is met: a signature that could meet it is refused unrelayed.
  refuseFinalSignatureApproval(current, ticket.from, approval);
  // Privy holds `from` now, and the wallet is the ticket's, before the approval is counted.
  const resolved = await resolveManagedWallet(ctx.spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  assertSignersWallet(resolved.wallet, ticket);
  let approver: AdapterApproval;
  if (!("authorizationKey" in approval)) {
    approver = approval.adapter;
  } else {
    if (!resolved.appKeyIsQuorumMember) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The app's authorization key is not a member of the wallet's key quorum.",
      );
    }
    approver = { authorizationKeyRef: resolved.authorizationKeyRef };
  }
  let record: PrivyIntentRecord;
  try {
    record = await authorizeAtPrivy(signal, "wallet", async () => {
      const answer = await callIntentAdapter(
        () =>
          ctx.adapter.authorizeIntent!.call(ctx.spec.privy, {
            intentId: ticket.intentId,
            ...approver,
            ...(signal ? { signal } : {}),
          }),
        signal,
        "Privy could not record the approval.",
        "wallet",
      );
      if (!("authorizationKey" in approval)) {
        assertApproverSigned(answer, approval.approver, "wallet");
      }
      return answer;
    });
  } catch (error) {
    // The answer is lost: Privy may have counted the approval all the same. Attributed from a fresh read.
    if ("authorizationKey" in approval) throw error;
    return attributeLostWalletApproval(
      ctx,
      ticket.intentId,
      current,
      approval.approver,
      () => readSignersIntent(ctx, ticket, undefined),
      error,
      "signers change",
    );
  }
  if (
    !("authorizationKey" in approval) &&
    approvalAttribution(current, record, approval.approver) === "mismatch"
  ) {
    return refuseMisattributedWalletApproval(
      ctx,
      ticket.intentId,
      record,
      "signers change",
    );
  }
  assertSignersIntentMatches(record, ticket);
  return record;
}

/** The options of `server.organization(spec).status()`. */
export type ResumeCantonPrivyOrganizationSignersOptions =
  CantonPrivyOrganizationSignersOptions & {
    readonly ticket: CantonPrivyOrganizationSignersTicket;
  };

/**
 * Reads a signers change from Privy and, once it executed, adopts it: Privy's update must have succeeded and the
 * wallet, read back from Privy, must be owned by exactly `ticket.to` (every other wallet check as on opening). Server
 * only; any instance can resume any ticket. `authorizeActor` is asked for `resume` first.
 *
 * Adopting from the old declaration (`wallet.keyQuorum` equal to `ticket.from`) first rejects at Privy every pending
 * intent on the wallet, its key quorum and its policies (`supersededIntentIds`), since whether Privy still counts an
 * approval a removed member gave an earlier intent is unverified; the wallet is then read back again. Store `keyQuorum`
 * only after this answer. A resume with `wallet.keyQuorum` already `ticket.to` answers `executed` again (idempotent).
 *
 * Returns `pending` until then (only while the declaration is `ticket.from`), or `executed`. Throws `USER_REJECTED`,
 * `SIGNING_REQUEST_EXPIRED` or `PRIVY_SIGNING_FAILED` (`failed` or `dismissed`) for an intent that ended unapplied: the
 * signers are unchanged, keep `from`. Executed while Privy still reports `from` is `PRIVY_INVALID_RESPONSE`
 * (retryable); a wallet owned by neither is `WALLET_OWNERSHIP_MISMATCH` and is never adopted. A declaration that is
 * neither `from` nor `to` is `STATE_CONFLICT`.
 */
export async function resumeCantonPrivyOrganizationSigners(
  options: ResumeCantonPrivyOrganizationSignersOptions,
): Promise<CantonPrivyOrganizationSignersStatus> {
  const ctx = openSigners(options, [
    "getIntent",
    "rejectIntent",
    "listIntents",
  ]);
  const ticket = parseSignersTicket(options.ticket, ctx, true);
  const { signal } = options;
  await authorizeSignersActor(
    ctx,
    {
      action: "resume",
      walletId: ticket.walletId,
      from: ticket.from,
      to: ticket.to,
      intentId: ticket.intentId,
    },
    signal,
  );
  const record = await readSignersIntent(ctx, ticket, signal);
  return signersStatus(ctx, ticket, record, signal);
}

/** The options of `server.organization(spec).reject()`. */
export type RejectCantonPrivyOrganizationSignersOptions =
  CantonPrivyOrganizationSignersOptions & {
    readonly ticket: CantonPrivyOrganizationSignersTicket;
  };

/**
 * Rejects a pending signers change at Privy (with the app secret), so it can never apply. `authorizeActor` is asked for
 * `reject` first (who may reject, and whether one member may veto alone, is the app's call: Privy lets the app secret
 * reject any pending intent). The ticket's intent must be exactly its change on the declared quorum; the declaration may
 * have moved on, so a stale proposal can still be cleaned up. An executed change is `STATE_CONFLICT` (already applied:
 * resume it to adopt), as is any other end. Server only.
 */
export async function rejectCantonPrivyOrganizationSigners(
  options: RejectCantonPrivyOrganizationSignersOptions,
): Promise<void> {
  const ctx = openSigners(options, ["getIntent", "rejectIntent"]);
  const ticket = parseSignersTicket(options.ticket, ctx, false);
  const { signal } = options;
  await authorizeSignersActor(
    ctx,
    {
      action: "reject",
      walletId: ticket.walletId,
      from: ticket.from,
      to: ticket.to,
      intentId: ticket.intentId,
    },
    signal,
  );
  const current = await readSignersIntent(ctx, ticket, signal);
  const ended = (status: PrivyIntentStatus) =>
    new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      status === "executed"
        ? "The signers change was already applied at Privy; resume it to adopt it."
        : `The Privy intent is ${status} and can no longer be rejected.`,
      { safeContext: { intentId: ticket.intentId } },
    );
  if (current.status !== "pending") throw ended(current.status);
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.rejectIntent!.call(ctx.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy could not reject the intent.",
    "wallet",
  );
  assertSignersIntentMatches(record, ticket);
  if (record.status !== "rejected") throw ended(record.status);
}

/** The options of `server.organization(spec).recoverSigners()`. */
export interface RecoverCantonPrivyOrganizationSignersOptions {
  readonly wallet: ManagedWalletConfig;
  readonly signal?: AbortSignal;
}

/**
 * Finds the signers changes the app has no ticket for (an intent created but never stored, or a change Privy applied
 * that the app never recorded), as tickets to resume or reject. Reads only: no `authorizeActor`, since every call that
 * acts on a ticket asks it. Server only.
 *
 * The wallet is found and checked as on opening, except its owner quorum, which must be the declared quorum ID. When
 * Privy's signers are the declaration, the answer is every pending (or processing) whole-state update intent on that
 * quorum. When they differ, it is the executed update whose end state is Privy's signers now (`from` is the
 * declaration): resume it to adopt them, which supersedes the rest; no such update is `WALLET_OWNERSHIP_MISMATCH`, a
 * change made outside this SDK, for a person to look at.
 */
export async function recoverCantonPrivyOrganizationSigners(
  options: RecoverCantonPrivyOrganizationSignersOptions,
): Promise<readonly CantonPrivyOrganizationSignersTicket[]> {
  requireWalletKind(options.wallet, "server");
  const spec = organizationSpec(options.wallet, ["listIntents"]);
  const declared = spec.keyQuorum;
  const { signal } = options;
  const found = await findManagedWallet(spec, signal);
  const wallet = requireFoundWallet(found.wallet);
  const owner = wallet.ownerKeyQuorum;
  let current: PrivyKeyQuorumOwner | undefined;
  if (
    owner !== undefined &&
    owner.keyQuorumId === declared.keyQuorumId &&
    (owner.nestedKeyQuorumIds ?? []).length === 0
  ) {
    try {
      current = validateKeyQuorumOwner({
        keyQuorumId: owner.keyQuorumId,
        threshold: owner.threshold,
        userIds: owner.userIds,
        authorizationPublicKeysDer: owner.authorizationPublicKeysDer,
      });
    } catch {
      current = undefined;
    }
  }
  if (current === undefined) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The organization wallet is not owned by the declared key quorum.",
    );
  }
  assertManagedWallet(wallet, {
    externalId: found.externalId,
    authorizationKey: found.authorizationKey,
    policyIds: spec.policyIds,
    keyQuorum: current,
    additionalSignerIds: spec.additionalSignerIds,
  });
  const unchanged = sameQuorum(current, declared);
  const records = await listIntents(
    spec,
    {
      resourceId: declared.keyQuorumId,
      intentType: "KEY_QUORUM",
      status: unchanged ? "pending" : "executed",
    },
    signal,
  );
  const tickets: CantonPrivyOrganizationSignersTicket[] = [];
  for (const record of records) {
    if (
      record.intentType !== "KEY_QUORUM" ||
      record.keyQuorumId !== declared.keyQuorumId
    ) {
      continue;
    }
    const target = updateTarget(record);
    if (target === undefined || sameQuorum(target, declared)) continue;
    const ticket: CantonPrivyOrganizationSignersTicket = Object.freeze({
      version: 1,
      kind: "signers",
      walletId: wallet.walletId,
      intentId: record.intentId,
      from: declared,
      to: target,
    });
    if (unchanged) {
      if (record.status === "pending" || record.status === "processing") {
        tickets.push(ticket);
      }
    } else if (record.status === "executed" && sameQuorum(target, current)) {
      return Object.freeze([ticket]);
    }
  }
  if (!unchanged) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "Privy's signers differ from the declaration, and no executed signers change explains it.",
    );
  }
  return Object.freeze(tickets);
}
