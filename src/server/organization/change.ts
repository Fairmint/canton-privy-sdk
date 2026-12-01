/**
 * Organization changes: change an organization wallet's owner, its additional signers, or its policies and their rules,
 * approved by the organization's current signers through one Privy wallet, policy or rule intent. The signers
 * themselves (users, keys and threshold of the owning key quorum) change through `kind: "signers"` (signers.ts).
 */

import { CantonPrivyError } from "../../core/errors.js";
import { PRIVY_INTENT_MAX_TTL_MS } from "../../core/privy-limits.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { requireWalletKind, throwIfAborted } from "../../provider/seam.js";
import { validateRequiredString } from "../ledger-shared.js";
import {
  MAX_ADDITIONAL_SIGNERS,
  privyChangeRequest,
  readPolicyRule,
  readPolicyUpdate,
  readPrivyChangeRequest,
  sameResourceChange,
} from "../managed/change.js";
import { assertManagedWallet, sameStrings } from "../managed/records.js";
import type {
  ManagedSpec,
  ManagedWalletConfig,
  PrivyChangeIntentRecord,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumRecord,
  PrivyPolicyRule,
  PrivyResourceChange,
  PrivyServerWalletRecord,
  CantonPrivyServerWalletAdapter,
} from "../managed/types.js";
import type { PrivyAuthorizationRequest } from "../../core/wire-organization.js";
import {
  findManagedWallet,
  raceAbortSignal,
  resolveManagedWallet,
  validateKeyQuorumOwner,
} from "../managed/wallet.js";
import {
  type AdapterApproval,
  assertApproverSigned,
  assertApproverUnsigned,
  bindApprovalCredential,
  type CantonPrivyOrganizationApproval,
} from "./approval.js";
import {
  approvalCounts,
  authorizeAtPrivy,
  callIntentAdapter,
  callIntentAdapterRaw,
  type IntentAdapterMethod,
  listIntents,
  openedUnder,
  requestIntentAuthorization,
} from "./intent.js";
import {
  organizationSpec,
  hookApproval,
  readSignersApproval,
  requireFoundWallet,
  sameQuorum,
  supersedeIntents,
} from "./signers-intent.js";
import { signedMembers, terminal } from "./status.js";
import { MIN_ORGANIZATION_TTL_MS } from "./transaction.js";

/**
 * A change of an organization wallet's Privy resources, approved by its current signers (the owning key quorum, which
 * must own any policy the change acts on):
 *
 * - `owner`: the wallet's owner becomes another key quorum, `to` (declare it exactly as Privy holds it: its ID,
 *   threshold and every member; it is read from Privy and compared before the change is judged, opened or approved).
 *   The organization's current signers lose the wallet, its party and everything it holds to `to`, so
 *   `confirmOwnerChange: true` is required. Privy asks a policy's owner for every change of that policy, and an owner
 *   change moves only the wallet: every one of the wallet's policies must already be owned by `to` (move each first
 *   with `policyOwner`), or the change is refused, since the old signers would otherwise keep the policies that govern
 *   the new owner's wallet. To change the members of the same quorum, use `kind: "signers"`.
 * - `policyOwner`: one of the wallet's policies is owned by another key quorum from now on, `to` (checked against
 *   Privy as for `owner`; `confirmOwnerChange: true` required). The step before an `owner` change: once it applies,
 *   the organization's signers can no longer change that policy, `to` can.
 * - `additionalSigners`: the wallet's additional signers (key quorums that may sign without the owner) become exactly
 *   `signers` (`[]` removes them all), with no override policies. Each is declared exactly as Privy holds it (its ID,
 *   threshold and every member) and read from Privy and compared before the change is judged, opened or approved,
 *   as for `owner`: an additional signer signs for the wallet without the owner's threshold.
 * - `policy`: one of the wallet's policies gets a new `name` and/or a whole new rule set (`rules`, at least one rule).
 * - `rule.create`, `rule.update`, `rule.delete`: one rule of one of the wallet's policies.
 *
 * Policies and rules are changed through Privy intents the policy's owner approves: a change of a policy (or its rules
 * or owner) is refused unless Privy reports the policy owned by the organization's key quorum (as
 * `createPrivyNodeOrganizationQuorum` makes them), since Privy would ask someone else. Privy cannot
 * read a Canton transaction, so its policy is never the semantic check; a policy that denies every request stops the
 * organization signing until the signers approve another policy change.
 */
export type CantonPrivyOrganizationChange =
  | {
      readonly type: "owner";
      readonly to: PrivyKeyQuorumOwner;
      readonly confirmOwnerChange: true;
    }
  | {
      readonly type: "policyOwner";
      readonly policyId: string;
      readonly to: PrivyKeyQuorumOwner;
      readonly confirmOwnerChange: true;
    }
  | {
      readonly type: "additionalSigners";
      readonly signers: readonly PrivyKeyQuorumOwner[];
    }
  | {
      readonly type: "policy";
      readonly policyId: string;
      readonly name?: string;
      readonly rules?: readonly PrivyPolicyRule[];
    }
  | {
      readonly type: "rule.create";
      readonly policyId: string;
      readonly rule: PrivyPolicyRule;
    }
  | {
      readonly type: "rule.update";
      readonly policyId: string;
      readonly ruleId: string;
      readonly rule: PrivyPolicyRule;
    }
  | {
      readonly type: "rule.delete";
      readonly policyId: string;
      readonly ruleId: string;
    };

/**
 * What a change proposal leaves with the app, to store next to the proposal and pass back from any instance. It holds
 * no secret. `from` is the key quorum that approves it (the organization's signers when it was proposed).
 */
export interface CantonPrivyOrganizationChangeTicket {
  readonly version: 1;
  readonly kind: "change";
  readonly walletId: string;
  /** Privy's wallet, policy or rule intent. */
  readonly intentId: string;
  readonly from: PrivyKeyQuorumOwner;
  readonly change: CantonPrivyOrganizationChange;
  /**
   * Set on the tickets `recoverChanges` returns: Privy listed the intent, and nothing shows the app proposed it (anyone
   * holding the app secret can open one). Such an `owner` or `policyOwner` change carries no confirmation of the app's:
   * `approve` and `approvalRequest` refuse it until the app confirms the move through its own process and passes the
   * ticket without `recovered`. Every other call accepts it; `authorizeActor` sees it.
   */
  readonly recovered?: true;
}

/** Where a change stands. A rejected, expired, failed or dismissed one is thrown instead. */
export type CantonPrivyOrganizationChangeStatus =
  | {
      readonly status: "pending";
      readonly ticket: CantonPrivyOrganizationChangeTicket;
      readonly intentStatus: "pending" | "processing";
      readonly expiresAtMs: number;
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
      readonly ticket: CantonPrivyOrganizationChangeTicket;
      /**
       * For an `owner` change, the wallet's owner from now on (`ticket.change.to`, read back from Privy): store it as
       * the wallet's `keyQuorum` (only after this answer). Absent for every other change.
       */
      readonly keyQuorum?: PrivyKeyQuorumOwner;
      /** The pending intents an owner change rejected at Privy because they were opened under the old owner. */
      readonly supersededIntentIds: readonly string[];
    };

/** What a caller does to an organization change, as `authorizeActor` is asked. */
export type CantonPrivyOrganizationChangeAction =
  "propose" | "approve" | "reject" | "resume";

/** What a change's `authorizeActor` judges. */
export interface CantonPrivyOrganizationChangeActorInput {
  readonly action: CantonPrivyOrganizationChangeAction;
  readonly walletId: string;
  /** The signers that approve the change (for `propose`, the app's declaration). */
  readonly from: PrivyKeyQuorumOwner;
  readonly change: CantonPrivyOrganizationChange;
  /** Privy's intent, for every action but `propose`. */
  readonly intentId?: string;
  /**
   * For `approve`: whose approval it is (never the token or signature): a member of `from` whose access token the SDK
   * verified names them, the app's key, or a member's precomputed signature, which names no member.
   */
  readonly approval?:
    | { readonly userId: string }
    | { readonly authorizationKey: true }
    | { readonly signature: true };
  /** The ticket came from `recoverChanges` and the app has not confirmed it as its own (see the ticket's field). */
  readonly recovered?: true;
}

/** What every change call takes. */
export interface CantonPrivyOrganizationChangeOptions {
  /** A `server` wallet whose `keyQuorum` is the app's current declaration of the organization's signers. */
  readonly wallet: ManagedWalletConfig;
  /**
   * Required, deny by default: may the caller acting now take `action` on this change? The app's own policy goes here
   * (who may move the wallet to another owner, add an additional signer, or loosen a policy). Asked before any Privy
   * write; only exactly true allows, and false or a throw is `MANAGED_POLICY_DENIED`.
   */
  readonly authorizeActor: (
    input: CantonPrivyOrganizationChangeActorInput,
    options: { readonly signal?: AbortSignal },
  ) => boolean | Promise<boolean>;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/** The longest a change may wait for approval: 72 hours ({@link PRIVY_INTENT_MAX_TTL_MS}), Privy's longest expiry. */
export const ORGANIZATION_CHANGE_MAX_TTL_MS = PRIVY_INTENT_MAX_TTL_MS;

interface ChangeContext {
  readonly spec: ManagedSpec & { readonly keyQuorum: PrivyKeyQuorumOwner };
  readonly adapter: CantonPrivyServerWalletAdapter;
  readonly authorizeActor: CantonPrivyOrganizationChangeOptions["authorizeActor"];
  readonly now: () => number;
}

function openChange(
  options: CantonPrivyOrganizationChangeOptions,
  methods: readonly IntentAdapterMethod[],
): ChangeContext {
  requireWalletKind(options.wallet, "server");
  const spec = organizationSpec(options.wallet, methods);
  if (typeof options.authorizeActor !== "function") {
    throw invalid(
      "authorizeActor is required: the app's own decision who may change the organization's wallet and policies.",
    );
  }
  return {
    spec,
    adapter: spec.privy,
    authorizeActor: options.authorizeActor,
    now: options.now ?? Date.now,
  };
}

/** The options of a change proposal. */
export type ProposeCantonPrivyOrganizationChangeOptions =
  CantonPrivyOrganizationChangeOptions & {
    readonly change: CantonPrivyOrganizationChange;
    readonly ttlMs: number;
  };

/**
 * Proposes a change: checks it (refusing, before Privy is asked, anything that would leave the organization unable to
 * sign: an owner change without `confirmOwnerChange: true`, a policy without rules, a key quorum delete), checks Privy
 * holds the app's declaration now, asks `authorizeActor` for `propose`, then opens the Privy intent the current
 * signers approve. `ttlMs` (1 minute to 72 hours) is the intent's expiry.
 */
export async function proposeCantonPrivyOrganizationChange(
  options: ProposeCantonPrivyOrganizationChangeOptions,
): Promise<CantonPrivyOrganizationChangeStatus> {
  const ctx = openChange(options, [
    "createChangeIntent",
    "getIntent",
    "rejectIntent",
    "listIntents",
    ...preconditionMethods(options.change),
  ]);
  const { ttlMs, signal } = options;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_ORGANIZATION_TTL_MS ||
    ttlMs > ORGANIZATION_CHANGE_MAX_TTL_MS
  ) {
    throw invalid(
      "ttlMs must be an integer from 1 minute to 72 hours (Privy's longest intent expiry).",
    );
  }
  const from = ctx.spec.keyQuorum;
  const change = readChange(options.change, ctx.spec, from);
  // Privy holds the declaration now (WALLET_OWNERSHIP_MISMATCH otherwise), before the actor is asked or any intent made.
  const { wallet } = await resolveManagedWallet(ctx.spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  // The change can apply and leaves the organization able to sign: the target quorum as declared, the policies' owners.
  await assertChangePreconditions(
    ctx,
    from,
    change,
    "INVALID_SIGNING_REQUEST",
    signal,
  );
  if (
    change.type === "additionalSigners" &&
    sameStrings(signerIdsOf(change.signers), wallet.additionalSignerIds)
  ) {
    throw invalid("change.signers are the wallet's additional signers now.");
  }
  await authorizeChangeActor(
    ctx,
    { action: "propose", walletId: wallet.walletId, from, change },
    signal,
  );
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.createChangeIntent!.call(ctx.spec.privy, {
        change: resourceChange(change, wallet.walletId),
        expiresAtMs: ctx.now() + ttlMs,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy change intent could not be created.",
    "wallet",
  );
  const ticket: CantonPrivyOrganizationChangeTicket = Object.freeze({
    version: 1,
    kind: "change",
    walletId: wallet.walletId,
    intentId: record.intentId,
    from,
    change,
  });
  try {
    assertChangeIntentMatches(record, ticket);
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
  return changeStatus(ctx, ticket, record, signal);
}

/** The options of a change approval. */
export type ApproveCantonPrivyOrganizationChangeOptions =
  CantonPrivyOrganizationChangeOptions & {
    readonly ticket: CantonPrivyOrganizationChangeTicket;
    readonly approval: CantonPrivyOrganizationApproval;
  };

/**
 * One current signer's approval of a change, then its status (the approval that meets the threshold also adopts it).
 * `approval` is a member of `ticket.from`, which must still be the app's declaration (`STATE_CONFLICT` otherwise).
 * `authorizeActor` is asked for `approve` before Privy is asked anything; the intent is read and must be exactly the
 * ticket's change (`SIGNER_PARTY_MISMATCH` otherwise) before the approval is counted.
 */
export async function approveCantonPrivyOrganizationChange(
  options: ApproveCantonPrivyOrganizationChangeOptions,
): Promise<CantonPrivyOrganizationChangeStatus> {
  const ctx = openChange(options, [
    "getIntent",
    "authorizeIntent",
    "rejectIntent",
    "listIntents",
    ...preconditionMethods(
      isRecord(options.ticket) ? options.ticket["change"] : undefined,
    ),
  ]);
  const ticket = parseChangeTicket(options.ticket, ctx);
  assertConfirmedOwnerMove(ticket);
  const approval = readSignersApproval(ctx, ticket.from, options.approval);
  const { signal } = options;
  if (!("authorizationKey" in approval)) {
    await bindApprovalCredential(ctx.adapter, ctx.spec.privy, approval, signal);
  }
  await authorizeChangeActor(
    ctx,
    {
      ...actorBase(ticket),
      action: "approve",
      approval: hookApproval(approval),
    },
    signal,
  );
  const current = await readChangeIntent(ctx, ticket, signal);
  if (
    current.status !== "pending" ||
    !sameQuorum(ctx.spec.keyQuorum, ticket.from)
  ) {
    return changeStatus(ctx, ticket, current, signal);
  }
  if (!("authorizationKey" in approval)) {
    assertApproverUnsigned(current, approval.approver);
  }
  // Privy holds `from` now, and the wallet is the ticket's, before the approval is counted.
  const resolved = await resolveManagedWallet(ctx.spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  assertTicketWallet(resolved.wallet, ticket);
  // Checked again: the target quorum or a policy's owner may have changed since the proposal.
  await assertChangePreconditions(
    ctx,
    ticket.from,
    ticket.change,
    "STATE_CONFLICT",
    signal,
  );
  let approver: AdapterApproval;
  if (!("authorizationKey" in approval)) {
    approver = approval.adapter;
  } else {
    if (!resolved.appKeyIsQuorumMember) {
      throw invalid(
        "The app's authorization key is not a member of the wallet's key quorum.",
      );
    }
    approver = { authorizationKeyRef: resolved.authorizationKeyRef };
  }
  const record = await authorizeAtPrivy(signal, "wallet", async () => {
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
  return changeStatus(ctx, ticket, record, signal);
}

/** The options of a change's status. */
export type ResumeCantonPrivyOrganizationChangeOptions =
  CantonPrivyOrganizationChangeOptions & {
    readonly ticket: CantonPrivyOrganizationChangeTicket;
  };

/**
 * Reads a change from Privy and, once it executed, adopts it. `authorizeActor` is asked for `resume` first. A pending
 * change whose signers (`ticket.from`) are no longer the app's declaration was opened under the old signers: it is
 * rejected at Privy (cleanup that may fail) and answers `STATE_CONFLICT` as its final state. An executed owner change is
 * read back (the wallet must be owned by exactly `to`) and, adopted from the old declaration, rejects at Privy every
 * pending intent on the wallet, the old quorum and the policies opened before it (`supersededIntentIds`); executed
 * additional signers are read back too. Rejected, expired, failed or dismissed changes throw their final refusal.
 */
export async function resumeCantonPrivyOrganizationChange(
  options: ResumeCantonPrivyOrganizationChangeOptions,
): Promise<CantonPrivyOrganizationChangeStatus> {
  const ctx = openChange(options, [
    "getIntent",
    "rejectIntent",
    "listIntents",
    ...readBackMethods(
      isRecord(options.ticket) ? options.ticket["change"] : undefined,
    ),
  ]);
  const ticket = parseChangeTicket(options.ticket, ctx);
  const { signal } = options;
  await authorizeChangeActor(
    ctx,
    { ...actorBase(ticket), action: "resume" },
    signal,
  );
  const record = await readChangeIntent(ctx, ticket, signal);
  return changeStatus(ctx, ticket, record, signal);
}

/**
 * Rejects a pending change at Privy (with the app secret), so it can never apply. `authorizeActor` is asked for
 * `reject` first. An executed change is `STATE_CONFLICT` (already applied), as is any other end.
 */
export async function rejectCantonPrivyOrganizationChange(
  options: ResumeCantonPrivyOrganizationChangeOptions,
): Promise<void> {
  const ctx = openChange(options, ["getIntent", "rejectIntent"]);
  const ticket = parseChangeTicket(options.ticket, ctx);
  const { signal } = options;
  await authorizeChangeActor(
    ctx,
    { ...actorBase(ticket), action: "reject" },
    signal,
  );
  const current = await readChangeIntent(ctx, ticket, signal);
  const ended = (status: PrivyIntentStatus) =>
    new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      status === "executed"
        ? "The change was already applied at Privy."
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
  assertChangeIntentMatches(record, ticket);
  if (record.status !== "rejected") throw ended(record.status);
}

/**
 * The exact request a member signs to approve a change elsewhere, read from Privy's intent: it must be the ticket's
 * change, pending, and approved by the app's current declaration (`STATE_CONFLICT` otherwise), and the request itself
 * must ask for exactly that change (`SIGNER_PARTY_MISMATCH` otherwise). Asks no hook: approving is asked at `approve`.
 */
export async function changeApprovalRequest(
  options: ResumeCantonPrivyOrganizationChangeOptions,
): Promise<PrivyAuthorizationRequest> {
  const ctx = openChange(options, ["getIntent", "intentAuthorizationRequest"]);
  const ticket = parseChangeTicket(options.ticket, ctx);
  assertConfirmedOwnerMove(ticket);
  const { intent, request } = await requestIntentAuthorization(
    ctx.spec,
    ticket.intentId,
    ctx.now(),
    options.signal,
  );
  assertChangeIntentMatches(intent, ticket);
  if (
    intent.status !== "pending" ||
    !sameQuorum(ctx.spec.keyQuorum, ticket.from)
  ) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      intent.status !== "pending"
        ? `The Privy intent is ${intent.status}: there is nothing to approve.`
        : "The change was proposed under other signers than the wallet's declared ones; it can only be rejected.",
      { safeContext: { intentStatus: intent.status } },
    );
  }
  const asked = readPrivyChangeRequest({
    privyIntentType: intent.privyIntentType,
    method: request.input.method,
    url: request.input.url,
    body: request.input.body,
  });
  if (
    asked === undefined ||
    !sameResourceChange(asked, resourceChange(ticket.change, ticket.walletId))
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "wallet",
      "The Privy intent's request is not the ticket's change.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  return request;
}

/** The options of `server.organization(spec).recoverChanges()`. */
export interface RecoverCantonPrivyOrganizationChangesOptions {
  readonly wallet: ManagedWalletConfig;
  readonly signal?: AbortSignal;
}

/**
 * Finds the pending changes the app may hold no ticket for (an intent Privy created when the propose call failed after
 * it, or the ticket was never stored), as tickets to resume, approve or reject: every pending wallet intent on the
 * wallet and every pending intent on each of its policies that reads as a change of this wallet, opened under the
 * declared signers (`from`), with a change the SDK would propose (an owner target read from Privy; one Privy does not
 * hold is left out, as is an additional signer Privy does not hold). Each ticket is marked `recovered: true`: an owner or
 * policy owner change Privy lists carries no confirmation of the app's, so `approve` refuses it until the app confirms
 * the move through its own process and passes the ticket without `recovered`. Reads only: no `authorizeActor`, since
 * every call that acts on a ticket asks it. The wallet is found and checked as on opening. Server only.
 */
export async function recoverCantonPrivyOrganizationChanges(
  options: RecoverCantonPrivyOrganizationChangesOptions,
): Promise<readonly CantonPrivyOrganizationChangeTicket[]> {
  requireWalletKind(options.wallet, "server");
  const spec = organizationSpec(options.wallet, [
    "listIntents",
    "getKeyQuorum",
  ]);
  const ctx: ChangeContext = {
    spec,
    adapter: spec.privy,
    authorizeActor: () => false,
    now: Date.now,
  };
  const { signal } = options;
  const { wallet } = await resolveManagedWallet(spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  const from = spec.keyQuorum;
  const records = [
    ...(await listIntents(
      spec,
      { resourceId: wallet.walletId, intentType: "WALLET", status: "pending" },
      signal,
    )),
  ];
  for (const policyId of spec.policyIds) {
    records.push(
      ...(await listIntents(
        spec,
        { resourceId: policyId, status: "pending" },
        signal,
      )),
    );
  }
  const tickets: CantonPrivyOrganizationChangeTicket[] = [];
  for (const record of records) {
    if (
      record.intentType !== "CHANGE" ||
      !record.approvals.some((entry) => openedUnder(entry, from))
    ) {
      continue;
    }
    const change = await organizationChangeOf(
      ctx,
      record.change,
      wallet.walletId,
      signal,
    );
    if (change === undefined) continue;
    let checked: CantonPrivyOrganizationChange;
    try {
      checked = readChange(change, spec, from);
    } catch {
      continue;
    }
    const ticket: CantonPrivyOrganizationChangeTicket = Object.freeze({
      version: 1,
      kind: "change",
      walletId: wallet.walletId,
      intentId: record.intentId,
      from,
      change: checked,
      recovered: true,
    });
    try {
      assertChangeIntentMatches(record, ticket);
    } catch {
      continue;
    }
    tickets.push(ticket);
  }
  return Object.freeze(tickets);
}

/** A Privy request read back as the organization change the SDK proposes for it, or undefined (not this wallet's). */
async function organizationChangeOf(
  ctx: ChangeContext,
  change: PrivyResourceChange,
  walletId: string,
  signal: AbortSignal | undefined,
): Promise<unknown> {
  switch (change.type) {
    case "wallet.owner":
    case "policy.owner": {
      if (change.type === "wallet.owner" && change.walletId !== walletId) {
        return undefined;
      }
      const to = await heldQuorumOf(ctx, change.keyQuorumId, signal);
      if (to === undefined) return undefined;
      // The type requires the flag; the ticket's `recovered` makes approve ask the app's own confirmation.
      return change.type === "wallet.owner"
        ? { type: "owner", to, confirmOwnerChange: true }
        : {
            type: "policyOwner",
            policyId: change.policyId,
            to,
            confirmOwnerChange: true,
          };
    }
    case "wallet.additionalSigners": {
      if (change.walletId !== walletId) return undefined;
      const signers: PrivyKeyQuorumOwner[] = [];
      for (const id of change.signerIds) {
        const held = await heldQuorumOf(ctx, id, signal);
        if (held === undefined) return undefined;
        signers.push(held);
      }
      return { type: "additionalSigners", signers };
    }
    case "policy.update":
      return {
        type: "policy",
        policyId: change.policyId,
        ...(change.name !== undefined ? { name: change.name } : {}),
        ...(change.rules !== undefined ? { rules: change.rules } : {}),
      };
    case "rule.create":
    case "rule.update":
    case "rule.delete":
      return change;
  }
}

/** A key quorum as Privy holds it, as a declaration; undefined when Privy has none or it nests another quorum. */
async function heldQuorumOf(
  ctx: ChangeContext,
  keyQuorumId: string,
  signal: AbortSignal | undefined,
): Promise<PrivyKeyQuorumOwner | undefined> {
  const held = await readKeyQuorumAtPrivy(ctx, keyQuorumId, signal);
  if (held === null || (held.nestedKeyQuorumIds ?? []).length > 0) {
    return undefined;
  }
  return {
    keyQuorumId: held.keyQuorumId,
    threshold: held.threshold,
    userIds: held.userIds,
    authorizationPublicKeysDer: held.authorizationPublicKeysDer,
  };
}

/**
 * Refuses (`INVALID_SIGNING_REQUEST`) to approve a recovered owner or policy owner change: nothing shows the app proposed
 * or confirmed it. The app confirms it through its own process and passes the ticket without `recovered`.
 */
function assertConfirmedOwnerMove(
  ticket: CantonPrivyOrganizationChangeTicket,
): void {
  if (
    ticket.recovered === true &&
    (ticket.change.type === "owner" || ticket.change.type === "policyOwner")
  ) {
    throw invalid(
      "This owner change was recovered from Privy, not proposed by the app: confirm the move through the app's own process, then pass the ticket without recovered.",
    );
  }
}

/** The key quorum IDs of declared additional signers, in order. */
function signerIdsOf(signers: readonly PrivyKeyQuorumOwner[]): string[] {
  return signers.map((signer) => signer.keyQuorumId);
}

/** A stored change ticket, checked again: its shape, `from`, and the change against the wallet's policies. */
export function parseChangeTicket(
  value: unknown,
  ctx: Pick<ChangeContext, "spec">,
): CantonPrivyOrganizationChangeTicket {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "version",
      "kind",
      "walletId",
      "intentId",
      "from",
      "change",
      "recovered",
    ]) ||
    value["version"] !== 1 ||
    value["kind"] !== "change" ||
    (value["recovered"] !== undefined && value["recovered"] !== true)
  ) {
    throw invalid("The organization change ticket is invalid.");
  }
  const walletId = validateRequiredString(value["walletId"], "ticket.walletId");
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  const from = validateKeyQuorumOwner(value["from"], "ticket.from");
  const change = readChange(value["change"], ctx.spec, from);
  return Object.freeze({
    version: 1,
    kind: "change",
    walletId,
    intentId,
    from,
    change,
    ...(value["recovered"] === true ? { recovered: true as const } : {}),
  });
}

/**
 * A change as the app passes it, checked and copied in a fixed field order. `INVALID_SIGNING_REQUEST` for anything
 * else, and for a change that would leave the organization unable to sign: an owner change without
 * `confirmOwnerChange: true` or to the same quorum, a policy without rules, a key quorum delete.
 */
function readChange(
  value: unknown,
  spec: ManagedSpec,
  from: PrivyKeyQuorumOwner,
): CantonPrivyOrganizationChange {
  if (!isRecord(value)) throw invalid("change must be { type, ... }.");
  const policyId = (): string => {
    const id = validateRequiredString(value["policyId"], "change.policyId");
    if (!(spec.policyIds as readonly string[]).includes(id)) {
      throw invalid("change.policyId is not one of the wallet's policies.");
    }
    return id;
  };
  const ruleId = () => validateRequiredString(value["ruleId"], "change.ruleId");
  const type = value["type"];
  switch (type) {
    case "owner": {
      if (!hasOnlyKeys(value, ["type", "to", "confirmOwnerChange"])) break;
      if (value["confirmOwnerChange"] !== true) {
        throw invalid(
          "An owner change moves the wallet, its party and everything it holds away from the organization's signers: pass confirmOwnerChange: true.",
        );
      }
      const to = validateKeyQuorumOwner(value["to"], "change.to");
      if (to.keyQuorumId === from.keyQuorumId) {
        throw invalid(
          "change.to is the wallet's owning key quorum: change its members with kind signers.",
        );
      }
      if (
        to.userIds.length === 0 &&
        to.authorizationPublicKeysDer.length === 1 &&
        to.threshold === 1
      ) {
        throw invalid(
          "change.to must not be exactly one key and no users at threshold 1: Privy's wallet would read as a single-key owner, never an organization's.",
        );
      }
      return Object.freeze({ type, to, confirmOwnerChange: true });
    }
    case "policyOwner": {
      if (
        !hasOnlyKeys(value, ["type", "policyId", "to", "confirmOwnerChange"])
      ) {
        break;
      }
      if (value["confirmOwnerChange"] !== true) {
        throw invalid(
          "A policy owner change hands the policy to another key quorum, and the organization's signers can no longer change it: pass confirmOwnerChange: true.",
        );
      }
      const id = policyId();
      const to = validateKeyQuorumOwner(value["to"], "change.to");
      if (to.keyQuorumId === from.keyQuorumId) {
        throw invalid("change.to is the wallet's owning key quorum already.");
      }
      return Object.freeze({
        type,
        policyId: id,
        to,
        confirmOwnerChange: true,
      });
    }
    case "additionalSigners": {
      const signers = value["signers"];
      if (
        !hasOnlyKeys(value, ["type", "signers"]) ||
        !Array.isArray(signers) ||
        signers.length > MAX_ADDITIONAL_SIGNERS
      ) {
        throw invalid(
          `change.signers must be a list of at most ${String(MAX_ADDITIONAL_SIGNERS)} key quorums.`,
        );
      }
      const quorums = signers.map((signer: unknown) =>
        Object.freeze(validateKeyQuorumOwner(signer, "change.signers")),
      );
      const ids = signerIdsOf(quorums);
      if (
        new Set(ids).size !== ids.length ||
        ids.some((id) => /[\s/]/u.test(id))
      ) {
        throw invalid("change.signers must be distinct key quorums.");
      }
      return Object.freeze({ type, signers: Object.freeze(quorums) });
    }
    case "policy": {
      if (!hasOnlyKeys(value, ["type", "policyId", "name", "rules"])) break;
      const update = readPolicyUpdate(
        { policyId: policyId(), name: value["name"], rules: value["rules"] },
        "change",
      );
      return Object.freeze({
        type,
        policyId: update.policyId,
        ...(update.name !== undefined ? { name: update.name } : {}),
        ...(update.rules !== undefined ? { rules: update.rules } : {}),
      });
    }
    case "rule.create":
      if (!hasOnlyKeys(value, ["type", "policyId", "rule"])) break;
      return Object.freeze({
        type,
        policyId: policyId(),
        rule: readPolicyRule(value["rule"], "change.rule"),
      });
    case "rule.update":
      if (!hasOnlyKeys(value, ["type", "policyId", "ruleId", "rule"])) break;
      return Object.freeze({
        type,
        policyId: policyId(),
        ruleId: ruleId(),
        rule: readPolicyRule(value["rule"], "change.rule"),
      });
    case "rule.delete":
      if (!hasOnlyKeys(value, ["type", "policyId", "ruleId"])) break;
      return Object.freeze({ type, policyId: policyId(), ruleId: ruleId() });
    case "keyQuorum.delete":
    case "deleteKeyQuorum":
      throw invalid(
        "A key quorum delete is not an organization change: deleting the owning quorum leaves the wallet with no one who can sign, and any other quorum is not this organization's to approve.",
      );
    default:
      throw invalid(
        "change.type is owner, policyOwner, additionalSigners, policy, rule.create, rule.update or rule.delete.",
      );
  }
  throw invalid("change has a field its type does not take.");
}

/** The Privy request a change is, on this wallet. */
function resourceChange(
  change: CantonPrivyOrganizationChange,
  walletId: string,
): PrivyResourceChange {
  switch (change.type) {
    case "owner":
      return {
        type: "wallet.owner",
        walletId,
        keyQuorumId: change.to.keyQuorumId,
      };
    case "policyOwner":
      return {
        type: "policy.owner",
        policyId: change.policyId,
        keyQuorumId: change.to.keyQuorumId,
      };
    case "additionalSigners":
      return {
        type: "wallet.additionalSigners",
        walletId,
        signerIds: signerIdsOf(change.signers),
      };
    case "policy":
      return {
        type: "policy.update",
        policyId: change.policyId,
        ...(change.name !== undefined ? { name: change.name } : {}),
        ...(change.rules !== undefined ? { rules: change.rules } : {}),
      };
    case "rule.create":
    case "rule.update":
    case "rule.delete":
      return change;
  }
}

function actorBase(ticket: CantonPrivyOrganizationChangeTicket) {
  return {
    walletId: ticket.walletId,
    from: ticket.from,
    change: ticket.change,
    intentId: ticket.intentId,
    ...(ticket.recovered === true ? { recovered: true as const } : {}),
  };
}

/** The app's `authorizeActor`: exactly true, or `MANAGED_POLICY_DENIED` (its own error is not carried). */
async function authorizeChangeActor(
  ctx: ChangeContext,
  input: CantonPrivyOrganizationChangeActorInput,
  signal: AbortSignal | undefined,
): Promise<void> {
  const denied = () =>
    new CantonPrivyError(
      "MANAGED_POLICY_DENIED",
      "policy",
      "The caller may not change this organization's wallet or policies.",
      { safeContext: { action: input.action } },
    );
  throwIfAborted(signal, "policy");
  let allowed: unknown;
  try {
    allowed = await raceAbortSignal(
      () =>
        ctx.authorizeActor(
          Object.freeze({ ...input }),
          signal ? { signal } : {},
        ),
      signal,
      "policy",
    );
  } catch {
    throwIfAborted(signal, "policy");
    throw denied();
  }
  throwIfAborted(signal, "policy");
  if (allowed !== true) throw denied();
}

async function readChangeIntent(
  ctx: ChangeContext,
  ticket: CantonPrivyOrganizationChangeTicket,
  signal: AbortSignal | undefined,
): Promise<PrivyChangeIntentRecord> {
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.getIntent!.call(ctx.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent could not be read.",
    "wallet",
  );
  assertChangeIntentMatches(record, ticket);
  return record;
}

/**
 * The intent must be the ticket's change: the same ID, and a wallet, policy or rule intent whose request asks for
 * exactly the ticket's change on the ticket's wallet. `SIGNER_PARTY_MISMATCH` otherwise, before anything is approved,
 * rejected or adopted.
 */
function assertChangeIntentMatches(
  record: PrivyIntentRecord,
  ticket: CantonPrivyOrganizationChangeTicket,
): asserts record is PrivyChangeIntentRecord {
  const expected = resourceChange(ticket.change, ticket.walletId);
  if (
    record.intentType !== "CHANGE" ||
    record.intentId !== ticket.intentId ||
    record.privyIntentType !== privyChangeRequest(expected).privyIntentType ||
    !sameResourceChange(record.change, expected)
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "wallet",
      "The Privy intent is not this organization's change of the ticket.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
}

function assertTicketWallet(
  wallet: PrivyServerWalletRecord,
  ticket: CantonPrivyOrganizationChangeTicket,
): void {
  if (wallet.walletId !== ticket.walletId) {
    throw invalid("The organization change ticket names another wallet.");
  }
}

/** The status a change's intent stands at: pending, or executed (adopting it now), or the refusal. */
async function changeStatus(
  ctx: ChangeContext,
  ticket: CantonPrivyOrganizationChangeTicket,
  record: PrivyIntentRecord,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyOrganizationChangeStatus> {
  assertChangeIntentMatches(record, ticket);
  const { intentId } = ticket;
  const final = (
    code: "USER_REJECTED" | "SIGNING_REQUEST_EXPIRED" | "PRIVY_SIGNING_FAILED",
    message: string,
  ) =>
    terminal(
      new CantonPrivyError(code, "wallet", message, {
        safeContext: { intentId },
      }),
    );
  switch (record.status) {
    case "pending":
      if (!sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
        // Opened under other signers than the organization's now: it must never apply. The reject is cleanup.
        try {
          await callIntentAdapter(
            () =>
              ctx.adapter.rejectIntent!.call(ctx.spec.privy, {
                intentId,
                ...(signal ? { signal } : {}),
              }),
            signal,
            "Privy could not reject the intent.",
            "wallet",
          );
        } catch {
          throwIfAborted(signal, "wallet");
        }
        throw terminal(
          new CantonPrivyError(
            "STATE_CONFLICT",
            "state",
            "The change was proposed under other signers than the wallet's declared ones; it was closed. Propose it again.",
            { safeContext: { intentId } },
          ),
        );
      }
      return pending(ticket, record, "pending");
    case "processing":
      return pending(ticket, record, "processing");
    case "rejected":
      throw final("USER_REJECTED", "The change was rejected; nothing changed.");
    case "expired":
      throw final(
        "SIGNING_REQUEST_EXPIRED",
        "The change was not approved in time; nothing changed.",
      );
    case "failed":
    case "dismissed":
      throw final(
        "PRIVY_SIGNING_FAILED",
        `Privy ${record.status === "failed" ? "failed to apply" : "dismissed"} the change; nothing changed.`,
      );
    case "executed":
      break;
  }
  const code = record.actionStatusCode;
  if (code === undefined || code < 200 || code > 299) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy reported the change executed without a successful request.",
      { safeContext: { intentId } },
    );
  }
  const { change } = ticket;
  if (change.type === "owner") {
    // Already adopted (the declaration is `to`): answer again, idempotent.
    if (sameQuorum(ctx.spec.keyQuorum, change.to)) {
      await readBackOwner(ctx, ticket, change.to, signal);
      return executed(ticket, change.to, []);
    }
    await readBackOwner(ctx, ticket, change.to, signal);
    let superseded: readonly string[] = Object.freeze([]);
    if (sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
      superseded = await supersedeIntents(
        ctx.spec,
        [ticket.walletId, ticket.from.keyQuorumId, ...ctx.spec.policyIds],
        intentId,
        record.executedAtMs,
        signal,
      );
      await readBackOwner(ctx, ticket, change.to, signal);
    }
    return executed(ticket, change.to, superseded);
  }
  if (change.type === "additionalSigners") {
    const signerIds = signerIdsOf(change.signers);
    if (!sameStrings(ctx.spec.additionalSignerIds, signerIds)) {
      await readBackSigners(ctx, ticket, signerIds, signal);
    }
  }
  if (change.type === "policyOwner") {
    await readBackPolicyOwner(ctx, ticket, change, signal);
  }
  return executed(ticket, undefined, []);
}

function pending(
  ticket: CantonPrivyOrganizationChangeTicket,
  record: PrivyChangeIntentRecord,
  intentStatus: "pending" | "processing",
): CantonPrivyOrganizationChangeStatus {
  return Object.freeze({
    status: "pending",
    ticket,
    intentStatus,
    expiresAtMs: record.expiresAtMs,
    approvals: approvalCounts(record.approvals),
    signed: signedMembers(ticket.from, record.approvals),
    required: ticket.from.threshold,
  });
}

function executed(
  ticket: CantonPrivyOrganizationChangeTicket,
  keyQuorum: PrivyKeyQuorumOwner | undefined,
  supersededIntentIds: readonly string[],
): CantonPrivyOrganizationChangeStatus {
  return Object.freeze({
    status: "executed",
    ticket,
    ...(keyQuorum !== undefined ? { keyQuorum } : {}),
    supersededIntentIds: Object.freeze([...supersededIntentIds]),
  });
}

/**
 * The wallet read back after its owner change executed: owned by exactly `to`, every other check as on opening. Still
 * owned by `from` is Privy lagging (`PRIVY_INVALID_RESPONSE`, retryable); anything else is `WALLET_OWNERSHIP_MISMATCH`.
 */
async function readBackOwner(
  ctx: ChangeContext,
  ticket: CantonPrivyOrganizationChangeTicket,
  to: PrivyKeyQuorumOwner,
  signal: AbortSignal | undefined,
): Promise<void> {
  const found = await findManagedWallet(ctx.spec, signal);
  const wallet = requireFoundWallet(found.wallet);
  assertTicketWallet(wallet, ticket);
  const owner = wallet.ownerKeyQuorum;
  if (owner !== undefined && sameQuorum(owner, to)) {
    assertManagedWallet(wallet, {
      externalId: found.externalId,
      authorizationKey: found.authorizationKey,
      policyIds: ctx.spec.policyIds,
      keyQuorum: to,
      additionalSignerIds: ctx.spec.additionalSignerIds,
    });
    return;
  }
  if (owner !== undefined && sameQuorum(owner, ticket.from)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy reports the owner change executed but the wallet still has its old owner; try again.",
      { retryable: true, safeContext: { intentId: ticket.intentId } },
    );
  }
  throw new CantonPrivyError(
    "WALLET_OWNERSHIP_MISMATCH",
    "wallet",
    "The organization wallet is owned by neither the change's from nor its to; it is not adopted.",
    { safeContext: { intentId: ticket.intentId } },
  );
}

/**
 * The wallet read back after its additional signers changed: exactly `signerIds`. Still the declared ones is Privy
 * lagging (`PRIVY_INVALID_RESPONSE`, retryable); anything else is `WALLET_OWNERSHIP_MISMATCH`.
 */
async function readBackSigners(
  ctx: ChangeContext,
  ticket: CantonPrivyOrganizationChangeTicket,
  signerIds: readonly string[],
  signal: AbortSignal | undefined,
): Promise<void> {
  const found = await findManagedWallet(ctx.spec, signal);
  const wallet = requireFoundWallet(found.wallet);
  assertTicketWallet(wallet, ticket);
  if (sameStrings(wallet.additionalSignerIds, signerIds)) return;
  if (sameStrings(wallet.additionalSignerIds, ctx.spec.additionalSignerIds)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy reports the change executed but the wallet still has its old additional signers; try again.",
      { retryable: true, safeContext: { intentId: ticket.intentId } },
    );
  }
  throw new CantonPrivyError(
    "WALLET_OWNERSHIP_MISMATCH",
    "wallet",
    "The organization wallet's additional signers are neither the declared ones nor the change's.",
    { safeContext: { intentId: ticket.intentId } },
  );
}

/** The adapter reads a change's preconditions need, by its type (none for unreadable input: readChange refuses it). */
function preconditionMethods(change: unknown): IntentAdapterMethod[] {
  const type = isRecord(change) ? change["type"] : undefined;
  if (type === "owner") return ["getKeyQuorum", "getPolicy"];
  if (type === "policyOwner") return ["getKeyQuorum", "getPolicy"];
  if (type === "additionalSigners") return ["getKeyQuorum"];
  if (
    type === "policy" ||
    type === "rule.create" ||
    type === "rule.update" ||
    type === "rule.delete"
  ) {
    return ["getPolicy"];
  }
  return [];
}

/** The adapter reads adopting an executed change needs. */
function readBackMethods(change: unknown): IntentAdapterMethod[] {
  const type = isRecord(change) ? change["type"] : undefined;
  return type === "policyOwner" ? ["getPolicy"] : [];
}

/**
 * Refuses (with `code`: `INVALID_SIGNING_REQUEST` on propose, `STATE_CONFLICT` on approve) a change Privy could not
 * apply as approved, or that would leave the organization unable to sign or govern its wallet:
 *
 * - `owner`, `policyOwner`: `to` must be exactly the key quorum Privy holds (same threshold and members, canonical user
 *   IDs, no nested quorum), so the hook and the approvers never judge a declared membership that is not Privy's.
 * - `additionalSigners`: every one of `signers` likewise, since each signs for the wallet without the owner.
 * - `owner`: every one of the wallet's policies must be owned by `to` already; otherwise the old signers keep them.
 * - `policyOwner`, `policy`, `rule.*`: the policy must be owned by `from` (Privy asks the policy's owner to approve).
 */
async function assertChangePreconditions(
  ctx: ChangeContext,
  from: PrivyKeyQuorumOwner,
  change: CantonPrivyOrganizationChange,
  code: "INVALID_SIGNING_REQUEST" | "STATE_CONFLICT",
  signal: AbortSignal | undefined,
): Promise<void> {
  const refuse = (message: string, context: Record<string, string> = {}) =>
    new CantonPrivyError(
      code,
      code === "STATE_CONFLICT" ? "state" : "input",
      message,
      { safeContext: context },
    );
  const assertHeld = async (declared: PrivyKeyQuorumOwner, label: string) => {
    const held = await readKeyQuorumAtPrivy(ctx, declared.keyQuorumId, signal);
    if (held === null || !sameQuorum(held, declared)) {
      throw refuse(
        held === null
          ? `${label} names a key quorum Privy does not hold.`
          : `${label} is not the key quorum Privy holds: its threshold or members differ (or it nests another quorum).`,
        { keyQuorumId: declared.keyQuorumId },
      );
    }
  };
  if (change.type === "owner" || change.type === "policyOwner") {
    await assertHeld(change.to, "change.to");
  }
  if (change.type === "additionalSigners") {
    for (const signer of change.signers) {
      await assertHeld(signer, "change.signers");
    }
    return;
  }
  if (change.type === "owner") {
    for (const policyId of ctx.spec.policyIds) {
      const owner = await readPolicyOwner(ctx, policyId, signal);
      if (owner !== change.to.keyQuorumId) {
        throw refuse(
          "Every one of the wallet's policies must be owned by change.to before the wallet is: move each first with a policyOwner change, or the old signers keep the policies that govern the wallet.",
          { policyId },
        );
      }
    }
    return;
  }
  const owner = await readPolicyOwner(ctx, change.policyId, signal);
  if (owner !== from.keyQuorumId) {
    throw refuse(
      "The policy is not owned by the organization's key quorum: Privy would ask its owner, not these signers, to approve the change.",
      { policyId: change.policyId },
    );
  }
}

/** Privy's key quorum, through the adapter, or null when Privy has none. */
async function readKeyQuorumAtPrivy(
  ctx: ChangeContext,
  keyQuorumId: string,
  signal: AbortSignal | undefined,
): Promise<PrivyKeyQuorumRecord | null> {
  if (typeof ctx.adapter.getKeyQuorum !== "function") {
    throw invalid("wallet.privy must implement getKeyQuorum.");
  }
  const raw: unknown = await callIntentAdapterRaw(
    () =>
      ctx.adapter.getKeyQuorum!.call(ctx.spec.privy, {
        keyQuorumId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy's key quorum could not be read.",
    "wallet",
  );
  if (raw === null) return null;
  if (!isRecord(raw))
    throw invalidResponse("Privy returned an invalid key quorum.");
  const nested = raw["nestedKeyQuorumIds"];
  let owner: PrivyKeyQuorumOwner;
  try {
    owner = validateKeyQuorumOwner(
      {
        keyQuorumId: raw["keyQuorumId"],
        threshold: raw["threshold"],
        userIds: raw["userIds"],
        authorizationPublicKeysDer: raw["authorizationPublicKeysDer"],
      },
      "keyQuorum",
    );
  } catch {
    throw invalidResponse("Privy returned an invalid key quorum.");
  }
  if (
    owner.keyQuorumId !== keyQuorumId ||
    (nested !== undefined &&
      (!Array.isArray(nested) ||
        !nested.every((id: unknown) => typeof id === "string")))
  ) {
    throw invalidResponse("Privy returned another key quorum than asked.");
  }
  return {
    ...owner,
    nestedKeyQuorumIds: [...((nested ?? []) as string[])],
  };
}

/** A policy's owner at Privy (a key quorum ID), undefined when it has none; a policy Privy lacks is refused. */
async function readPolicyOwner(
  ctx: ChangeContext,
  policyId: string,
  signal: AbortSignal | undefined,
): Promise<string | undefined> {
  if (typeof ctx.adapter.getPolicy !== "function") {
    throw invalid("wallet.privy must implement getPolicy.");
  }
  const raw: unknown = await callIntentAdapterRaw(
    () =>
      ctx.adapter.getPolicy!.call(ctx.spec.privy, {
        policyId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy's policy could not be read.",
    "wallet",
  );
  if (raw === null) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "policy",
      "Privy holds none of the wallet's policy.",
      { safeContext: { policyId } },
    );
  }
  const ownerId = isRecord(raw) ? raw["ownerId"] : undefined;
  if (
    !isRecord(raw) ||
    raw["policyId"] !== policyId ||
    (ownerId !== undefined && (typeof ownerId !== "string" || !ownerId))
  ) {
    throw invalidResponse("Privy returned an invalid policy.");
  }
  return ownerId as string | undefined;
}

/**
 * A policy read back after its owner change executed: owned by exactly `to`. Still owned by `from` is Privy lagging
 * (`PRIVY_INVALID_RESPONSE`, retryable); anything else is `WALLET_OWNERSHIP_MISMATCH`.
 */
async function readBackPolicyOwner(
  ctx: ChangeContext,
  ticket: CantonPrivyOrganizationChangeTicket,
  change: { readonly policyId: string; readonly to: PrivyKeyQuorumOwner },
  signal: AbortSignal | undefined,
): Promise<void> {
  const owner = await readPolicyOwner(ctx, change.policyId, signal);
  if (owner === change.to.keyQuorumId) return;
  if (owner === ticket.from.keyQuorumId) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "policy",
      "Privy reports the policy owner change executed but the policy still has its old owner; try again.",
      { retryable: true, safeContext: { intentId: ticket.intentId } },
    );
  }
  throw new CantonPrivyError(
    "WALLET_OWNERSHIP_MISMATCH",
    "policy",
    "The policy is owned by neither the change's from nor its to.",
    { safeContext: { intentId: ticket.intentId, policyId: change.policyId } },
  );
}

function invalidResponse(message: string): CantonPrivyError {
  return new CantonPrivyError("PRIVY_INVALID_RESPONSE", "wallet", message);
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
