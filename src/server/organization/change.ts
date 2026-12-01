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
  type CantonPrivyOrganizationApproval,
} from "./approval.js";
import {
  approvalCounts,
  authorizeAtPrivy,
  callIntentAdapter,
  type IntentAdapterMethod,
  requestIntentAuthorization,
} from "./intent.js";
import {
  organizationSpec,
  readSignersApproval,
  requireFoundWallet,
  sameQuorum,
  supersedeIntents,
} from "./signers-intent.js";
import { signedMembers, terminal } from "./status.js";
import { MIN_ORGANIZATION_TTL_MS } from "./transaction.js";

/**
 * A change of an organization wallet's Privy resources, approved by its current signers (the owning key quorum):
 *
 * - `owner`: the wallet's owner becomes another key quorum, `to` (declare it exactly as Privy holds it: its ID,
 *   threshold and every member). The organization's current signers lose the wallet, its party and everything it holds
 *   to `to`, so `confirmOwnerChange: true` is required. To change the members of the same quorum, use
 *   `kind: "signers"`.
 * - `additionalSigners`: the wallet's additional signers (key quorums that may sign without the owner) become exactly
 *   `signerIds` (`[]` removes them all), with no override policies.
 * - `policy`: one of the wallet's policies gets a new `name` and/or a whole new rule set (`rules`, at least one rule).
 * - `rule.create`, `rule.update`, `rule.delete`: one rule of one of the wallet's policies.
 *
 * Policies and rules are changed through Privy intents the policy's owner approves: an organization's policies must be
 * owned by its key quorum (as `createPrivyNodeOrganizationQuorum` makes them), or Privy asks someone else. Privy cannot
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
      readonly type: "additionalSigners";
      readonly signerIds: readonly string[];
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
  /** For `approve`: whose approval it is, a member of `from` (never the token). */
  readonly approval?:
    { readonly userId: string } | { readonly authorizationKey: true };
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
  if (
    change.type === "additionalSigners" &&
    sameStrings(change.signerIds, wallet.additionalSignerIds)
  ) {
    throw invalid("change.signerIds are the wallet's additional signers now.");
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
  ]);
  const ticket = parseChangeTicket(options.ticket, ctx);
  const approval = readSignersApproval(ctx, ticket.from, options.approval);
  const { signal } = options;
  await authorizeChangeActor(
    ctx,
    {
      ...actorBase(ticket),
      action: "approve",
      approval:
        "userId" in approval
          ? { userId: approval.userId }
          : { authorizationKey: true },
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
  if ("userId" in approval) {
    assertApproverUnsigned(current, { kind: "user", userId: approval.userId });
  }
  // Privy holds `from` now, and the wallet is the ticket's, before the approval is counted.
  const resolved = await resolveManagedWallet(ctx.spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  assertTicketWallet(resolved.wallet, ticket);
  let approver: AdapterApproval;
  if ("userId" in approval) {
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
    if ("userId" in approval) {
      assertApproverSigned(
        answer,
        { kind: "user", userId: approval.userId },
        "wallet",
      );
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
  const ctx = openChange(options, ["getIntent", "rejectIntent", "listIntents"]);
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
    ]) ||
    value["version"] !== 1 ||
    value["kind"] !== "change"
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
    case "additionalSigners": {
      const signerIds = value["signerIds"];
      if (
        !hasOnlyKeys(value, ["type", "signerIds"]) ||
        !Array.isArray(signerIds) ||
        signerIds.length > MAX_ADDITIONAL_SIGNERS
      ) {
        throw invalid(
          `change.signerIds must be a list of at most ${String(MAX_ADDITIONAL_SIGNERS)} key quorum IDs.`,
        );
      }
      const ids = signerIds.map((id: unknown) =>
        validateRequiredString(id, "change.signerIds"),
      );
      if (
        new Set(ids).size !== ids.length ||
        ids.some((id) => /[\s/]/u.test(id))
      ) {
        throw invalid("change.signerIds must be distinct key quorum IDs.");
      }
      return Object.freeze({ type, signerIds: Object.freeze(ids) });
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
        "change.type is owner, additionalSigners, policy, rule.create, rule.update or rule.delete.",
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
    case "additionalSigners":
      return {
        type: "wallet.additionalSigners",
        walletId,
        signerIds: change.signerIds,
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
  if (
    change.type === "additionalSigners" &&
    !sameStrings(ctx.spec.additionalSignerIds, change.signerIds)
  ) {
    await readBackSigners(ctx, ticket, change.signerIds, signal);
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

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
