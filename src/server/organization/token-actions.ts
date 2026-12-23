/**
 * An organization's token actions: one declared list of the token-wallet actions an organization (key-quorum)
 * wallet may take, with an optional rule per action. The same list feeds the wallet's policy (the SDK-side content
 * check before a Privy intent) and the backend's command policy (checked at `prepare` and again at an organization's
 * `execute`), so the two can never disagree. Server only; re-exported by `../server.ts`.
 */
import { parseNumeric } from "@fairmint/canton-protocol/daml";

import { CantonPrivyError } from "../../core/errors.js";
import { isRecord } from "../../internal/cip103.js";
import type {
  CantonPrivyCommandCheckInput,
  CantonPrivyCommandPolicy,
} from "../../core/policy-types.js";
import {
  allocationPack,
  onlyActor,
  tokenStandardPolicy,
  type CantonBurnPolicy,
} from "../../internal/rules.js";
import type {
  CantonDisclosedContractsHook,
  CantonTemplateReference,
} from "../../internal/disclosed-contracts.js";
import {
  SPLICE_REQUESTED_AT_MAX_AGE_MS,
  SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS,
} from "../../internal/lifetime.js";
import { parseCantonTokenCommand } from "@fairmint/canton-protocol/token-standard";
import {
  CNTN_TOKEN_ACTIONS,
  type CantonInstrumentId,
  type CantonTokenCommand,
  type CantonTokenCommandOf,
} from "../../core/token-actions.js";
import type {
  PrivyPolicyIds,
  PrivyServerWalletPolicy,
} from "../managed/types.js";

/**
 * The token actions an organization may take by default: the CNTN actions ({@link CNTN_TOKEN_ACTIONS}) and
 * `lock.release`, the owner's release of its own expired Canton Coin lock (the backend's default list). Allocations are
 * never in it: they lock the organization's holdings for a settlement it does not control, so an app declares each one.
 */
export const ORGANIZATION_TOKEN_ACTIONS = Object.freeze([
  ...CNTN_TOKEN_ACTIONS,
  "lock.release",
] as const);

/**
 * The CIP-56 allocation actions, which an organization may take only when the app declares them. Not
 * `allocation.execute`: the ledger wants the executor's, the sender's and the receiver's authority together, and an
 * organization signs alone.
 */
const ORGANIZATION_ALLOCATION_ACTIONS = Object.freeze([
  "allocation.allocate",
  "allocation.withdraw",
] as const);

/** Every action an organization may declare: the default ones, then the allocations. */
const DECLARABLE_ACTIONS = Object.freeze([
  ...ORGANIZATION_TOKEN_ACTIONS,
  ...ORGANIZATION_ALLOCATION_ACTIONS,
] as const);

/**
 * The token actions an organization may declare: {@link ORGANIZATION_TOKEN_ACTIONS} (its default), and the opt-in
 * `allocation.allocate` and `allocation.withdraw`.
 */
export type CantonPrivyOrganizationTokenAction =
  | (typeof ORGANIZATION_TOKEN_ACTIONS)[number]
  | "allocation.allocate"
  | "allocation.withdraw";

/** Whether the value names an action an organization may declare. */
export function isOrganizationTokenAction(
  value: unknown,
): value is CantonPrivyOrganizationTokenAction {
  return (DECLARABLE_ACTIONS as readonly unknown[]).includes(value);
}

/** Whether the action is an allocation: declared one by one, and proposed as its one command, with no request. */
export function isAllocationAction(
  action: string,
): action is (typeof ORGANIZATION_ALLOCATION_ACTIONS)[number] {
  return (ORGANIZATION_ALLOCATION_ACTIONS as readonly string[]).includes(
    action,
  );
}

/**
 * One declared action's rule: `true` allows every command of the action that the published argument check accepts (the
 * organization's own party, node-sdk's exact shape; CIP-56 V1 and V2 for a transfer and its answers); a predicate
 * narrows it further (for example a preapproval only for one issuer, or `command.standard === "v1"`).
 * `allocation.allocate` takes a predicate only: its legs decide who is paid, so the app must read them. Deny by default:
 * only exactly `true`, returned or resolved, allows; anything else or a throw denies.
 */
export type CantonPrivyOrganizationTokenActionRule<
  A extends CantonPrivyOrganizationTokenAction,
> =
  | (A extends "allocation.allocate" ? never : true)
  | ((input: {
      /** The organization's party, which the command acts as. */
      readonly partyId: string;
      readonly command: CantonTokenCommandOf<A>;
    }) => boolean | Promise<boolean>);

/** {@link cantonPrivyOrganizationTokenActions}'s answer: the declared list, and the two policies built from it. */
export interface CantonPrivyOrganizationTokenActions<
  A extends CantonPrivyOrganizationTokenAction,
> {
  /** The declared actions (frozen), for the app's own route validation. */
  readonly actions: readonly A[];
  /**
   * The organization wallet's `policy`. It allows a party topology only for exactly `partyHint` (and `partyId`, when
   * known); a transaction only for `partyId` (never while it is null), with no package preference, when it is one of
   * the declared actions and its rule allows it; a message only for `partyId` (any text the SDK signs as a message). Each
   * allow has a fresh `decisionId`.
   */
  walletPolicy(input: {
    readonly id: string;
    readonly privyPolicyIds: PrivyPolicyIds;
    /** The organization party's hint (`partyHint::fingerprint`). */
    readonly partyHint: string;
    /** The organization's party, or null before it was allocated (every transaction and message is then denied). */
    readonly partyId: string | null;
  }): PrivyServerWalletPolicy;
  /**
   * The server's `policy.commands`: for an organization operation (`account.organization: true` in the policy's
   * input), {@link tokenStandardPolicy} narrowed to the declared actions, with each action's rule. The server asks it
   * at `prepare` and again at an organization's `execute`, so removing an action from the list (or a rule that now
   * denies) fails proposals still pending. Every other account's command (a personal wallet's, on a server that serves
   * both) goes to `personal`, and is denied without it:
   *
   * ```ts
   * policy: { ..., commands: ORG_ACTIONS.commandPolicy({ personal: tokenStandardPolicy() }) },
   * ```
   */
  commandPolicy<TCaller = unknown>(input?: {
    /** Narrows burn requests, as `tokenStandardPolicy({ burn })`. */
    readonly burn?: CantonBurnPolicy;
    readonly now?: () => number;
    /**
     * More templates the organization's registry-backed actions may disclose, as `tokenStandardPolicy({ disclosed })`:
     * for a registry other than Canton Coin's or the DA Utility Registry's. Default: none.
     */
    readonly disclosed?: readonly CantonTemplateReference[];
    /**
     * The organization's disclosure decision, as `tokenStandardPolicy({ disclosedContracts })`. It turns the default
     * template check off unless it calls `defaults.accepts`; to add a registry's templates, use `disclosed`.
     */
    readonly disclosedContracts?: CantonDisclosedContractsHook;
    /**
     * The policy for every command that is not an organization operation's, for a server that also serves personal
     * accounts (for example `tokenStandardPolicy()`, the server's default). Without it, they are denied.
     */
    readonly personal?: CantonPrivyCommandPolicy<TCaller>;
  }): CantonPrivyCommandPolicy<TCaller>;
}

/** The options of {@link cantonPrivyOrganizationTokenActions}: one rule (`true` or a function) per declared action. */
export type CantonPrivyOrganizationTokenActionsOptions<
  A extends CantonPrivyOrganizationTokenAction,
> = {
  readonly [K in A]: CantonPrivyOrganizationTokenActionRule<K>;
};

/**
 * Declares the token actions an organization wallet may take, each `true` or a rule (see
 * {@link CantonPrivyOrganizationTokenActionRule}), and builds the wallet's policy and the backend's command policy from that
 * one list: any of {@link CantonPrivyOrganizationTokenAction}. An empty list, an unknown action, a rule that is
 * neither `true` nor a function, or `true` for `allocation.allocate` throws `INVALID_SIGNING_REQUEST`.
 *
 * ```ts
 * const ORG_ACTIONS = cantonPrivyOrganizationTokenActions({
 *   "transfer.accept": true,
 *   "mintOffer.accept": true,
 *   "preapproval.create": ({ partyId, command }) =>
 *     command.receiver === partyId && command.instrumentAdmin === ISSUER,
 * });
 * ```
 */
export function cantonPrivyOrganizationTokenActions<
  const A extends CantonPrivyOrganizationTokenAction,
>(
  rules: CantonPrivyOrganizationTokenActionsOptions<A>,
): CantonPrivyOrganizationTokenActions<A> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(rules)) {
    throw invalid("The organization's actions must be an object of rules.");
  }
  const declared = Object.keys(rules);
  if (declared.length === 0) {
    throw invalid("Declare at least one organization action.");
  }
  const table = new Map<
    CantonPrivyOrganizationTokenAction,
    CantonPrivyOrganizationTokenActionRule<CantonPrivyOrganizationTokenAction>
  >();
  for (const key of declared) {
    if (!isOrganizationTokenAction(key)) {
      throw invalid(`Unknown organization action: ${key}.`);
    }
    const rule: unknown = (rules as Record<string, unknown>)[key];
    if (rule !== true && typeof rule !== "function") {
      throw invalid(
        `The rule for ${key} must be true or a function of { partyId, command }.`,
      );
    }
    if (rule === true && key === "allocation.allocate") {
      throw invalid(
        "The rule for allocation.allocate must be a function of { partyId, command }: its legs decide who is paid.",
      );
    }
    table.set(
      key,
      rule as CantonPrivyOrganizationTokenActionRule<CantonPrivyOrganizationTokenAction>,
    );
  }
  // node-sdk's order, whatever the object's, then the allocations.
  const actions = Object.freeze(
    DECLARABLE_ACTIONS.filter((action) => table.has(action)),
  ) as readonly A[];

  /** Whether the command is a declared action that its rule allows for `partyId`. Never throws. */
  const allows = async (
    partyId: string,
    command: CantonTokenCommand | null,
  ): Promise<boolean> => {
    if (command === null || !actsAlone(command, partyId)) return false;
    const rule = table.get(
      command.action as CantonPrivyOrganizationTokenAction,
    );
    if (rule === undefined) return false;
    if (rule === true) return true;
    try {
      return (
        (await rule({
          partyId,
          command:
            command as CantonTokenCommandOf<CantonPrivyOrganizationTokenAction>,
        })) === true
      );
    } catch {
      return false;
    }
  };

  const built: CantonPrivyOrganizationTokenActions<A> = {
    actions,
    walletPolicy(input) {
      if (
        !isRecord(input as unknown) ||
        typeof input.id !== "string" ||
        typeof input.partyHint !== "string" ||
        input.partyHint.length === 0 ||
        (input.partyId !== null &&
          (typeof input.partyId !== "string" || input.partyId.length === 0))
      ) {
        throw invalid(
          "walletPolicy takes { id, privyPolicyIds, partyHint, partyId (or null) }.",
        );
      }
      const { partyHint, partyId } = input;
      const allow = () =>
        Object.freeze({
          allow: true as const,
          decisionId: globalThis.crypto.randomUUID(),
        });
      const deny = (reason: string) =>
        Object.freeze({ allow: false as const, reason });
      const policy: PrivyServerWalletPolicy = {
        id: input.id,
        privyPolicyIds: input.privyPolicyIds,
        authorize: async (intent) => {
          if (intent.kind === "party") {
            return intent.partyHint === partyHint &&
              (partyId === null || intent.partyId === partyId)
              ? allow()
              : deny("Not this organization's party.");
          }
          if (intent.kind === "message") {
            return partyId !== null && intent.partyId === partyId
              ? allow()
              : deny("Not this organization's party.");
          }
          if (intent.kind !== "transaction") {
            return deny("An organization signs no such request.");
          }
          if (partyId === null || intent.partyId !== partyId) {
            return deny("Not this organization's party.");
          }
          if (
            intent.packageIdSelectionPreference !== undefined &&
            intent.packageIdSelectionPreference.length > 0
          ) {
            return deny("A package preference is not allowed.");
          }
          // Every command of the submission must be a declared action its rule allows.
          for (const submitted of intent.commands) {
            let command: CantonTokenCommand | null;
            try {
              command = parseCantonTokenCommand(submitted);
            } catch {
              command = null;
            }
            if (!(await allows(partyId, command))) {
              return deny("Not one of the organization's allowed actions.");
            }
          }
          return allow();
        },
      };
      return Object.freeze(policy);
    },
    commandPolicy<TCaller = unknown>(
      input: {
        readonly burn?: CantonBurnPolicy;
        readonly now?: () => number;
        readonly disclosed?: readonly CantonTemplateReference[];
        readonly disclosedContracts?: CantonDisclosedContractsHook;
        readonly personal?: CantonPrivyCommandPolicy<TCaller>;
      } = {},
    ): CantonPrivyCommandPolicy<TCaller> {
      if (!isRecord(input as unknown)) {
        throw invalid(
          "commandPolicy takes { burn?, now?, disclosed?, disclosedContracts?, personal? }.",
        );
      }
      const { personal } = input;
      if (
        personal !== undefined &&
        (!isRecord(personal as unknown) || typeof personal.check !== "function")
      ) {
        throw invalid("commandPolicy's personal must be a command policy.");
      }
      const organizationPolicy = tokenStandardPolicy<TCaller>({
        // `actions` is always given (empty with allocations only), so the policy never falls back to its default list.
        // The pack also allows allocations not declared here; `authorize` refuses those.
        actions: actions.filter((action) => !isAllocationAction(action)),
        ...(actions.some(isAllocationAction)
          ? { packs: [allocationPack] }
          : {}),
        ...(input.burn !== undefined ? { burn: input.burn } : {}),
        ...(input.now !== undefined ? { now: input.now } : {}),
        ...(input.disclosed !== undefined
          ? { disclosed: input.disclosed }
          : {}),
        ...(input.disclosedContracts !== undefined
          ? { disclosedContracts: input.disclosedContracts }
          : {}),
        authorize: ({ account, action }) => allows(account.partyId, action),
      });
      return Object.freeze({
        check: async (check: CantonPrivyCommandCheckInput<TCaller>) => {
          if (check.account.organization === true) {
            return organizationPolicy.check(check);
          }
          // Not an organization operation: the app's own policy for its other accounts, or denied.
          if (personal === undefined) return { allow: false } as const;
          return personal.check(check);
        },
      });
    },
  };
  return Object.freeze(built);
}

// ---- Deadlines and binding of an organization token action (moved unchanged from node-sdk's organization wallet) ----

/** The shortest approval window a proposal gets (the organization functions' own minimum). */
export const MIN_PROPOSAL_TTL_MS = 60_000;
/** An accepted offer's proposal ends this long before the offer does, so no approval lands on an offer past its deadline. */
export const OFFER_DEADLINE_MARGIN_MS = 60_000;
/** node-sdk's default transfer offer window (24 hours), counted from the end of the approval window. */
export const DEFAULT_TRANSFER_WINDOW_MS = 24 * 60 * 60_000;
/** node-sdk's default burn request window (7 days), counted from the end of the approval window. */
export const DEFAULT_BURN_WINDOW_MS = 7 * 24 * 60 * 60_000;
/**
 * The longest approval window a transfer gets: the backend expires a transfer's operation this long after its
 * `requestedAt` (Splice 0.10.x refuses a transfer whose `requestedAt` is over 24 hours old), and the app stamps
 * `requestedAt` when it builds the command (`buildCntnRegistryCommand` takes it), before the window opens.
 */
export const TRANSFER_MAX_TTL_MS =
  SPLICE_REQUESTED_AT_MAX_AGE_MS - SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS;

/**
 * The shortest time a transfer or burn request keeps after the members' approval window, for the receiver to accept
 * the offer (or the registrar the burn): an `executeBefore` that leaves less, after at least 1 minute of approval, is
 * refused. The proposal's lifetime is shortened (down to 1 minute) to keep this much.
 */
export const CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS = 60 * 60_000;

/** A V2 account as the app names it: its owner is the transfer's sender or receiver. */
export interface OrganizationTokenAccount {
  readonly provider: string | null;
  readonly id: string;
}

/** An organization token action as asked, checked, with its defaults filled in: what {@link bindingMatches} binds to. */
export type OrganizationTokenActionRequest =
  | {
      readonly type:
        "transfer.accept" | "transfer.reject" | "transfer.withdraw";
      readonly transferOfferCid: string;
    }
  | {
      readonly type: "mintOffer.accept" | "mintOffer.reject";
      readonly mintOfferCid: string;
      /** A rejection's reason, when the app named it: the command must carry exactly it. */
      readonly reason?: string;
    }
  | {
      readonly type: "preapproval.create";
      readonly instrumentAdmin: string;
      readonly instrumentIds: readonly string[];
    }
  | {
      readonly type: "preapproval.remove";
      readonly preapprovalCid: string;
    }
  | { readonly type: "burn.cancel"; readonly burnRequestCid: string }
  | { readonly type: "lock.release"; readonly lockedAmuletCid: string }
  | {
      readonly type: "burn.request";
      readonly instrumentId: CantonInstrumentId;
      readonly amount: string;
      readonly reference?: string;
      readonly executeBefore?: Date;
    }
  | {
      readonly type: "transfer";
      readonly receiver: string;
      readonly instrumentId: CantonInstrumentId;
      readonly amount: string;
      readonly memo?: string;
      /** V2 only: the sender's account. Left out: the default account. */
      readonly senderAccount?: OrganizationTokenAccount;
      /** V2 only: the receiver's account. Left out: the default account. */
      readonly receiverAccount?: OrganizationTokenAccount;
      readonly requirePreapproval: boolean;
      readonly executeBefore?: Date;
    };

/** An expired offer (or other target): `STATE_CONFLICT`. */
export function expiredTarget(what: string): CantonPrivyError {
  return new CantonPrivyError(
    "STATE_CONFLICT",
    "state",
    `That ${what} has expired, so it can no longer be accepted.`,
  );
}

/**
 * An accept's approval window: `maxTtlMs`, ending a minute before the offer's deadline. An expired offer is
 * `STATE_CONFLICT`; less than a minute of approval left is `SIGNING_REQUEST_EXPIRED`.
 */
export function offerTtl(
  executeBefore: string,
  at: number,
  maxTtlMs: number,
  what: string,
): number {
  const deadline = Date.parse(executeBefore);
  if (!Number.isFinite(deadline) || deadline <= at) throw expiredTarget(what);
  const left = deadline - OFFER_DEADLINE_MARGIN_MS - at;
  if (left < MIN_PROPOSAL_TTL_MS) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "state",
      `That ${what} expires too soon for the members to approve accepting it.`,
    );
  }
  return Math.min(maxTtlMs, Math.floor(left));
}

/**
 * A transfer's or burn's approval window and deadline: the deadline defaults to the window's end plus `defaultWindowMs`;
 * a given one shortens the window so {@link CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS} stays after it, and one that
 * cannot keep it after a minute of approval is `INVALID_SIGNING_REQUEST`.
 */
export function settlementWindow(
  given: Date | undefined,
  at: number,
  maxTtlMs: number,
  defaultWindowMs: number,
): { readonly ttlMs: number; readonly executeBefore: Date } {
  if (given === undefined) {
    return {
      ttlMs: maxTtlMs,
      executeBefore: new Date(at + maxTtlMs + defaultWindowMs),
    };
  }
  const left =
    given.getTime() - at - CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS;
  if (left < MIN_PROPOSAL_TTL_MS) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "executeBefore leaves too little time for the members to approve and then to settle (at least a minute, then an hour).",
    );
  }
  return { ttlMs: Math.min(maxTtlMs, Math.floor(left)), executeBefore: given };
}

/**
 * A transfer's approval window: at most `ttlMs`, ending {@link SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS} before the
 * transfer's `requestedAt` turns {@link SPLICE_REQUESTED_AT_MAX_AGE_MS} old, as the backend expires it. Less than a
 * minute of approval left is `SIGNING_REQUEST_EXPIRED`.
 */
export function transferTtl(
  requestedAt: string,
  at: number,
  ttlMs: number,
): number {
  const left = Date.parse(requestedAt) + TRANSFER_MAX_TTL_MS - at;
  if (!Number.isFinite(left) || left < MIN_PROPOSAL_TTL_MS) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "state",
      "The transfer's requestedAt is too old for the members to approve it before Splice's 24-hour limit.",
    );
  }
  return Math.min(ttlMs, Math.floor(left));
}

/**
 * Whether the organization's party alone can run the command. A CIP-56 V2 choice names its `actors`, so they must be
 * exactly that party. Any other command names none: the ledger takes its controller from the contract. An allocation
 * has no request to bind it to, so whose tokens it locks is checked here: the organization's own.
 */
export function actsAlone(
  command: CantonTokenCommand,
  partyId: string,
): boolean {
  if (command.action === "allocation.allocate") {
    const owner =
      command.standard === "v1"
        ? command.transferLeg.sender
        : command.allocation.authorizer.owner;
    if (owner !== partyId) return false;
  }
  if (!("standard" in command) || command.standard === "v1") return true;
  return "actors" in command && onlyActor(command.actors, partyId);
}

/**
 * The command is exactly the action asked for: the same contract, party, receiver, accounts, amount, instrument and
 * deadline.
 */
export function bindingMatches(
  command: CantonTokenCommand,
  request: OrganizationTokenActionRequest,
  partyId: string,
  executeBefore: Date | undefined,
): boolean {
  if (command.action !== request.type || !actsAlone(command, partyId)) {
    return false;
  }
  const sameDeadline = (iso: string) =>
    executeBefore !== undefined && Date.parse(iso) === executeBefore.getTime();
  switch (request.type) {
    case "transfer.accept":
    case "transfer.reject":
    case "transfer.withdraw":
      return (
        "contractId" in command &&
        command.contractId === request.transferOfferCid
      );
    case "mintOffer.accept":
    case "mintOffer.reject":
      return (
        "contractId" in command &&
        command.contractId === request.mintOfferCid &&
        (request.reason === undefined ||
          (command.action === "mintOffer.reject" &&
            command.reason === request.reason))
      );
    case "burn.cancel":
      return (
        "contractId" in command && command.contractId === request.burnRequestCid
      );
    case "lock.release":
      return (
        command.action === "lock.release" &&
        command.contractId === request.lockedAmuletCid
      );
    case "preapproval.remove":
      return (
        command.action === "preapproval.remove" &&
        command.contractId === request.preapprovalCid &&
        command.actor === partyId
      );
    case "preapproval.create":
      return (
        command.action === "preapproval.create" &&
        command.receiver === partyId &&
        command.instrumentAdmin === request.instrumentAdmin &&
        sameSet(command.instrumentIds, request.instrumentIds)
      );
    case "transfer":
      return (
        command.action === "transfer" &&
        command.sender === partyId &&
        command.receiver === request.receiver &&
        sameAccounts(command, request) &&
        sameInstrument(command.instrumentId, request.instrumentId) &&
        sameAmount(command.amount, request.amount) &&
        sameDeadline(command.executeBefore) &&
        // Some builders write an empty memo for none: it says nothing, so it reads as none.
        (command.memo ?? "") === (request.memo ?? "")
      );
    case "burn.request":
      return (
        command.action === "burn.request" &&
        command.holder === partyId &&
        sameInstrument(command.instrumentId, request.instrumentId) &&
        sameAmount(command.amount, request.amount) &&
        sameDeadline(command.executeBefore) &&
        (request.reference === undefined ||
          command.reference === request.reference)
      );
  }
}

/**
 * A V2 transfer's two accounts are the ones the app named, or the default account where it named none, so members never
 * approve an account the app did not ask for. V1 has no accounts: naming one there is refused.
 */
function sameAccounts(
  command: CantonTokenCommandOf<"transfer">,
  request: Extract<
    OrganizationTokenActionRequest,
    { readonly type: "transfer" }
  >,
): boolean {
  if (command.standard === "v1") {
    return (
      request.senderAccount === undefined &&
      request.receiverAccount === undefined
    );
  }
  const same = (
    account: OrganizationTokenAccount | undefined,
    asked: OrganizationTokenAccount = { provider: null, id: "" },
  ) =>
    account !== undefined &&
    account.provider === asked.provider &&
    account.id === asked.id;
  return (
    same(command.senderAccount, request.senderAccount) &&
    same(command.receiverAccount, request.receiverAccount)
  );
}

function sameInstrument(
  left: CantonInstrumentId,
  right: CantonInstrumentId,
): boolean {
  return left.admin === right.admin && left.id === right.id;
}

function sameSet(left: readonly string[], right: readonly string[]): boolean {
  return (
    left.length === right.length && left.every((item) => right.includes(item))
  );
}

/** A positive decimal with at most 10 places, in units of 10^-10, or null. */
/**
 * A positive Daml `Numeric 10` amount as units of 10^-10 (canton-protocol's `parseNumeric`, the same reader as the
 * token-wallet's `isAmount`, so `100`, `100.` and `100.0000000000` are one amount); null for anything else.
 */
export function decimalUnits(value: string): bigint | null {
  const numeric = parseNumeric(value.trim());
  return numeric !== null && numeric.units > 0n ? numeric.units : null;
}

function sameAmount(left: string, right: string): boolean {
  const a = decimalUnits(left);
  return a !== null && a === decimalUnits(right);
}
