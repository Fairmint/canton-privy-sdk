/**
 * The backend's command policy: rules that allow a command by its template and choice and, for the token wallet, its
 * exact arguments. Re-exported by `./server`; not a package entry point. Pure: it reads the ledger only through the
 * port it is given.
 */
import type {
  Cip103Account,
  Cip103Command,
  Cip103DisclosedContract,
} from "../core/cip103-types.js";
import { parseTemplateId } from "@fairmint/canton-protocol/daml";
import { CantonPrivyError } from "../core/errors.js";
import type { CantonPrivyApprovalPrompt } from "../core/intent.js";
import type {
  CantonPrivyCommandCheckInput,
  CantonPrivyCommandDecision,
  CantonPrivyCommandPolicy,
} from "../core/policy-types.js";
import { cip103CommandParts, isRecord } from "./cip103.js";
import {
  ALLOCATION_FACTORY_INTERFACE,
  ALLOCATION_FACTORY_V2_INTERFACE,
  ALLOCATION_INTERFACE,
  ALLOCATION_V2_INTERFACE,
  AMULET_LOCKED_AMULET_TEMPLATE,
  AMULET_OWNER_EXPIRE_LOCK_CHOICE,
  DA_ALLOCATION_FACTORY_TEMPLATE,
  DA_BURN_REQUEST_TEMPLATE,
  DA_MINT_OFFER_TEMPLATE,
  DA_TRANSFER_PREAPPROVAL_TEMPLATE,
  MAX_TOKEN_LIST_LENGTH,
  TRANSFER_FACTORY_INTERFACE,
  TRANSFER_FACTORY_V2_INTERFACE,
  TRANSFER_INSTRUCTION_INTERFACE,
  TRANSFER_INSTRUCTION_V2_INTERFACE,
  parseCantonTokenCommand,
} from "@fairmint/canton-protocol/token-standard";
import {
  SPLICE_REQUESTED_AT_MAX_AGE_MS,
  SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS,
} from "./lifetime.js";
import {
  AMULET_REGISTRY_DISCLOSURES,
  DA_UTILITY_REGISTRY_DISCLOSURES,
  checkDisclosedContracts,
  replacedDisclosedContracts,
  type CantonDisclosedContractsHook,
  type CantonTemplateReference,
} from "./disclosed-contracts.js";
import {
  DEFAULT_TOKEN_ACTIONS,
  type CantonTokenAction,
  type CantonTokenCommand,
  type CantonTokenCommandOf,
} from "../core/token-actions.js";

/**
 * The only reads the server makes through a ledger port. The port receives these constants, never the browser's string:
 * the browser can ask for all of them but `/v2/events/events-by-contract-id`.
 */
export type CantonLedgerRead =
  | {
      readonly requestMethod: "get";
      readonly resource: "/v2/state/ledger-end";
    }
  | {
      /** One contract's create and archive events: the offer an organization accepts or rejects. */
      readonly requestMethod: "post";
      readonly resource: "/v2/events/events-by-contract-id";
      /** `{ contractId, eventFormat }`, filtered to the organization's party only. */
      readonly body: Readonly<Record<string, unknown>> & {
        readonly contractId: string;
      };
      readonly query?: never;
    }
  | {
      readonly requestMethod: "post";
      readonly resource:
        | "/v2/state/active-contracts-page"
        | "/v2/state/active-contracts"
        | "/v2/updates";
      /** Rebuilt and validated: filtered to the caller's party only. */
      readonly body: Readonly<Record<string, unknown>>;
      /** The read's query string: a bounded `limit` and `stream_idle_timeout_ms` only. */
      readonly query?: {
        readonly limit?: number;
        readonly stream_idle_timeout_ms?: number;
      };
    };

/** What a rule's `allows` predicate judges. */
export interface CantonRuleInput {
  /** The account the command acts as (the backend confirmed the caller owns it). */
  readonly account: Cip103Account;
  /** The one command judged; a submission's commands are judged one by one. */
  readonly command: Cip103Command;
  /** The command's argument: `createArguments` of a `CreateCommand`, `choiceArgument` otherwise. */
  readonly argument: unknown;
  /** Every contract the submission discloses. */
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  /** The policy's clock, in milliseconds. */
  readonly now: number;
}

/** A command a {@link allowChoices} rule allows. */
export interface CantonRule {
  /** The package-name reference (`#pkg:Module:Entity`): the template, or for an interface choice the interface. */
  readonly templateId: CantonTemplateReference;
  /** The choice an `ExerciseCommand` (or the `kind` below) exercises. */
  readonly choice?: string;
  /** Allows a `CreateCommand` of the template. */
  readonly create?: true;
  /** Allows this command kind instead of `ExerciseCommand`; both are refused unless a rule names them. */
  readonly kind?: "CreateAndExerciseCommand" | "ExerciseByKeyCommand";
  /**
   * Deny by default: the command is allowed only when this returns true (a throw, or anything else, refuses it). Use it
   * to check the arguments, for example that the command acts for `input.account.partyId`. A rule without it allows
   * every argument, so never add one next to a published rule for the same choice unless that is meant.
   */
  readonly allows?: (input: CantonRuleInput) => boolean;
  /**
   * The templates (`#pkg:Module:Entity`) whose contracts a submission of this command may disclose, typically the
   * registry's choice-context contracts. Deny by default: a disclosed contract whose template no rule that allowed one
   * of the submission's commands names is refused (`DISCLOSED_CONTRACT_REFUSED`) before the ledger. A contract in
   * package-id form (`<package id>:Module:Entity`, as registries answer) matches on `Module:Entity`; one in
   * package-name form must name the same package. Disclosure grants no authority (the participant authenticates each
   * `createdEventBlob`, and only the signatories' own choices act on it), so this narrows what a submission carries;
   * it does not replace the command checks.
   */
  readonly disclosed?: readonly CantonTemplateReference[];
  /**
   * The approval prompt for this command, so a rule also serves as one of the app's describers (see
   * `CantonChoiceDescriber`): `describeCantonPrivySigningIntent(intent, { describers })` calls it with the
   * `createArguments` of a `CreateCommand` (a `create: true` rule) or the `choiceArgument` of an `ExerciseCommand`. A
   * `CreateAndExerciseCommand` and an `ExerciseByKeyCommand` always show raw. Not used to allow or deny.
   */
  readonly describe?: (argument: unknown) => CantonPrivyApprovalPrompt;
}

/** What one rule check judges: one command of a submission. */
export interface RuleCheckInput {
  readonly account?: Cip103Account;
  readonly command: Cip103Command;
  readonly disclosedContracts?: readonly Cip103DisclosedContract[];
  readonly packageIdSelectionPreference?: readonly string[];
}

const ALLOW: CantonPrivyCommandDecision = Object.freeze({ allow: true });
const DENY: CantonPrivyCommandDecision = Object.freeze({ allow: false });

/** How far a `requestedAt` may be ahead of the backend's clock (node-sdk writes now - 60 s). */
const REQUESTED_AT_SKEW_MS = 5 * 60_000;
/** The furthest `executeBefore` a token-wallet rule accepts (node-sdk's defaults are 24 hours and 7 days). */
const MAX_EXECUTE_BEFORE_MS = 366 * 24 * 60 * 60_000;

/** An action with a published rule: every action of {@link DEFAULT_TOKEN_ACTIONS}. */
export type CantonDefaultTokenAction = (typeof DEFAULT_TOKEN_ACTIONS)[number];

function isDefaultTokenAction(
  action: unknown,
): action is CantonDefaultTokenAction {
  return (DEFAULT_TOKEN_ACTIONS as readonly unknown[]).includes(action);
}

function parsed<A extends CantonTokenAction>(
  input: CantonRuleInput,
  action: A,
): CantonTokenCommandOf<A> | null {
  const command = parseCantonTokenCommand(input.command);
  return command?.action === action
    ? (command as CantonTokenCommandOf<A>)
    : null;
}

/**
 * `requestedAt` is not in the future (beyond skew) and `executeBefore` is ahead, within a year. With
 * `requireFreshRequestedAt` (a transfer, which Splice 0.10.x refuses once `requestedAt` is over 24 hours old),
 * `requestedAt` must also be young enough to leave an approval window before then.
 */
function saneTimes(
  requestedAt: string,
  executeBefore: string,
  now: number,
  requireFreshRequestedAt = false,
): boolean {
  const requested = Date.parse(requestedAt);
  const deadline = Date.parse(executeBefore);
  return (
    (!requireFreshRequestedAt ||
      requested +
        SPLICE_REQUESTED_AT_MAX_AGE_MS -
        SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS >
        now) &&
    requested <= now + REQUESTED_AT_SKEW_MS &&
    deadline > now &&
    deadline <= now + MAX_EXECUTE_BEFORE_MS &&
    deadline > requested
  );
}

/**
 * What the default rules of a registry-backed action (a transfer, a transfer offer's answer, a mint offer's accept, a
 * burn request) expect disclosed: the choice-context contracts of Canton Coin's registry and of the DA Utility Registry,
 * the two registries those actions are verified against. A submission through any other registry discloses its own
 * templates: name them in `tokenStandardPolicy({ disclosed })`. The other actions disclose nothing.
 */
const REGISTRY_DISCLOSURES: readonly CantonTemplateReference[] = Object.freeze([
  ...AMULET_REGISTRY_DISCLOSURES,
  ...DA_UTILITY_REGISTRY_DISCLOSURES,
]);

/**
 * One rule per token-wallet action of `@fairmint/canton-node-sdk`'s `createWallet`, each with its argument check: the
 * shape node-sdk builds, acting for the caller's own party. The four CIP-56 transfer actions are also the shape DA's
 * wallet SDK builds; the DA Utility Registry actions and `lock.release` (Amulet) are not CIP-56, and it does not build
 * them.
 * These are the V1 rules: the CIP-56 V2 rules of the transfer actions are in `tokenStandardPack.rules` (and the default
 * policy), next to these.
 */
export const TOKEN_WALLET_ACTIONS: Readonly<
  Record<CantonDefaultTokenAction, CantonRule>
> = Object.freeze({
  // The sender is the caller, and it names its own inputs, so a replayed transfer fails on archived holdings instead
  // of the registry picking fresh ones.
  transfer: Object.freeze({
    templateId: TRANSFER_FACTORY_INTERFACE,
    choice: "TransferFactory_Transfer",
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) => {
      const transfer = parsed(input, "transfer");
      return (
        transfer !== null &&
        transfer.sender === input.account.partyId &&
        transfer.standard === "v1" &&
        transfer.expectedAdmin === transfer.instrumentId.admin &&
        saneTimes(transfer.requestedAt, transfer.executeBefore, input.now, true)
      );
    },
  }),
  "transfer.accept": Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Accept",
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) =>
      parsed(input, "transfer.accept")?.standard === "v1",
  }),
  "transfer.reject": Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Reject",
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) =>
      parsed(input, "transfer.reject")?.standard === "v1",
  }),
  "transfer.withdraw": Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Withdraw",
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) =>
      parsed(input, "transfer.withdraw")?.standard === "v1",
  }),
  "mintOffer.accept": Object.freeze({
    templateId: DA_MINT_OFFER_TEMPLATE,
    choice: "MintOffer_Accept",
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) =>
      parsed(input, "mintOffer.accept") !== null,
  }),
  "mintOffer.reject": Object.freeze({
    templateId: DA_MINT_OFFER_TEMPLATE,
    choice: "MintOffer_Reject",
    allows: (input: CantonRuleInput) =>
      parsed(input, "mintOffer.reject") !== null,
  }),
  // The holder is the caller and names its holdings (DA merges and splits them), for the instrument's own admin.
  "burn.request": Object.freeze({
    templateId: DA_ALLOCATION_FACTORY_TEMPLATE,
    choice: "AllocationFactory_RequestBurn",
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) => {
      const burn = parsed(input, "burn.request");
      return (
        burn !== null &&
        burn.holder === input.account.partyId &&
        burn.expectedAdmin === burn.instrumentId.admin &&
        saneTimes(burn.requestedAt, burn.executeBefore, input.now)
      );
    },
  }),
  "burn.cancel": Object.freeze({
    templateId: DA_BURN_REQUEST_TEMPLATE,
    choice: "BurnRequest_Cancel",
    allows: (input: CantonRuleInput) => parsed(input, "burn.cancel") !== null,
  }),
  // The receiver is the caller. A create archives nothing, so the ledger's command deduplication is what refuses a
  // replay; the policy's optional coverage read refuses a duplicate on top.
  "preapproval.create": Object.freeze({
    templateId: DA_TRANSFER_PREAPPROVAL_TEMPLATE,
    create: true,
    allows: (input: CantonRuleInput) =>
      parsed(input, "preapproval.create")?.receiver === input.account.partyId,
  }),
  "preapproval.remove": Object.freeze({
    templateId: DA_TRANSFER_PREAPPROVAL_TEMPLATE,
    choice: "TransferPreapproval_Withdraw",
    allows: (input: CantonRuleInput) =>
      parsed(input, "preapproval.remove")?.actor === input.account.partyId,
  }),
  // Only the empty argument node-sdk sends. The ledger enforces the rest: the choice's only controller is the holding's
  // owner (the caller, who alone signs), and it fails unless the lock's expiresAt has passed. Its only effect is the
  // owner's own Canton Coin, unlocked. The deprecated V1 choice and the holders' LockedAmulet_UnlockV2 stay refused.
  "lock.release": Object.freeze({
    templateId: AMULET_LOCKED_AMULET_TEMPLATE,
    choice: AMULET_OWNER_EXPIRE_LOCK_CHOICE,
    allows: (input: CantonRuleInput) => parsed(input, "lock.release") !== null,
  }),
} satisfies Record<CantonDefaultTokenAction, CantonRule>);

/** Whether `actors` is exactly `partyId`: the only party a submission that party signs alone can act as. */
export function onlyActor(
  actors: readonly string[] | undefined,
  partyId: string,
): boolean {
  return actors !== undefined && actors.length === 1 && actors[0] === partyId;
}

/** A V2 transfer instruction's answer (accept, reject, withdraw): the caller is its only actor. */
function v2Answer(
  action: "transfer.accept" | "transfer.reject" | "transfer.withdraw",
  choice: string,
): CantonRule {
  return Object.freeze({
    templateId: TRANSFER_INSTRUCTION_V2_INTERFACE,
    choice,
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) => {
      const answer = parsed(input, action);
      return (
        answer?.standard === "v2" &&
        onlyActor(answer.actors, input.account.partyId)
      );
    },
  });
}

/**
 * The CIP-56 V2 rules of the token-standard actions (`tokenStandardPack`, in the default), next to the V1 rules of
 * {@link TOKEN_WALLET_ACTIONS}: the V2 interfaces, with the V1 checks adapted to V2's accounts and `actors`. The sender
 * account's owner and every actor are the caller: a submission the caller signs alone acts for no one else.
 */
const TOKEN_STANDARD_V2_ACTIONS: Readonly<
  Record<
    "transfer" | "transfer.accept" | "transfer.reject" | "transfer.withdraw",
    CantonRule
  >
> = Object.freeze({
  transfer: Object.freeze({
    templateId: TRANSFER_FACTORY_V2_INTERFACE,
    choice: "TransferFactory_Transfer",
    disclosed: REGISTRY_DISCLOSURES,
    allows: (input: CantonRuleInput) => {
      const transfer = parsed(input, "transfer");
      return (
        transfer !== null &&
        transfer.standard === "v2" &&
        transfer.senderAccount?.owner === input.account.partyId &&
        transfer.sender === input.account.partyId &&
        onlyActor(transfer.actors, input.account.partyId) &&
        saneTimes(transfer.requestedAt, transfer.executeBefore, input.now, true)
      );
    },
  }),
  "transfer.accept": v2Answer("transfer.accept", "TransferInstruction_Accept"),
  "transfer.reject": v2Answer("transfer.reject", "TransferInstruction_Reject"),
  "transfer.withdraw": v2Answer(
    "transfer.withdraw",
    "TransferInstruction_Withdraw",
  ),
});

/** The allocation actions: opt-in through {@link allocationPack} only, never a default. */
type AllocationAction =
  "allocation.allocate" | "allocation.withdraw" | "allocation.execute";

/** An action with a published rule: the default actions and the allocations. */
type PublishedTokenAction = CantonDefaultTokenAction | AllocationAction;

/**
 * `requestedAt` fresh and not in the future: Splice refuses one over 24 hours old (the margin leaves an approval window
 * before then), and one ahead of the ledger's time (a few minutes of skew are tolerated).
 */
function freshRequestedAt(requestedAt: string, now: number): boolean {
  const requested = Date.parse(requestedAt);
  return (
    requested +
      SPLICE_REQUESTED_AT_MAX_AGE_MS -
      SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS >
      now && requested <= now + REQUESTED_AT_SKEW_MS
  );
}

/** A deadline not already past, and not further ahead than a token-wallet rule accepts (a year). */
function deadlineAhead(deadline: string, now: number): boolean {
  const at = Date.parse(deadline);
  return at > now && at <= now + MAX_EXECUTE_BEFORE_MS;
}

/**
 * A V1 allocation's times: `requestedAt` fresh, and `allocateBefore` and `settleBefore` ahead, within a year. No
 * stricter than the standard: `settleBefore` after `allocateBefore` is only a SHOULD there, and the settlement's
 * `requestedAt` is for display, so neither is checked.
 */
function saneSettlementV1(
  allocation: Extract<
    CantonTokenCommandOf<"allocation.allocate">,
    { readonly standard: "v1" }
  >,
  now: number,
): boolean {
  const { settlement } = allocation;
  return (
    saneTimes(allocation.requestedAt, settlement.allocateBefore, now, true) &&
    deadlineAhead(settlement.settleBefore, now)
  );
}

/**
 * The CIP-56 allocation rules (`allocationPack`, opt-in): allocating the caller's own holdings to a settlement, V1 and
 * V2; withdrawing an allocation, V1 and V2; and a V1 allocation's execution. An allocation locks the sender's holdings
 * until the executor settles it, it is withdrawn, or its deadline (when it has one) passes.
 */
const ALLOCATION_ACTIONS: Readonly<
  Record<AllocationAction, readonly CantonRule[]>
> = Object.freeze({
  "allocation.allocate": Object.freeze([
    // V1: the transfer leg's sender is the caller, the factory expects the instrument's own admin, and the deadlines are
    // sane. One leg per allocation.
    Object.freeze({
      templateId: ALLOCATION_FACTORY_INTERFACE,
      choice: "AllocationFactory_Allocate",
      disclosed: REGISTRY_DISCLOSURES,
      allows: (input: CantonRuleInput) => {
        const allocation = parsed(input, "allocation.allocate");
        return (
          allocation?.standard === "v1" &&
          allocation.transferLeg.sender === input.account.partyId &&
          allocation.expectedAdmin ===
            allocation.transferLeg.instrumentId.admin &&
          saneSettlementV1(allocation, input.now)
        );
      },
    }),
    // V2: the authorizer account's owner is the caller and its only actor, the leg sides within the reader's bound
    // (none at all with iterated settlement on: the executors add the legs at settlement), `requestedAt` fresh, and
    // the settlement deadline, when there is one, ahead and within a year. The standard allows none: the holdings then
    // stay allocated until the allocation is withdrawn or settled.
    Object.freeze({
      templateId: ALLOCATION_FACTORY_V2_INTERFACE,
      choice: "AllocationFactory_Allocate",
      disclosed: REGISTRY_DISCLOSURES,
      allows: (input: CantonRuleInput) => {
        const allocation = parsed(input, "allocation.allocate");
        if (allocation?.standard !== "v2") return false;
        const { authorizer, transferLegSides, settlementDeadline } =
          allocation.allocation;
        return (
          authorizer.owner === input.account.partyId &&
          onlyActor(allocation.actors, input.account.partyId) &&
          transferLegSides.length <= MAX_TOKEN_LIST_LENGTH &&
          (settlementDeadline === null
            ? freshRequestedAt(allocation.requestedAt, input.now)
            : saneTimes(
                allocation.requestedAt,
                settlementDeadline,
                input.now,
                true,
              ))
        );
      },
    }),
  ]),
  // V1: the argument's shape (the ledger's controller is the sender). V2: the caller is its only actor.
  "allocation.withdraw": Object.freeze([
    Object.freeze({
      templateId: ALLOCATION_INTERFACE,
      choice: "Allocation_Withdraw",
      disclosed: REGISTRY_DISCLOSURES,
      allows: (input: CantonRuleInput) =>
        parsed(input, "allocation.withdraw")?.standard === "v1",
    }),
    Object.freeze({
      templateId: ALLOCATION_V2_INTERFACE,
      choice: "Allocation_Withdraw",
      disclosed: REGISTRY_DISCLOSURES,
      allows: (input: CantonRuleInput) => {
        const withdraw = parsed(input, "allocation.withdraw");
        return (
          withdraw?.standard === "v2" &&
          onlyActor(withdraw.actors, input.account.partyId)
        );
      },
    }),
  ]),
  // V1 only (V2 settles through a settlement factory): the argument's shape. The ledger's controllers are the executor,
  // the sender and the receiver together, so a caller who signs alone must be all three.
  "allocation.execute": Object.freeze([
    Object.freeze({
      templateId: ALLOCATION_INTERFACE,
      choice: "Allocation_ExecuteTransfer",
      disclosed: REGISTRY_DISCLOSURES,
      allows: (input: CantonRuleInput) =>
        parsed(input, "allocation.execute")?.standard === "v1",
    }),
  ]),
});

/** Each published action's rules, in order: V1 first, then V2 (the token-standard actions and the allocations). */
function rulesOf(action: PublishedTokenAction): readonly CantonRule[] {
  if (
    action === "allocation.allocate" ||
    action === "allocation.withdraw" ||
    action === "allocation.execute"
  ) {
    return ALLOCATION_ACTIONS[action];
  }
  const v2 =
    action === "transfer" ||
    action === "transfer.accept" ||
    action === "transfer.reject" ||
    action === "transfer.withdraw"
      ? [TOKEN_STANDARD_V2_ACTIONS[action]]
      : [];
  return [TOKEN_WALLET_ACTIONS[action], ...v2];
}

/** Every published rule: the token-wallet rules, V1 and V2, and the allocation rules. */
const PUBLISHED_RULES: readonly CantonRule[] = Object.freeze(
  [
    ...DEFAULT_TOKEN_ACTIONS,
    "allocation.allocate",
    "allocation.withdraw",
    "allocation.execute",
  ].flatMap((action) => rulesOf(action as PublishedTokenAction)),
);

/** Brands the SDK's own packs: an app cannot build a value of this type without a cast. */
declare const cantonRulePackBrand: unique symbol;

/**
 * A named rule pack: a frozen list of token actions with their published rules, in order. `tokenStandardPolicy({ packs
 * })` allows the packs' actions (with `actions`, the union). Only the SDK's own packs (`tokenStandardPack`,
 * `cntnRegistryPack`, `amuletPack`, `allocationPack`) are accepted: the type is branded, so an app cannot build one,
 * and the policy refuses any other object at runtime.
 */
export interface CantonRulePack {
  readonly [cantonRulePackBrand]: true;
  /** The pack's name, for logs. */
  readonly name: string;
  /** The token actions it allows. */
  readonly actions: readonly CantonTokenAction[];
  /**
   * Each action's published rules, in the order of `actions`: `TOKEN_WALLET_ACTIONS[action]` (V1), then the action's
   * CIP-56 V2 rule when it has one (the token-standard actions); an allocation's V1 rule, then its V2 rule.
   */
  readonly rules: readonly CantonRule[];
}

function rulePack(
  name: string,
  actions: readonly PublishedTokenAction[],
): CantonRulePack {
  // The brand is type-only: no runtime property carries it.
  return Object.freeze({
    name,
    actions: Object.freeze([...actions]),
    rules: Object.freeze(actions.flatMap((action) => rulesOf(action))),
  }) as unknown as CantonRulePack;
}

/**
 * The CIP-56 token standard: a transfer and a transfer offer's accept, reject and withdraw, V1 and V2. Default.
 */
export const tokenStandardPack: CantonRulePack = rulePack("tokenStandard", [
  "transfer",
  "transfer.accept",
  "transfer.reject",
  "transfer.withdraw",
]);

/**
 * The DA Utility Registry (CNTN): mint offer accept and reject, burn request and cancel, preapproval create and
 * remove. Default.
 */
export const cntnRegistryPack: CantonRulePack = rulePack("cntnRegistry", [
  "mintOffer.accept",
  "mintOffer.reject",
  "burn.request",
  "burn.cancel",
  "preapproval.create",
  "preapproval.remove",
]);

/**
 * Splice Amulet: the owner's release of its own expired lock (`lock.release`). In the backend's and an organization's
 * default.
 */
export const amuletPack: CantonRulePack = rulePack("amulet", ["lock.release"]);

/**
 * CIP-56 allocations, opt-in (never in a default, as an allocation locks the sender's holdings for a
 * settlement): `allocation.allocate` (V1 and V2: the caller's own holdings, deadlines not past),
 * `allocation.withdraw` (V1 and V2) and `allocation.execute` (V1). Allocation cancels, allocation
 * instruction withdrawals and allocation requests' answers stay refused.
 */
export const allocationPack: CantonRulePack = rulePack("allocation", [
  "allocation.allocate",
  "allocation.withdraw",
  "allocation.execute",
]);

/** The packs `tokenStandardPolicy({ packs })` accepts: these objects only, so an app cannot pass rules as a pack. */
const PUBLISHED_PACKS: ReadonlySet<unknown> = new Set<unknown>([
  tokenStandardPack,
  cntnRegistryPack,
  amuletPack,
  allocationPack,
]);

/** The actions of `packs`, refusing anything but the SDK's own packs. */
function packActions(packs: unknown): readonly PublishedTokenAction[] {
  if (packs === undefined) return [];
  if (!Array.isArray(packs)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "packs must be an array of the SDK's rule packs.",
    );
  }
  const actions: PublishedTokenAction[] = [];
  for (const pack of packs as readonly unknown[]) {
    if (!PUBLISHED_PACKS.has(pack)) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "Unknown rule pack: pass tokenStandardPack, cntnRegistryPack, amuletPack or allocationPack. For the app's own commands, use rules.",
      );
    }
    actions.push(
      ...((pack as CantonRulePack).actions as PublishedTokenAction[]),
    );
  }
  return actions;
}

/** Whether `value` is a template reference in package-name form, `#package-name:Module:Entity` (canton-protocol's `parseTemplateId`). */
function isPackageNameReference(
  value: unknown,
): value is CantonTemplateReference {
  if (typeof value !== "string") return false;
  const parsed = parseTemplateId(value);
  return parsed !== null && "name" in parsed.packageRef;
}

function ruleKey(rule: CantonRule): string {
  const what =
    rule.create === true
      ? "create"
      : `${rule.kind ?? "ExerciseCommand"} ${String(rule.choice)}`;
  return `${String(rule.templateId)} ${what}`;
}

/**
 * A rule without `allows` allows every argument, so next to a published rule for the same template and choice it would
 * override that rule's argument check. Refuse the combination instead of silently widening the policy.
 */
function assertNoLooseDuplicates(rules: readonly CantonRule[]): void {
  const published = new Set<CantonRule>(PUBLISHED_RULES);
  const guarded = new Set<string>();
  for (const rule of rules) {
    if (isRecord(rule) && published.has(rule) && rule.allows !== undefined) {
      guarded.add(ruleKey(rule));
    }
  }
  for (const rule of rules) {
    if (
      isRecord(rule) &&
      !published.has(rule) &&
      rule.allows === undefined &&
      guarded.has(ruleKey(rule))
    ) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        `A rule without allows for ${ruleKey(rule)} would override the published argument check. Remove it, or give it an allows predicate.`,
      );
    }
  }
}

/** The options of {@link allowChoices}. */
export interface AllowChoicesOptions {
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/**
 * A deny-by-default command policy that allows only the listed commands: every command of the submission must match a
 * rule. It matches the exact package-name reference (`#pkg:Module:Entity`) and choice, so the package-ID form of a
 * template is refused, then runs the rule's `allows` predicate when it has one. It also refuses any non-empty
 * `packageIdSelectionPreference`: a preference can pin which vetted package version the reference runs, which a rule
 * naming only the reference cannot judge (canton-node-sdk wallets never send one). Each disclosed contract must be of a
 * template that a rule which allowed one of the commands names in `disclosed`; anything else is refused with
 * `DISCLOSED_CONTRACT_REFUSED`.
 */
export function allowChoices(
  rules: readonly CantonRule[],
  options: AllowChoicesOptions = {},
): CantonPrivyCommandPolicy {
  const match = ruleMatcher(rules, options);
  return Object.freeze({
    check: async (input: CantonPrivyCommandCheckInput) => {
      if (!isRecord(input) || input.commands.length === 0) return DENY;
      const expected = new Set<string>();
      for (const command of input.commands) {
        const matched = match(ruleInput(input, command));
        if (matched.length === 0) {
          policyRefusalCauses.set(
            input,
            unmatchedCommand(rules, ruleInput(input, command)),
          );
          return DENY;
        }
        expectDisclosures(expected, matched);
      }
      return (
        checkDisclosedContracts(input.disclosedContracts, expected) ?? ALLOW
      );
    },
  });
}

/** One command of a submission, as a rule check judges it. */
function ruleInput(
  input: CantonPrivyCommandCheckInput,
  command: Cip103Command,
): RuleCheckInput {
  return {
    account: input.account,
    command,
    disclosedContracts: input.disclosedContracts,
    ...(input.packageIdSelectionPreference !== undefined
      ? { packageIdSelectionPreference: input.packageIdSelectionPreference }
      : {}),
  };
}

/**
 * Why no rule allowed a command, for the server's `onError` only (the caller is told "Command not allowed."): it names
 * the command's template and choice, never an argument.
 */
function unmatchedCommand(
  rules: readonly CantonRule[],
  { command, packageIdSelectionPreference }: RuleCheckInput,
): Error {
  if (
    packageIdSelectionPreference !== undefined &&
    packageIdSelectionPreference.length > 0
  ) {
    return new Error(
      "The command policy refuses packageIdSelectionPreference.",
    );
  }
  const parts = cip103CommandParts(command);
  if (!parts) return new Error("The command policy cannot read the command.");
  const { templateId, choice } = parts.body;
  const create = parts.kind === "CreateCommand";
  const what = `${parts.kind} of ${quoted(templateId)}${create ? "" : `, choice ${quoted(choice)}`}`;
  if (typeof templateId === "string" && !templateId.startsWith("#")) {
    return new Error(
      `No rule matches ${what}: rules match package-name references (#package-name:Module:Entity), not package IDs.`,
    );
  }
  const listed = rules.some(
    (rule) =>
      rule.templateId === templateId &&
      (create
        ? rule.create === true
        : rule.choice === choice &&
          (rule.kind ?? "ExerciseCommand") === parts.kind),
  );
  return new Error(
    listed
      ? `The rule for ${what} refused its arguments: its allows did not return true.`
      : `No rule matches ${what}.`,
  );
}

/** A name for a log line: quoted, and cut to a readable length. The caller's value may be any JSON, so it never throws. */
function quoted(value: unknown): string {
  return typeof value === "string"
    ? JSON.stringify(value.slice(0, 300))
    : "(not a string)";
}

/** Adds the templates the rules that allowed a command expect disclosed. */
function expectDisclosures(
  expected: Set<string>,
  matched: readonly CantonRule[],
): void {
  for (const rule of matched) {
    for (const templateId of rule.disclosed ?? []) expected.add(templateId);
  }
}

/** {@link allowChoices}'s check of one command, synchronous. Internal (not re-exported by an entry). */
export function ruleCheck(
  rules: readonly CantonRule[],
  options: AllowChoicesOptions = {},
): (input: RuleCheckInput) => boolean {
  const match = ruleMatcher(rules, options);
  return (input) => match(input).length > 0;
}

/**
 * The rules that allow one command (none: refused). `registryDisclosures` adds templates to what each published
 * registry-backed rule expects disclosed, and to no other rule.
 */
function ruleMatcher(
  rules: readonly CantonRule[],
  options: AllowChoicesOptions = {},
  registryDisclosures: readonly CantonTemplateReference[] = [],
): (input: RuleCheckInput) => readonly CantonRule[] {
  const now = options.now ?? Date.now;
  assertNoLooseDuplicates(rules);
  const published = new Set<CantonRule>(PUBLISHED_RULES);
  const checked = rules.map((rule) => {
    const valid =
      isRecord(rule) &&
      isPackageNameReference(rule.templateId) &&
      (rule.create === true
        ? rule.choice === undefined && rule.kind === undefined
        : typeof rule.choice === "string" &&
          rule.choice.length > 0 &&
          rule.create === undefined) &&
      (rule.kind === undefined ||
        rule.kind === "CreateAndExerciseCommand" ||
        rule.kind === "ExerciseByKeyCommand") &&
      (rule.allows === undefined || typeof rule.allows === "function") &&
      (rule.describe === undefined || typeof rule.describe === "function") &&
      (rule.disclosed === undefined ||
        (Array.isArray(rule.disclosed) &&
          rule.disclosed.every((id: unknown) => isPackageNameReference(id))));
    if (!valid) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "Each rule needs a #pkg:Module:Entity templateId, either a choice or create: true, optional allows and describe functions, and optional disclosed #pkg:Module:Entity template ids.",
      );
    }
    return Object.freeze({
      ...rule,
      ...(rule.disclosed !== undefined
        ? {
            disclosed: Object.freeze([
              ...rule.disclosed,
              ...(published.has(rule) && rule.disclosed === REGISTRY_DISCLOSURES
                ? registryDisclosures
                : []),
            ]),
          }
        : {}),
    });
  });
  return (input) => {
    const { command, packageIdSelectionPreference } = input;
    if (
      packageIdSelectionPreference !== undefined &&
      packageIdSelectionPreference.length > 0
    ) {
      return [];
    }
    const parts = cip103CommandParts(command);
    if (!parts) return [];
    const templateId = parts.body["templateId"];
    const choice = parts.body["choice"];
    const argument =
      parts.kind === "CreateCommand"
        ? parts.body["createArguments"]
        : parts.body["choiceArgument"];
    return checked.filter((rule) => {
      if (rule.templateId !== templateId) return false;
      const matches =
        parts.kind === "CreateCommand"
          ? rule.create === true
          : parts.kind === "ExerciseCommand"
            ? rule.kind === undefined && rule.choice === choice
            : rule.kind === parts.kind && rule.choice === choice;
      if (!matches) return false;
      if (rule.allows === undefined) return true;
      if (!input.account) return false;
      try {
        return (
          rule.allows({
            account: input.account,
            command: parts.command,
            argument,
            disclosedContracts: input.disclosedContracts ?? [],
            now: now(),
          }) === true
        );
      } catch {
        return false;
      }
    });
  };
}

/**
 * How an app narrows burn requests (`AllocationFactory_RequestBurn`) beyond the default rule, which accepts any
 * ISO-8601 timestamps with an `executeBefore` within a year. A burn request locks the holder's tokens until it runs or
 * expires, so an app may want a shorter window.
 */
export interface CantonBurnPolicy {
  /**
   * The furthest `executeBefore` accepted, in milliseconds from the backend's clock (for example 8 days: node-sdk's
   * default 7 days plus a day of slack). At most the default rule's year; it can only narrow.
   */
  readonly maxExecuteBeforeMs?: number;
  /**
   * Accept only UTC instants as `Date.prototype.toISOString` writes them (`YYYY-MM-DDTHH:mm:ss[.ffffff]Z`, what
   * node-sdk sends) for `requestedAt` and `executeBefore`, refusing offsets and other ISO-8601 forms.
   */
  readonly requireUtcInstant?: boolean;
}

/** An ISO-8601 UTC instant as `Date.prototype.toISOString` (and node-sdk's `isoTime`) writes it. */
const UTC_INSTANT_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/u;

function burnPolicyCheck(
  burn: CantonBurnPolicy | undefined,
): (
  action: Extract<CantonTokenCommand, { readonly action: "burn.request" }>,
  now: number,
) => boolean {
  if (burn === undefined) return () => true;
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(burn as unknown)) {
    throw invalid("burn must be an object.");
  }
  // A misspelt key must fail here, not leave the window unapplied.
  const unknown = Object.keys(burn).filter(
    (key) => key !== "maxExecuteBeforeMs" && key !== "requireUtcInstant",
  );
  if (unknown.length > 0) {
    throw invalid(`burn has unknown keys: ${unknown.join(", ")}.`);
  }
  const { maxExecuteBeforeMs, requireUtcInstant } = burn;
  if (
    maxExecuteBeforeMs !== undefined &&
    (!Number.isSafeInteger(maxExecuteBeforeMs) ||
      maxExecuteBeforeMs < 1 ||
      maxExecuteBeforeMs > MAX_EXECUTE_BEFORE_MS)
  ) {
    throw invalid(
      "burn.maxExecuteBeforeMs must be a positive whole number of milliseconds, at most a year (366 days).",
    );
  }
  if (
    requireUtcInstant !== undefined &&
    typeof requireUtcInstant !== "boolean"
  ) {
    throw invalid("burn.requireUtcInstant must be a boolean.");
  }
  return (action, now) =>
    (requireUtcInstant !== true ||
      (UTC_INSTANT_PATTERN.test(action.requestedAt) &&
        UTC_INSTANT_PATTERN.test(action.executeBefore))) &&
    (maxExecuteBeforeMs === undefined ||
      Date.parse(action.executeBefore) <= now + maxExecuteBeforeMs);
}

/** A ledger port's read, as the token-wallet policy's preapproval coverage check uses it. */
export interface CantonLedgerReader {
  /** Runs one read, filtered to the caller's party. */
  read(input: CantonLedgerRead): Promise<unknown>;
}

/** The options of {@link tokenStandardPolicy}. */
export interface TokenStandardPolicyOptions<TCaller = unknown> {
  /**
   * The actions to allow, each with its published rules (V1 and V2 for the CIP-56 transfer actions). Defaults to
   * `DEFAULT_TOKEN_ACTIONS` when `packs` is also absent. Only actions of `DEFAULT_TOKEN_ACTIONS`: an allocation throws
   * here, and is allowed through `packs: [allocationPack]` only.
   */
  readonly actions?: readonly CantonTokenAction[];
  /**
   * Named packs (see {@link CantonRulePack}). Only the SDK's own packs are accepted: anything else throws when the
   * policy is built. With `packs` and no `actions`, the allowed list is the packs' actions only
   * (`packs: [tokenStandardPack]` means transfers only); with both, their union; with neither, `DEFAULT_TOKEN_ACTIONS`.
   */
  readonly packs?: readonly CantonRulePack[];
  /** The app's own rules, added to the actions'. */
  readonly rules?: readonly CantonRule[];
  /** Narrows burn requests. Defaults to no limit beyond the published rule's. */
  readonly burn?: CantonBurnPolicy;
  /**
   * More templates (`#pkg:Module:Entity`) a registry-backed token action may disclose: the choice-context contracts of
   * a CIP-56 registry other than Canton Coin's and the DA Utility Registry's, for example
   * `["#acme-registry:Acme.Registry:TransferRule"]`. They are added to the published rules that already expect a
   * registry's contracts, V1 and V2, and matched as {@link CantonRule.disclosed} is. An action that discloses nothing
   * (such as `mintOffer.reject`) and the app's own `rules` are unchanged. Disclosure grants no authority, and every
   * command check stays. The `disclosedContracts` hook gets them in its `defaults`. Default: none. A malformed
   * template throws when the policy is built.
   */
  readonly disclosed?: readonly CantonTemplateReference[];
  /** The app's last check of each command; only exactly true (returned or resolved) allows. */
  readonly authorize?: (
    input: CantonPrivyCommandCheckInput<TCaller> & {
      readonly command: Cip103Command;
      /** The token-wallet action, when the command is one. */
      readonly action: CantonTokenCommand | null;
    },
  ) => boolean | Promise<boolean>;
  /**
   * The app's disclosure decision. It turns the rule-level template check off: asked once the submission's commands
   * are allowed, with the caller's disclosed contracts, the commands and the default check (`defaults.expected`, the
   * rules' templates, and `defaults.accepts(list)`), it returns the list to submit, which becomes the decision's
   * `replaceDisclosedContracts`. Returning `contracts` unchanged forwards the caller's list unchecked; to keep the
   * default check (with the templates of `disclosed`), throw unless `defaults.accepts(contracts)`, or return a
   * replacement fetched from the registry yourself. A throw, anything but an array, or an invalid list refuses with
   * `DISCLOSED_CONTRACT_REFUSED`. Without it, each disclosed contract must be of a template a rule that allowed one of
   * the commands names in its `disclosed` (see {@link CantonRule.disclosed}).
   */
  readonly disclosedContracts?: CantonDisclosedContractsHook;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/**
 * The opinionated default command policy: the token-wallet actions in the shape `@fairmint/canton-node-sdk` builds
 * (for the CIP-56 transfer actions, also DA's wallet SDK), each with its argument check (the CIP-56 transfer actions in
 * V1 and V2), deny by default. The server uses it when `policy.commands` is left out. Every command of a submission
 * must pass, in order.
 *
 * - `actions` and `packs` choose the allowed actions: either alone is the whole list, both are their union, and with
 *   neither it is `DEFAULT_TOKEN_ACTIONS`.
 * - `rules` adds the app's own rules (with their own `allows`).
 * - Before a `TransferPreapproval` create it reads the server's ledger (`input.ledger`): refused while the party
 *   already holds a preapproval covering it (as node-sdk's wallet checks in the browser), and refused when the read
 *   fails.
 * - `burn` narrows burn requests (`burn.request`): a shorter deadline window, and UTC instants only (see
 *   {@link CantonBurnPolicy}).
 * - `authorize` is a last async check for the app (for example by `input.caller`, its own ledger read or a feature
 *   flag); a command is allowed only when it resolves true.
 * - Disclosed contracts: each must be of a template the rules of the submission's commands expect (a registry's choice
 *   context: Canton Coin's or the DA Utility Registry's, plus the templates of `disclosed` for another registry), else
 *   the submission is refused with `DISCLOSED_CONTRACT_REFUSED`; `disclosedContracts` puts the app's own decision in
 *   its place (it gets the default check to build on, and turns it off unless it calls it).
 */
export function tokenStandardPolicy<TCaller = unknown>(
  options: TokenStandardPolicyOptions<TCaller> = {},
): CantonPrivyCommandPolicy<TCaller> {
  const actions = new Set<PublishedTokenAction>();
  const listed =
    options.actions ??
    (options.packs === undefined ? DEFAULT_TOKEN_ACTIONS : []);
  for (const action of listed) {
    if (!isDefaultTokenAction(action)) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        typeof action === "string" && action.startsWith("allocation.")
          ? `${action} is opt-in: pass packs: [allocationPack].`
          : `Unknown token-wallet action: ${String(action)}.`,
      );
    }
    actions.add(action);
  }
  for (const action of packActions(options.packs)) actions.add(action);
  if (
    options.authorize !== undefined &&
    typeof options.authorize !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "authorize must be a function.",
    );
  }
  if (
    options.disclosedContracts !== undefined &&
    typeof options.disclosedContracts !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "disclosedContracts must be a function.",
    );
  }
  if (
    options.disclosed !== undefined &&
    (!Array.isArray(options.disclosed) ||
      !options.disclosed.every((id: unknown) => isPackageNameReference(id)))
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "disclosed must be an array of #pkg:Module:Entity template ids.",
    );
  }
  const burnAllowed = burnPolicyCheck(options.burn);
  const now = options.now ?? Date.now;
  const rules = [
    ...[...actions].flatMap((action) => rulesOf(action)),
    ...(options.rules ?? []),
  ];
  const match = ruleMatcher(
    rules,
    options.now ? { now: options.now } : {},
    options.disclosed,
  );
  const { authorize } = options;
  const { disclosedContracts: disclosedContractsHook } = options;
  /** The rules that allowed the command once every check passed, else null. */
  const allowsOne = async (
    input: CantonPrivyCommandCheckInput<TCaller>,
    command: Cip103Command,
  ): Promise<readonly CantonRule[] | null> => {
    const matched = match(ruleInput(input, command));
    if (matched.length === 0) {
      policyRefusalCauses.set(
        input,
        unmatchedCommand(rules, ruleInput(input, command)),
      );
      return null;
    }
    const action = parseCantonTokenCommand(command);
    if (action?.action === "burn.request" && !burnAllowed(action, now())) {
      policyRefusalCauses.set(
        input,
        new Error("The policy's burn option refused the burn request."),
      );
      return null;
    }
    if (
      action?.action === "preapproval.create" &&
      (await transferPreapprovalCovered(
        input.ledger,
        input.account.partyId,
        action,
        (error) => policyRefusalCauses.set(input, error),
      ))
    ) {
      return null;
    }
    if (authorize === undefined) return matched;
    if ((await authorize({ ...input, command, action })) === true) {
      return matched;
    }
    policyRefusalCauses.set(
      input,
      new Error("The policy's authorize did not return true."),
    );
    return null;
  };
  return Object.freeze({
    check: async (input: CantonPrivyCommandCheckInput<TCaller>) => {
      if (!isRecord(input) || input.commands.length === 0) return DENY;
      const expected = new Set<string>();
      for (const command of input.commands) {
        const matched = await allowsOne(input, command);
        if (matched === null) return DENY;
        expectDisclosures(expected, matched);
      }
      if (disclosedContractsHook !== undefined) {
        // The hook decides at prepare only: at execute the prepared transaction already holds (and its hash binds) the
        // contracts it chose, and a replacement would not be used, so a fetch it makes would only risk refusing a
        // signed operation.
        if (input.operation !== "prepare") return ALLOW;
        const decided = await replacedDisclosedContracts(
          disclosedContractsHook,
          input.disclosedContracts,
          input.commands,
          expected,
        );
        return "refused" in decided
          ? decided.refused
          : Object.freeze({
              allow: true,
              replaceDisclosedContracts: decided.replaced,
            });
      }
      return (
        checkDisclosedContracts(input.disclosedContracts, expected) ?? ALLOW
      );
    },
  });
}

/** The `contractEntry` variants that are not an active contract and may be skipped (node-sdk's state schema). */
const NON_ACTIVE_ENTRIES = [
  "JsIncompleteAssigned",
  "JsIncompleteUnassigned",
  "JsEmpty",
] as const;

function unreadable(reason: string): Error {
  return new Error(`Unreadable active-contracts response: ${reason}.`);
}

/**
 * Why the SDK's own command policies refused a command, by the input they were given, so the backend can hand it to
 * `onError`: what no rule matched, the option that refused it, or the read that failed. The caller never sees it.
 */
const policyRefusalCauses = new WeakMap<object, unknown>();

export function cantonPrivyPolicyRefusalCause(input: object): unknown {
  return policyRefusalCauses.get(input);
}

/**
 * Whether the party already holds an active DA `TransferPreapproval` under the same operator and instrument admin that
 * covers the requested one (one for every instrument, or one naming every requested id). True, so the create is
 * refused, when the read fails or answers something it cannot read.
 */
async function transferPreapprovalCovered(
  ledger: CantonLedgerReader,
  partyId: string,
  requested: Extract<
    CantonTokenCommand,
    { readonly action: "preapproval.create" }
  >,
  onFailure: (error: unknown) => void,
): Promise<boolean> {
  try {
    const end = await ledger.read({
      requestMethod: "get",
      resource: "/v2/state/ledger-end",
    });
    const offset = isRecord(end) ? end["offset"] : undefined;
    if (
      typeof offset !== "number" ||
      !Number.isSafeInteger(offset) ||
      offset < 0
    ) {
      throw unreadable("no usable ledger end offset");
    }
    const entries = await ledger.read({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: {
        activeAtOffset: offset,
        eventFormat: {
          verbose: false,
          filtersByParty: {
            [partyId]: {
              cumulative: [
                {
                  identifierFilter: {
                    TemplateFilter: {
                      value: {
                        templateId: DA_TRANSFER_PREAPPROVAL_TEMPLATE,
                        includeCreatedEventBlob: false,
                      },
                    },
                  },
                },
              ],
            },
          },
        },
      },
    });
    if (!Array.isArray(entries)) throw unreadable("not an array");
    for (const entry of entries) {
      const contractEntry = isRecord(entry) ? entry["contractEntry"] : null;
      if (!isRecord(contractEntry))
        throw unreadable("entry has no contractEntry");
      const active = contractEntry["JsActiveContract"];
      if (active === undefined) {
        // Only the recognized non-active variants (an incomplete reassignment, an empty entry) are skipped; an empty
        // or unknown variant is unreadable, so the create is refused.
        if (NON_ACTIVE_ENTRIES.some((key) => key in contractEntry)) continue;
        throw unreadable("unknown contractEntry variant");
      }
      const created = isRecord(active) ? active["createdEvent"] : null;
      const args = isRecord(created) ? created["createArgument"] : null;
      if (!isRecord(created) || !isRecord(args)) {
        throw unreadable("active contract has no created event");
      }
      const signatories = created["signatories"];
      const allowances = args["instrumentAllowances"];
      if (!Array.isArray(signatories) || !Array.isArray(allowances)) {
        throw unreadable("active contract has no signatories or allowances");
      }
      const ids = allowances.map((allowance) =>
        isRecord(allowance) ? allowance["id"] : null,
      );
      if (!ids.every((id) => typeof id === "string")) {
        throw unreadable("allowance without an id");
      }
      if (
        args["receiver"] === partyId &&
        signatories.includes(partyId) &&
        args["operator"] === requested.operator &&
        args["instrumentAdmin"] === requested.instrumentAdmin &&
        (ids.length === 0 ||
          (requested.instrumentIds.length > 0 &&
            requested.instrumentIds.every((id) => ids.includes(id))))
      ) {
        return true;
      }
    }
    return false;
  } catch (error) {
    // Fail closed, and keep why for the backend's onError.
    onFailure(error);
    return true;
  }
}
