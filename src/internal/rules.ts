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
import { CantonPrivyError } from "../core/errors.js";
import type {
  CantonPrivyCommandCheckInput,
  CantonPrivyCommandDecision,
  CantonPrivyCommandPolicy,
} from "../core/policy-types.js";
import { cip103CommandParts, isRecord } from "./cip103.js";
import {
  AMULET_LOCKED_AMULET_TEMPLATE,
  AMULET_OWNER_EXPIRE_LOCK_CHOICE,
  DA_ALLOCATION_FACTORY_TEMPLATE,
  DA_BURN_REQUEST_TEMPLATE,
  DA_MINT_OFFER_TEMPLATE,
  DA_TRANSFER_PREAPPROVAL_TEMPLATE,
  SPLICE_REQUESTED_AT_MAX_AGE_MS,
  SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS,
  TRANSFER_FACTORY_INTERFACE,
  TRANSFER_INSTRUCTION_INTERFACE,
  parseCantonTokenCommand,
} from "./token-wallet.js";
import {
  DEFAULT_TOKEN_ACTIONS,
  type CantonTokenAction,
  type CantonTokenCommand,
  type CantonTokenCommandOf,
} from "../core/token-actions.js";

/** The only ledger reads the backend forwards. The adapter receives these constants, never the browser's string. */
export type CantonLedgerRead =
  | {
      readonly requestMethod: "get";
      readonly resource: "/v2/state/ledger-end";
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
  readonly command: Cip103Command;
  /** The command's argument: `createArguments` of a `CreateCommand`, `choiceArgument` otherwise. */
  readonly argument: unknown;
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  /** The policy's clock, in milliseconds. */
  readonly now: number;
}

/** A command a {@link allowChoices} rule allows. */
export interface CantonRule {
  /** The package-name reference (`#pkg:Module:Entity`): the template, or for an interface choice the interface. */
  readonly templateId: `#${string}:${string}:${string}`;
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
type DefaultTokenAction = (typeof DEFAULT_TOKEN_ACTIONS)[number];

function isDefaultTokenAction(action: unknown): action is DefaultTokenAction {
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
 * One rule per token-wallet action of `@fairmint/canton-node-sdk`'s `createWallet`, each with its argument check: the
 * exact shape node-sdk builds, acting for the caller's own party.
 */
export const TOKEN_WALLET_ACTIONS: Readonly<
  Record<DefaultTokenAction, CantonRule>
> = Object.freeze({
  // The sender is the caller, and it names its own inputs, so a replayed transfer fails on archived holdings instead
  // of the registry picking fresh ones.
  transfer: Object.freeze({
    templateId: TRANSFER_FACTORY_INTERFACE,
    choice: "TransferFactory_Transfer",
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
    allows: (input: CantonRuleInput) =>
      parsed(input, "transfer.accept") !== null,
  }),
  "transfer.reject": Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Reject",
    allows: (input: CantonRuleInput) =>
      parsed(input, "transfer.reject") !== null,
  }),
  "transfer.withdraw": Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Withdraw",
    allows: (input: CantonRuleInput) =>
      parsed(input, "transfer.withdraw") !== null,
  }),
  "mintOffer.accept": Object.freeze({
    templateId: DA_MINT_OFFER_TEMPLATE,
    choice: "MintOffer_Accept",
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
} satisfies Record<DefaultTokenAction, CantonRule>);

/** Every token-wallet rule (see {@link TOKEN_WALLET_ACTIONS}). */
const TOKEN_WALLET_RULES: readonly CantonRule[] = Object.freeze(
  DEFAULT_TOKEN_ACTIONS.map((action) => TOKEN_WALLET_ACTIONS[action]),
);

const PACKAGE_NAME_REFERENCE_PATTERN = /^#[^:\s]+:[^:\s]+:[^:\s]+$/u;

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
  const published = new Set<CantonRule>(TOKEN_WALLET_RULES);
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
  readonly now?: () => number;
}

/**
 * A deny-by-default command policy that allows only the listed commands: every command of the submission must match a
 * rule. It matches the exact package-name reference (`#pkg:Module:Entity`) and choice, so the package-ID form of a
 * template is refused, then runs the rule's `allows` predicate when it has one. It also refuses any non-empty
 * `packageIdSelectionPreference`: a preference can pin which vetted package version the reference runs, which a rule
 * naming only the reference cannot judge (canton-node-sdk wallets never send one).
 */
export function allowChoices(
  rules: readonly CantonRule[],
  options: AllowChoicesOptions = {},
): CantonPrivyCommandPolicy {
  const allows = ruleCheck(rules, options);
  return Object.freeze({
    check: async (input: CantonPrivyCommandCheckInput) =>
      everyCommand(input, allows) ? ALLOW : DENY,
  });
}

/** Whether `allows` accepts each of the submission's commands (at least one). */
function everyCommand(
  input: CantonPrivyCommandCheckInput,
  allows: (input: RuleCheckInput) => boolean,
): boolean {
  return (
    input.commands.length > 0 &&
    input.commands.every((command) =>
      allows({
        account: input.account,
        command,
        disclosedContracts: input.disclosedContracts,
        ...(input.packageIdSelectionPreference !== undefined
          ? { packageIdSelectionPreference: input.packageIdSelectionPreference }
          : {}),
      }),
    )
  );
}

/** {@link allowChoices}'s check of one command, synchronous. Internal (not re-exported by an entry). */
export function ruleCheck(
  rules: readonly CantonRule[],
  options: AllowChoicesOptions = {},
): (input: RuleCheckInput) => boolean {
  const now = options.now ?? Date.now;
  assertNoLooseDuplicates(rules);
  const checked = rules.map((rule) => {
    const valid =
      isRecord(rule) &&
      typeof rule.templateId === "string" &&
      PACKAGE_NAME_REFERENCE_PATTERN.test(rule.templateId) &&
      (rule.create === true
        ? rule.choice === undefined && rule.kind === undefined
        : typeof rule.choice === "string" &&
          rule.choice.length > 0 &&
          rule.create === undefined) &&
      (rule.kind === undefined ||
        rule.kind === "CreateAndExerciseCommand" ||
        rule.kind === "ExerciseByKeyCommand") &&
      (rule.allows === undefined || typeof rule.allows === "function");
    if (!valid) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "Each rule needs a #pkg:Module:Entity templateId, either a choice or create: true, and an optional allows function.",
      );
    }
    return Object.freeze({ ...rule });
  });
  return (input) => {
    const { command, packageIdSelectionPreference } = input;
    if (
      packageIdSelectionPreference !== undefined &&
      packageIdSelectionPreference.length > 0
    ) {
      return false;
    }
    const parts = cip103CommandParts(command);
    if (!parts) return false;
    const templateId = parts.body["templateId"];
    const choice = parts.body["choice"];
    const argument =
      parts.kind === "CreateCommand"
        ? parts.body["createArguments"]
        : parts.body["choiceArgument"];
    return checked.some((rule) => {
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
  read(input: CantonLedgerRead): Promise<unknown>;
}

/** The options of {@link tokenStandardPolicy}. */
export interface TokenStandardPolicyOptions<TCaller = unknown> {
  readonly actions?: readonly CantonTokenAction[];
  readonly rules?: readonly CantonRule[];
  readonly burn?: CantonBurnPolicy;
  /** The app's last check of each command; only exactly true (returned or resolved) allows. */
  readonly authorize?: (
    input: CantonPrivyCommandCheckInput<TCaller> & {
      readonly command: Cip103Command;
      /** The token-wallet action, when the command is one. */
      readonly action: CantonTokenCommand | null;
    },
  ) => boolean | Promise<boolean>;
  readonly now?: () => number;
}

/**
 * The opinionated default command policy: exactly `@fairmint/canton-node-sdk`'s token-wallet actions, each with its
 * argument check, deny by default. The server uses it when `policy.commands` is left out. Every command of a
 * submission must pass, in order.
 *
 * - `actions` narrows it to some actions (all by default).
 * - `rules` adds the app's own rules (with their own `allows`).
 * - Before a `TransferPreapproval` create it reads the server's ledger (`input.ledger`): refused while the party
 *   already holds a preapproval covering it (as node-sdk's wallet checks in the browser), and refused when the read
 *   fails.
 * - `burn` narrows burn requests (`burn.request`): a shorter deadline window, and UTC instants only (see
 *   {@link CantonBurnPolicy}).
 * - `authorize` is a last async check for the app (for example by `input.caller`, its own ledger read or a feature
 *   flag); a command is allowed only when it resolves true.
 */
export function tokenStandardPolicy<TCaller = unknown>(
  options: TokenStandardPolicyOptions<TCaller> = {},
): CantonPrivyCommandPolicy<TCaller> {
  const actions: DefaultTokenAction[] = [];
  for (const action of options.actions ?? DEFAULT_TOKEN_ACTIONS) {
    if (!isDefaultTokenAction(action)) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        `Unknown token-wallet action: ${String(action)}.`,
      );
    }
    actions.push(action);
  }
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
  const burnAllowed = burnPolicyCheck(options.burn);
  const now = options.now ?? Date.now;
  const allow = ruleCheck(
    [
      ...actions.map((action) => TOKEN_WALLET_ACTIONS[action]),
      ...(options.rules ?? []),
    ],
    options.now ? { now: options.now } : {},
  );
  const { authorize } = options;
  const allowsOne = async (
    input: CantonPrivyCommandCheckInput<TCaller>,
    command: Cip103Command,
  ): Promise<boolean> => {
    if (
      !allow({
        account: input.account,
        command,
        disclosedContracts: input.disclosedContracts,
        ...(input.packageIdSelectionPreference !== undefined
          ? { packageIdSelectionPreference: input.packageIdSelectionPreference }
          : {}),
      })
    ) {
      return false;
    }
    const action = parseCantonTokenCommand(command);
    if (action?.action === "burn.request" && !burnAllowed(action, now())) {
      return false;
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
      return false;
    }
    if (authorize === undefined) return true;
    return (await authorize({ ...input, command, action })) === true;
  };
  return Object.freeze({
    check: async (input: CantonPrivyCommandCheckInput<TCaller>) => {
      if (!isRecord(input) || input.commands.length === 0) return DENY;
      for (const command of input.commands) {
        if (!(await allowsOne(input, command))) return DENY;
      }
      return ALLOW;
    },
  });
}

/**
 * Whether the party already holds an active DA `TransferPreapproval` under the same operator and instrument admin that
 * covers the requested one (one for every instrument, or one naming every requested id). True, so the create is
 * refused, when the read fails or answers something it cannot read.
 */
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
 * Why the default policy refused a command it could not decide (a failed or unreadable coverage read), by the input it
 * was given, so the backend can hand it to `onError`. The policy still answers `false`.
 */
const policyRefusalCauses = new WeakMap<object, unknown>();

export function cantonPrivyPolicyRefusalCause(input: object): unknown {
  return policyRefusalCauses.get(input);
}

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
