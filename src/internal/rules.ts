/**
 * The backend's command policy: rules that allow a command by its template and choice and, for the token wallet, its
 * exact arguments. Re-exported by `./server`; not a package entry point. Pure: it reads the ledger only through the
 * port it is given.
 */
import {
  CantonPrivyError,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
  type CantonPrivyCip103DisclosedContract,
} from "../index.js";
import { cip103CommandParts, isRecord } from "./cip103.js";
import {
  AMULET_LOCKED_AMULET_TEMPLATE,
  AMULET_OWNER_EXPIRE_LOCK_CHOICE,
  CANTON_PRIVY_TOKEN_WALLET_ACTIONS,
  DA_ALLOCATION_FACTORY_TEMPLATE,
  DA_BURN_REQUEST_TEMPLATE,
  DA_MINT_OFFER_TEMPLATE,
  DA_TRANSFER_PREAPPROVAL_TEMPLATE,
  SPLICE_REQUESTED_AT_MAX_AGE_MS,
  SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS,
  TRANSFER_FACTORY_INTERFACE,
  TRANSFER_INSTRUCTION_INTERFACE,
  TRANSFER_INSTRUCTION_V2_INTERFACE,
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyTokenWalletAction,
  type CantonPrivyTokenWalletCommand,
} from "./token-wallet.js";

/** The only ledger reads the backend forwards. The adapter receives these constants, never the browser's string. */
export type CantonPrivyCip103Read =
  | {
      readonly requestMethod: "get";
      readonly resource: "/v2/state/ledger-end";
    }
  | {
      readonly requestMethod: "post";
      readonly resource:
        "/v2/state/active-contracts-page" | "/v2/state/active-contracts";
      /** Rebuilt and validated: filtered to the caller's party only. */
      readonly body: Readonly<Record<string, unknown>>;
    };

/** What a rule's `allows` predicate judges. */
export interface CantonPrivyCip103RuleInput {
  /** The account the command acts as (the backend confirmed the caller owns it). */
  readonly account: CantonPrivyCip103Account;
  readonly command: CantonPrivyCip103Command;
  /** The command's argument: `createArguments` of a `CreateCommand`, `choiceArgument` otherwise. */
  readonly argument: unknown;
  readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
  /** The policy's clock, in milliseconds. */
  readonly now: number;
}

/** A command a {@link allowCantonPrivyCip103Choices} rule allows. */
export interface CantonPrivyCip103CommandRule {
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
  readonly allows?: (input: CantonPrivyCip103RuleInput) => boolean;
}

/** What {@link allowCantonPrivyCip103Choices} and {@link cantonPrivyTokenWalletPolicy} judge: the backend's input. */
export interface CantonPrivyCip103CommandCheckInput {
  readonly account?: CantonPrivyCip103Account;
  readonly command: CantonPrivyCip103Command;
  readonly disclosedContracts?: readonly CantonPrivyCip103DisclosedContract[];
  readonly packageIdSelectionPreference?: readonly string[];
}

/** How far a `requestedAt` may be ahead of the backend's clock (node-sdk writes now - 60 s). */
const REQUESTED_AT_SKEW_MS = 5 * 60_000;
/** The furthest `executeBefore` a token-wallet rule accepts (node-sdk's defaults are 24 hours and 7 days). */
const MAX_EXECUTE_BEFORE_MS = 366 * 24 * 60 * 60_000;

function parsed<A extends CantonPrivyTokenWalletAction>(
  input: CantonPrivyCip103RuleInput,
  action: A,
): Extract<CantonPrivyTokenWalletCommand, { readonly action: A }> | null {
  const command = parseCantonPrivyTokenWalletCommand(input.command);
  return command?.action === action
    ? (command as Extract<
        CantonPrivyTokenWalletCommand,
        { readonly action: A }
      >)
    : null;
}

/** A V2 transfer-instruction command (the given action) acting as the caller alone: `actors` is exactly its party. */
function actsAlone(
  input: CantonPrivyCip103RuleInput,
  action:
    | "acceptTransferOfferV2"
    | "rejectTransferOfferV2"
    | "withdrawTransferOfferV2",
): boolean {
  const actors = parsed(input, action)?.actors;
  return (
    actors !== undefined &&
    actors.length === 1 &&
    actors[0] === input.account.partyId
  );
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
export const CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES: Readonly<
  Record<CantonPrivyTokenWalletAction, CantonPrivyCip103CommandRule>
> = Object.freeze({
  // The sender is the caller, and it names its own inputs, so a replayed transfer fails on archived holdings instead
  // of the registry picking fresh ones.
  transfer: Object.freeze({
    templateId: TRANSFER_FACTORY_INTERFACE,
    choice: "TransferFactory_Transfer",
    allows: (input: CantonPrivyCip103RuleInput) => {
      const transfer = parsed(input, "transfer");
      return (
        transfer !== null &&
        transfer.sender === input.account.partyId &&
        transfer.expectedAdmin === transfer.instrumentId.admin &&
        saneTimes(transfer.requestedAt, transfer.executeBefore, input.now, true)
      );
    },
  }),
  acceptTransferOffer: Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Accept",
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "acceptTransferOffer") !== null,
  }),
  rejectTransferOffer: Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Reject",
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "rejectTransferOffer") !== null,
  }),
  withdrawTransferOffer: Object.freeze({
    templateId: TRANSFER_INSTRUCTION_INTERFACE,
    choice: "TransferInstruction_Withdraw",
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "withdrawTransferOffer") !== null,
  }),
  // The V2 (CIP-0112) choices are controlled by `actors`, so the caller must act alone: another party in `actors` would
  // need its own signature, and a list without the caller acts for someone else. The registry checks the rest.
  acceptTransferOfferV2: Object.freeze({
    templateId: TRANSFER_INSTRUCTION_V2_INTERFACE,
    choice: "TransferInstruction_Accept",
    allows: (input: CantonPrivyCip103RuleInput) =>
      actsAlone(input, "acceptTransferOfferV2"),
  }),
  rejectTransferOfferV2: Object.freeze({
    templateId: TRANSFER_INSTRUCTION_V2_INTERFACE,
    choice: "TransferInstruction_Reject",
    allows: (input: CantonPrivyCip103RuleInput) =>
      actsAlone(input, "rejectTransferOfferV2"),
  }),
  withdrawTransferOfferV2: Object.freeze({
    templateId: TRANSFER_INSTRUCTION_V2_INTERFACE,
    choice: "TransferInstruction_Withdraw",
    allows: (input: CantonPrivyCip103RuleInput) =>
      actsAlone(input, "withdrawTransferOfferV2"),
  }),
  acceptMintOffer: Object.freeze({
    templateId: DA_MINT_OFFER_TEMPLATE,
    choice: "MintOffer_Accept",
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "acceptMintOffer") !== null,
  }),
  rejectMintOffer: Object.freeze({
    templateId: DA_MINT_OFFER_TEMPLATE,
    choice: "MintOffer_Reject",
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "rejectMintOffer") !== null,
  }),
  // The holder is the caller and names its holdings (DA merges and splits them), for the instrument's own admin.
  requestBurn: Object.freeze({
    templateId: DA_ALLOCATION_FACTORY_TEMPLATE,
    choice: "AllocationFactory_RequestBurn",
    allows: (input: CantonPrivyCip103RuleInput) => {
      const burn = parsed(input, "requestBurn");
      return (
        burn !== null &&
        burn.holder === input.account.partyId &&
        burn.expectedAdmin === burn.instrumentId.admin &&
        saneTimes(burn.requestedAt, burn.executeBefore, input.now)
      );
    },
  }),
  cancelBurnRequest: Object.freeze({
    templateId: DA_BURN_REQUEST_TEMPLATE,
    choice: "BurnRequest_Cancel",
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "cancelBurnRequest") !== null,
  }),
  // The receiver is the caller. A create archives nothing, so the ledger's command deduplication is what refuses a
  // replay; the policy's optional coverage read refuses a duplicate on top.
  createTransferPreapproval: Object.freeze({
    templateId: DA_TRANSFER_PREAPPROVAL_TEMPLATE,
    create: true,
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "createTransferPreapproval")?.receiver ===
      input.account.partyId,
  }),
  removeTransferPreapproval: Object.freeze({
    templateId: DA_TRANSFER_PREAPPROVAL_TEMPLATE,
    choice: "TransferPreapproval_Withdraw",
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "removeTransferPreapproval")?.actor ===
      input.account.partyId,
  }),
  // Only the empty argument node-sdk sends. The ledger enforces the rest: the choice's only controller is the holding's
  // owner (the caller, who alone signs), and it fails unless the lock's expiresAt has passed. Its only effect is the
  // owner's own Canton Coin, unlocked. The deprecated V1 choice and the holders' LockedAmulet_UnlockV2 stay refused.
  releaseExpiredLock: Object.freeze({
    templateId: AMULET_LOCKED_AMULET_TEMPLATE,
    choice: AMULET_OWNER_EXPIRE_LOCK_CHOICE,
    allows: (input: CantonPrivyCip103RuleInput) =>
      parsed(input, "releaseExpiredLock") !== null,
  }),
} satisfies Record<CantonPrivyTokenWalletAction, CantonPrivyCip103CommandRule>);

/** Every token-wallet rule (see {@link CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES}). */
export const CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES: readonly CantonPrivyCip103CommandRule[] =
  Object.freeze(
    CANTON_PRIVY_TOKEN_WALLET_ACTIONS.map(
      (action) => CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES[action],
    ),
  );

const PACKAGE_NAME_REFERENCE_PATTERN = /^#[^:\s]+:[^:\s]+:[^:\s]+$/u;

function ruleKey(rule: CantonPrivyCip103CommandRule): string {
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
function assertNoLooseDuplicates(
  rules: readonly CantonPrivyCip103CommandRule[],
): void {
  const published = new Set<CantonPrivyCip103CommandRule>(
    CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  );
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

/**
 * A deny-by-default command check that allows only the listed commands. It matches the exact package-name reference
 * (`#pkg:Module:Entity`) and choice, so the package-ID form of a template is refused, then runs the rule's `allows`
 * predicate when it has one (which needs `account`: without it such a rule refuses). It also refuses any non-empty
 * `packageIdSelectionPreference`: a preference can pin which vetted package version the reference runs, which a rule
 * naming only the reference cannot judge (canton-node-sdk wallets never send one).
 */
export function allowCantonPrivyCip103Choices(
  rules: readonly CantonPrivyCip103CommandRule[],
  options: { readonly now?: () => number } = {},
): (input: CantonPrivyCip103CommandCheckInput) => boolean {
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
            command: Object.freeze({ [parts.kind]: parts.body }),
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
export interface CantonPrivyBurnPolicy {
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
  burn: CantonPrivyBurnPolicy | undefined,
): (
  action: Extract<
    CantonPrivyTokenWalletCommand,
    { readonly action: "requestBurn" }
  >,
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
export interface CantonPrivyCip103LedgerReader {
  read(input: CantonPrivyCip103Read): Promise<unknown>;
}

/**
 * The opinionated default command policy: exactly `@fairmint/canton-node-sdk`'s token-wallet actions, each with its
 * argument check, deny by default. The backend uses it when `authorizeCommand` is left out.
 *
 * - `actions` narrows it to some actions (all by default).
 * - `rules` adds the app's own rules (with their own `allows`).
 * - `ledger` adds a read before a `TransferPreapproval` create: refused while the party already holds a preapproval
 *   covering it (as node-sdk's wallet checks in the browser), and refused when the read fails. The backend passes its
 *   own ledger.
 * - `burn` narrows burn requests (`requestBurn`): a shorter deadline window, and UTC instants only (see
 *   {@link CantonPrivyBurnPolicy}).
 * - `authorize` is a last async check for the app (for example its own ledger read or a feature flag); the command is
 *   allowed only when it resolves true.
 */
export function cantonPrivyTokenWalletPolicy(
  options: {
    readonly actions?: readonly CantonPrivyTokenWalletAction[];
    readonly rules?: readonly CantonPrivyCip103CommandRule[];
    readonly ledger?: CantonPrivyCip103LedgerReader;
    readonly burn?: CantonPrivyBurnPolicy;
    readonly authorize?: (
      input: CantonPrivyCip103CommandCheckInput & {
        readonly account: CantonPrivyCip103Account;
        /** The token-wallet action, when the command is one. */
        readonly action: CantonPrivyTokenWalletCommand | null;
      },
    ) => boolean | Promise<boolean>;
    readonly now?: () => number;
  } = {},
): (input: CantonPrivyCip103CommandCheckInput) => Promise<boolean> {
  const actions = options.actions ?? CANTON_PRIVY_TOKEN_WALLET_ACTIONS;
  for (const action of actions) {
    if (!CANTON_PRIVY_TOKEN_WALLET_ACTIONS.includes(action)) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        `Unknown token-wallet action: ${String(action)}.`,
      );
    }
  }
  if (
    options.ledger !== undefined &&
    (!isRecord(options.ledger) || typeof options.ledger.read !== "function")
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "ledger must have a read function.",
    );
  }
  const burnAllowed = burnPolicyCheck(options.burn);
  const now = options.now ?? Date.now;
  const allow = allowCantonPrivyCip103Choices(
    [
      ...actions.map(
        (action) => CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES[action],
      ),
      ...(options.rules ?? []),
    ],
    options.now ? { now: options.now } : {},
  );
  const { ledger, authorize } = options;
  return async (input) => {
    const { account } = input;
    if (!account || !allow(input)) return false;
    const action = parseCantonPrivyTokenWalletCommand(input.command);
    if (action?.action === "requestBurn" && !burnAllowed(action, now())) {
      return false;
    }
    if (
      ledger !== undefined &&
      action?.action === "createTransferPreapproval" &&
      (await transferPreapprovalCovered(
        ledger,
        account.partyId,
        action,
        (error) => policyRefusalCauses.set(input, error),
      ))
    ) {
      return false;
    }
    if (authorize === undefined) return true;
    return (await authorize({ ...input, account, action })) === true;
  };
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
  ledger: CantonPrivyCip103LedgerReader,
  partyId: string,
  requested: Extract<
    CantonPrivyTokenWalletCommand,
    { readonly action: "createTransferPreapproval" }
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
