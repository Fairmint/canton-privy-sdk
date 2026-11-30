/**
 * An organization's token actions: one declared list of the CNTN token-wallet actions an organization (key-quorum)
 * wallet may take, with an optional rule per action. The same list feeds the wallet's policy (the SDK-side content
 * check before a Privy intent) and the backend's command policy (checked at `prepare` and again at an organization's
 * `execute`), so the two can never disagree. Server only; re-exported by `../server.ts`.
 */
import { CantonPrivyError } from "../../core/errors.js";
import { isRecord } from "../../internal/cip103.js";
import type {
  CantonPrivyCommandCheckInput,
  CantonPrivyCommandPolicy,
} from "../../core/policy-types.js";
import {
  tokenStandardPolicy,
  type CantonBurnPolicy,
} from "../../internal/rules.js";
import {
  parseCantonTokenCommand,
  type CantonTokenAction,
  type CantonTokenCommand,
} from "../../internal/token-wallet.js";
import type {
  NonEmptyStrings,
  PrivyServerWalletPolicy,
} from "../managed/types.js";

/**
 * The token-wallet actions an organization may take: every CNTN action of `@fairmint/canton-node-sdk`'s wallet (offers,
 * mint offers, preapprovals, transfers and burns). `lock.release` (Canton Coin's own lock release) is not one.
 */
export type CantonPrivyOrganizationTokenAction = Exclude<
  CantonTokenAction,
  "lock.release"
>;

/** Every {@link CantonPrivyOrganizationTokenAction}, in node-sdk's order. */
export const CNTN_TOKEN_ACTIONS: readonly CantonPrivyOrganizationTokenAction[] =
  Object.freeze([
    "transfer",
    "transfer.accept",
    "transfer.reject",
    "transfer.withdraw",
    "mintOffer.accept",
    "mintOffer.reject",
    "burn.request",
    "burn.cancel",
    "preapproval.create",
    "preapproval.remove",
  ]);

/** The token-wallet command of one action, read back (`parseCantonTokenCommand`), narrowed to `A`. */
export type CantonTokenCommandOf<A extends CantonTokenAction> =
  CantonTokenCommand extends infer C
    ? C extends { readonly action: infer K }
      ? A extends K
        ? Omit<C, "action"> & { readonly action: A }
        : never
      : never
    : never;

/**
 * One declared action's rule: `true` allows every command of the action that the published argument check accepts (the
 * organization's own party, node-sdk's exact shape); a predicate narrows it further (for example a preapproval only for
 * one issuer). Deny by default: only exactly `true`, returned or resolved, allows; anything else or a throw denies.
 */
export type CantonPrivyOrganizationTokenActionRule<
  A extends CantonPrivyOrganizationTokenAction,
> =
  | true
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
   * the declared actions and its rule allows it. Every message is denied. Each allow has a fresh `decisionId`.
   */
  walletPolicy(input: {
    readonly id: string;
    readonly privyPolicyIds: NonEmptyStrings;
    /** The organization party's hint (`partyHint::fingerprint`). */
    readonly partyHint: string;
    /** The organization's party, or null before it was allocated (every transaction is then denied). */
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
 * one list. An empty list, an unknown action (`lock.release` included) or a rule that is neither `true` nor a
 * function throws `INVALID_SIGNING_REQUEST`.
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
    if (!(CNTN_TOKEN_ACTIONS as readonly string[]).includes(key)) {
      throw invalid(`Unknown organization action: ${key}.`);
    }
    const rule: unknown = (rules as Record<string, unknown>)[key];
    if (rule !== true && typeof rule !== "function") {
      throw invalid(
        `The rule for ${key} must be true or a function of { partyId, command }.`,
      );
    }
    table.set(
      key as CantonPrivyOrganizationTokenAction,
      rule as CantonPrivyOrganizationTokenActionRule<CantonPrivyOrganizationTokenAction>,
    );
  }
  // node-sdk's order, whatever the object's.
  const actions = Object.freeze(
    CNTN_TOKEN_ACTIONS.filter((action) => table.has(action)),
  ) as readonly A[];

  /** Whether the command is a declared action that its rule allows for `partyId`. Never throws. */
  const allows = async (
    partyId: string,
    command: CantonTokenCommand | null,
  ): Promise<boolean> => {
    if (command === null) return false;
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
          if (intent.kind !== "transaction") {
            return deny("An organization signs no messages.");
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
          let command: CantonTokenCommand | null;
          try {
            command = parseCantonTokenCommand(intent.command);
          } catch {
            command = null;
          }
          return (await allows(partyId, command))
            ? allow()
            : deny("Not one of the organization's allowed actions.");
        },
      };
      return Object.freeze(policy);
    },
    commandPolicy<TCaller = unknown>(
      input: {
        readonly burn?: CantonBurnPolicy;
        readonly now?: () => number;
        readonly personal?: CantonPrivyCommandPolicy<TCaller>;
      } = {},
    ): CantonPrivyCommandPolicy<TCaller> {
      if (!isRecord(input as unknown)) {
        throw invalid("commandPolicy takes { burn?, now?, personal? }.");
      }
      const { personal } = input;
      if (
        personal !== undefined &&
        (!isRecord(personal as unknown) || typeof personal.check !== "function")
      ) {
        throw invalid("commandPolicy's personal must be a command policy.");
      }
      const organizationPolicy = tokenStandardPolicy<TCaller>({
        actions,
        ...(input.burn !== undefined ? { burn: input.burn } : {}),
        ...(input.now !== undefined ? { now: input.now } : {}),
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
