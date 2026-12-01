/**
 * The server's `policy`: every decision the app makes about a caller, in one object. Evaluation order: `writes` (for
 * `handle` and `call`) → `account` → `party` / `organization` → `commands`. Deny by default everywhere: only exactly
 * `true` (or `{ allow: true }`) allows; anything else or a throw refuses.
 *
 * Append-only after Phase 0: fields are added, never renamed.
 */

import type { CantonLedgerReader } from "../internal/rules.js";
import type {
  Cip103Account,
  Cip103Command,
  Cip103DisclosedContract,
} from "./cip103-types.js";
import type { CantonPrivyRpcOps } from "./wire.js";

/** The backend operations a policy is asked about. */
export type CantonPrivyOperation = keyof CantonPrivyRpcOps;

/** The account a caller claims: its party and key, before `policy.account` admits it. */
export type CantonPrivyAccountClaim = Cip103Account;

/**
 * What `policy.account` returns to admit the caller: the claimed account, plus `organization: true` when it is an
 * organization's (a key-quorum wallet's) party. A personal account returns just `{ partyId, publicKeyDer }` (or
 * `organization: false`).
 */
export interface CantonPrivyAccount extends Cip103Account {
  /**
   * True for an organization's party: the server then refuses its `prepare`, `prepareParty`, `execute` and
   * `allocateParty` unless they are an organization's (-32602, `submitted: false`), so a caller (for example one
   * reaching an organization server over HTTP) cannot skip `policy.organization.actor` by leaving the `organization`
   * flag out. Any value but `true`, `false` or absent refuses the call (4100). In a command policy's input it says
   * whether the operation is an organization's.
   */
  readonly organization?: boolean;
}

/**
 * What a caller does to an organization wallet's operation, as `policy.organization.actor` is asked. For a party
 * proposal (`kind: "party"`), `execute` is the party's allocation.
 */
export type CantonPrivyOrganizationAction =
  "propose" | "approve" | "reject" | "close" | "execute";

/** Which organization operation `policy.organization.actor` is asked about: a `transaction` or the organization's `party`. */
export type CantonPrivyOrganizationOperationKind = "transaction" | "party";

/** What `policy.organization.actor` judges. */
export interface CantonPrivyOrganizationActorInput<TCaller> {
  /** The caller, as the app authenticated it (for an approval, the approving member or delegate). */
  readonly caller: TCaller;
  /** The organization's party, as `policy.account` confirmed it (for a party proposal, the party to create). */
  readonly account: Cip103Account;
  readonly action: CantonPrivyOrganizationAction;
  /** A transaction or the organization's party. */
  readonly kind: CantonPrivyOrganizationOperationKind;
  /** The prepared operation, for `approve`, `reject`, `close` and `execute`. */
  readonly operationId?: string;
}

/** What `policy.party.allow` judges: may this caller create this party? */
export interface CantonPrivyPartyAllowInput<TCaller> {
  readonly caller: TCaller;
  readonly account: Cip103Account;
  readonly partyHint: string;
}

/**
 * What `policy.party.allocate` receives: the verified party about to be allocated for `caller`, and `allocate`, the
 * ledger allocation itself. The hook runs the app's critical section around it (lock, recheck, `await allocate()`,
 * persist) and returns once it is done.
 */
export interface CantonPrivyPartyAllocateInput<TCaller> {
  readonly caller: TCaller;
  readonly account: Cip103Account;
  readonly partyId: string;
  readonly partyHint: string;
  /**
   * The caller's request, when the transport gave one (`handle` passes the HTTP request's signal). The server sets no
   * deadline on the hook: it must settle on its own, and may use this to give up waiting on a lock.
   */
  readonly signal?: AbortSignal;
  /**
   * Hands the signed topology to the ledger. Call it at most once (a second call returns the same promise), and only
   * while the hook runs. Its result is checked before it resolves (`created` or `already-existed`; anything else
   * rejects). Once called, any failure is "outcome unknown" (-32002): the party may exist.
   */
  readonly allocate: () => Promise<{
    readonly outcome: "created" | "already-existed";
  }>;
}

/** What `policy.party.onAllocated` receives: a party allocated or recovered for `caller`. */
export interface CantonPrivyPartyAllocatedEvent<TCaller> {
  readonly caller: TCaller;
  readonly account: Cip103Account;
  readonly partyId: string;
  readonly partyHint: string;
  /** `recovered`: `findParty` found it on the participant; nothing was allocated by this call. */
  readonly outcome: "created" | "already-existed" | "recovered";
  readonly recovered: boolean;
}

/** What a command policy judges: one submission's commands, for one account. */
export interface CantonPrivyCommandCheckInput<TCaller = unknown> {
  /**
   * `prepare` for every prepared transaction; `organization.execute` when an organization operation's execute asks
   * again (the policy in force then decides too). `execute` is reserved.
   */
  readonly operation: "prepare" | "execute" | "organization.execute";
  /** The account the commands act as; `organization: true` for an organization operation. */
  readonly account: CantonPrivyAccount;
  /** The submission's commands, in order (one today; at most 8). */
  readonly commands: readonly Cip103Command[];
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  /** A read-only view of the server's ledger (for example a preapproval coverage read). */
  readonly ledger: CantonLedgerReader;
  readonly signal?: AbortSignal;
  /** The caller, as the app authenticated it. */
  readonly caller: TCaller;
  /** The synchronizer the caller asked for, when it named one. */
  readonly synchronizerId?: string;
  /**
   * The vetted package IDs the caller asked the ledger to prefer, when it named any. It can pin which vetted version a
   * `#pkg:Module:Entity` reference resolves to; `allowChoices` and `tokenStandardPolicy` refuse any.
   */
  readonly packageIdSelectionPreference?: readonly string[];
}

/**
 * A command policy's answer. `replaceDisclosedContracts` (on an allow) is the list the server hands the ledger instead
 * of the caller's. A denial's `reason` reaches the caller as `error.data.reason` (bounded, single line: never a secret),
 * and its `code` as `error.data.backendCode`.
 */
export type CantonPrivyCommandDecision =
  | {
      readonly allow: true;
      readonly replaceDisclosedContracts?: readonly Cip103DisclosedContract[];
    }
  | {
      readonly allow: false;
      readonly code?: "DISCLOSED_CONTRACT_REFUSED" | "POLICY_DENIED";
      readonly reason?: string;
    };

/**
 * The server's write policy for commands: asked once per submission with every command. Deny wins: a throw or anything
 * but `{ allow: true }` denies (-32000 `category: "not-allowed"`; a throw is -32603), with `submitted: false`.
 */
export interface CantonPrivyCommandPolicy<TCaller = unknown> {
  check(
    input: CantonPrivyCommandCheckInput<TCaller>,
  ): Promise<CantonPrivyCommandDecision>;
}

/** The server's `policy`: who may write, which account a caller is, and what it may create, approve and submit. */
export interface CantonPrivyPolicy<TCaller> {
  /**
   * Deny by default: `prepare`, `execute`, `prepareParty` and `allocateParty` (and `findParty` when
   * `party.onAllocated` is set, since a hit then records the party) run through `handle` and `call` only when this
   * returns exactly true. `() => true` lets every authenticated caller write; each write still passes the rest of the
   * policy. The server-wallet and organization facades act in process for the app's own code and are not asked.
   */
  writes(caller: TCaller, op: CantonPrivyOperation): boolean | Promise<boolean>;
  /**
   * Confirms the caller owns the claimed account. For a user caller, typically
   * `assertPrivyIdentityLinkedCantonKey({ verifiedIdentity, publicKeyDer: claimed.publicKeyDer })` plus, except for
   * `listParties`, `findParty`, `prepareParty` and `allocateParty` (the party may not exist or be recorded yet), the
   * app's own record mapping that key to `claimed.partyId`. For a server wallet's caller, the key the SDK resolved.
   * Return the account, or null (or throw) to refuse with 4100.
   *
   * For an organization's party, return it with `organization: true`: its writes are then refused unless marked an
   * organization's, so `organization.actor` is always asked. It is the only gate of `findParty` and `listParties`,
   * which no actor hook is asked for.
   */
  account(
    caller: TCaller,
    claimed: CantonPrivyAccountClaim,
    op: CantonPrivyOperation,
  ): Promise<CantonPrivyAccount | null>;
  /**
   * The command policy. Defaults to `tokenStandardPolicy()`: the token-wallet actions with their argument checks and
   * the preapproval coverage read. Asked at `prepare` and again at an organization operation's `execute`.
   */
  readonly commands?: CantonPrivyCommandPolicy<TCaller>;
  /** Party onboarding (with the server's `parties` port). */
  readonly party?: {
    /**
     * May this caller create this party? Asked for `prepareParty` only (a lookup creates nothing). Defaults to allow:
     * the server already holds the party to the caller's own key. False refuses it (-32000 "Party not allowed.");
     * throw `CantonPrivyPartyRefusedError` with a `reason` to tell the browser why. Any other throw is -32603.
     */
    allow?(
      input: CantonPrivyPartyAllowInput<TCaller>,
    ): boolean | Promise<boolean>;
    /**
     * Wraps the ledger allocation of `allocateParty`, once the signed topology is verified: the app's critical section
     * (lock, recheck its own rules, `await input.allocate()`, persist). Throw `CantonPrivyPartyRefusedError` before
     * calling `allocate()` to refuse the party (-32000, `submitted: false`); any other throw before it is -32603,
     * `submitted: false`. Once `allocate()` was called, a failure is -32002 (outcome unknown). Returning without
     * calling `allocate()` is -32603, `submitted: false`.
     */
    allocate?(
      input: CantonPrivyPartyAllocateInput<TCaller>,
    ): Promise<void> | void;
    /**
     * Stores the app's own record of the party; awaited. Called for every allocated party and every party `findParty`
     * finds (`recovered`). It may run more than once for the same party, so make it an upsert. With it set, `findParty`
     * is a write (`writes` is asked).
     */
    onAllocated?(
      event: CantonPrivyPartyAllocatedEvent<TCaller>,
    ): void | Promise<void>;
  };
  /** Organization (key-quorum) wallets, with the server's `organization` option. */
  readonly organization?: {
    /**
     * Deny by default: may `caller` take `action` for this organization party? Required with the server's
     * `organization` option. Asked at `prepare` and `prepareParty` (`propose`), at `organizationAction` (`approve`,
     * `reject`, `close`) and at `execute` and `allocateParty` (`execute`, before the replay claim). Check the app's own
     * record of the organization's members and delegates: Privy checks only that each approval is a quorum member's.
     */
    actor?(
      input: CantonPrivyOrganizationActorInput<TCaller>,
    ): boolean | Promise<boolean>;
  };
}
