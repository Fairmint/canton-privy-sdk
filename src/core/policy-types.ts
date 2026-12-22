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
import type {
  CantonPrivyOrganizationApprover,
  CantonPrivyOrganizationChange,
  CantonPrivyOrganizationSignerSet,
} from "./organization-types.js";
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

/**
 * What a caller does to a signers or change proposal (`kind: "signers"` or `"change"`), as `policy.organization.actor`
 * is asked. Privy applies an approved one itself; `resume` reads (and adopts) it.
 */
export type CantonPrivyOrganizationChangeAction =
  "propose" | "approve" | "reject" | "resume";

/** Which organization operation `policy.organization.actor` is asked about: a `transaction` or the organization's `party`. */
export type CantonPrivyOrganizationOperationKind = "transaction" | "party";

/**
 * What `policy.organization.actor` judges, by `kind`: a transaction or the organization's party
 * ({@link CantonPrivyOrganizationOperationActorInput}), a change of its signers
 * ({@link CantonPrivyOrganizationSignersActorInput}), or a change of its wallet's owner, additional signers or policies
 * ({@link CantonPrivyOrganizationChangeActorInput}), or a message signed as its party
 * ({@link CantonPrivyOrganizationMessageActorInput}). Deny by default: only exactly `true` allows.
 *
 * The app's own organization rules go here, and the SDK enforces none of them: who may propose, approve, reject or
 * execute; for signers, a minimum threshold, a backup signer, whether a member may veto their own removal, and whether
 * one member's reject is enough. A single signer (one user or one key at threshold 1) is discouraged: losing that signer
 * loses the wallet, its party and everything it holds, with no recovery. Refuse it here unless the app accepts that
 * disaster-recovery risk.
 */
export type CantonPrivyOrganizationActorInput<TCaller> =
  | CantonPrivyOrganizationOperationActorInput<TCaller>
  | CantonPrivyOrganizationSignersActorInput<TCaller>
  | CantonPrivyOrganizationChangeActorInput<TCaller>
  | CantonPrivyOrganizationMessageActorInput<TCaller>;

/** What every {@link CantonPrivyOrganizationActorInput} carries. */
interface OrganizationActorInputBase<TCaller> {
  /** The caller, as the app authenticated it (for an approval, the approving member or delegate). */
  readonly caller: TCaller;
  /** For `approve`: whose approval it is (never the token or signature). */
  readonly approver?: CantonPrivyOrganizationApprover;
}

/** A transaction or the organization's party, at the backend's `prepare`, `organizationAction`, `execute` or `allocateParty`. */
export interface CantonPrivyOrganizationOperationActorInput<
  TCaller,
> extends OrganizationActorInputBase<TCaller> {
  readonly kind: CantonPrivyOrganizationOperationKind;
  /** The organization's party, as `policy.account` confirmed it (for a party proposal, the party to create). */
  readonly account: Cip103Account;
  /** What the caller is about to do to the operation. */
  readonly action: CantonPrivyOrganizationAction;
  /** The prepared operation, for `approve`, `reject`, `close` and `execute`. */
  readonly operationId?: string;
}

/**
 * A change of the organization's signers (`propose({ kind: "signers" })`): from the signers now to `to`, the whole end
 * state (users, keys and threshold). Asked before any Privy write.
 */
export interface CantonPrivyOrganizationSignersActorInput<
  TCaller,
> extends OrganizationActorInputBase<TCaller> {
  readonly kind: "signers";
  /** What the caller is about to do to the change. */
  readonly action: CantonPrivyOrganizationChangeAction;
  /** Privy's ID of the organization's wallet. */
  readonly walletId: string;
  /**
   * The organization's party, when the spec names its `partyId` (signers may change before the party exists). Not asked
   * of `policy.account`: a signers change is the wallet's, and judged here alone.
   */
  readonly account?: Cip103Account;
  /** The signers now (for `propose`, the app's declaration). */
  readonly from: CantonPrivyOrganizationSignerSet;
  /** The signers proposed. A single signer is a disaster-recovery risk (see {@link CantonPrivyOrganizationActorInput}). */
  readonly to: CantonPrivyOrganizationSignerSet;
  /** Privy's intent, for every action but `propose`. */
  readonly intentId?: string;
}

/**
 * A change of the organization's wallet owner, additional signers, or policies and their rules
 * (`propose({ kind: "change" })`), approved by `from`. Asked before any Privy write.
 */
export interface CantonPrivyOrganizationChangeActorInput<
  TCaller,
> extends OrganizationActorInputBase<TCaller> {
  readonly kind: "change";
  /** What the caller is about to do to the change. */
  readonly action: CantonPrivyOrganizationChangeAction;
  /** Privy's ID of the organization's wallet. */
  readonly walletId: string;
  /** The organization's party, when the spec names its `partyId`. Not asked of `policy.account`. */
  readonly account?: Cip103Account;
  /** The signers that approve the change (for `propose`, the app's declaration). */
  readonly from: CantonPrivyOrganizationSignerSet;
  /** The change itself, whole. */
  readonly change: CantonPrivyOrganizationChange;
  /** Privy's intent, for every action but `propose`. */
  readonly intentId?: string;
  /** The ticket came from `recoverChanges` and the app has not confirmed it as its own. */
  readonly recovered?: true;
}

/**
 * A message signed as the organization's party (`propose({ kind: "message" })`), approved by its signers. Asked before
 * any Privy write, and by `status` (`resume`) before the signature is returned.
 */
export interface CantonPrivyOrganizationMessageActorInput<
  TCaller,
> extends OrganizationActorInputBase<TCaller> {
  readonly kind: "message";
  /** What the caller is about to do to the message. */
  readonly action: CantonPrivyOrganizationChangeAction;
  /** Privy's ID of the organization's wallet. */
  readonly walletId: string;
  /** The organization's party, whose key signs. Not asked of `policy.account`. */
  readonly account: Cip103Account;
  /** The exact text signed (its UTF-8 bytes). */
  readonly message: string;
  /** Privy's intent, for every action but `propose`. */
  readonly intentId?: string;
}

/** What `policy.party.allow` judges: may this caller create this party? */
export interface CantonPrivyPartyAllowInput<TCaller> {
  /** The caller, as the app authenticated it. */
  readonly caller: TCaller;
  /** The account `policy.account` confirmed: the party to create and its key. */
  readonly account: Cip103Account;
  /** The party ID's hint, the part before `::`: public and permanent on the ledger. */
  readonly partyHint: string;
}

/** What `allocate()` resolves with in `policy.party.allocate`. */
export type CantonPrivyPartyAllocation =
  | { readonly outcome: "created" | "already-existed" }
  | {
      /** Submitted, and not a party until its other hosts accept it. */
      readonly outcome: "pending";
      /**
       * What each other host submits to its own participant to accept the party. Send it to their operators; it holds
       * no secret. Not available before the submission: whoever has it can submit the party.
       */
      readonly signedTopology: CantonPrivySignedPartyTopology;
    };

/** A party's topology and its key's signature: the content of `POST /v2/parties/external/allocate` on any host. */
export interface CantonPrivySignedPartyTopology {
  /** The synchronizer the party is created on. */
  readonly synchronizerId: string;
  /** The serialized topology transactions, base64. */
  readonly topologyTransactions: readonly string[];
  /** The party key's raw Ed25519 signature over their multi-hash, base64. */
  readonly signatureBase64: string;
  /** The fingerprint of the key that signed (`signedBy`): the part of the party ID after `::`. */
  readonly publicKeyFingerprint: string;
}

/**
 * What `policy.party.allocate` receives: the verified party about to be allocated for `caller`, and `allocate`, the
 * ledger allocation itself. The hook runs the app's critical section around it (lock, recheck, `await allocate()`,
 * persist) and returns once it is done.
 */
export interface CantonPrivyPartyAllocateInput<TCaller> {
  /** The caller, as the app authenticated it. */
  readonly caller: TCaller;
  /** The account `policy.account` confirmed. */
  readonly account: Cip103Account;
  /** The party to allocate, checked against the signed topology. */
  readonly partyId: string;
  /** The party ID's hint, the part before `::`. */
  readonly partyHint: string;
  /**
   * The caller's request, when the transport gave one (`handle` passes the HTTP request's signal). The server sets no
   * deadline on the hook: it must settle on its own, and may use this to give up waiting on a lock.
   */
  readonly signal?: AbortSignal;
  /**
   * Hands the signed topology to the ledger. Call it at most once (a second call returns the same promise), and only
   * while the hook runs. Its result is checked before it resolves (`created`, `already-existed`, or `pending` while the
   * party's other hosts have not accepted it). Once called, any failure is "outcome unknown" (-32002): the party may
   * exist. When the ledger was asked and its answer is not known, it rejects with
   * `CantonPrivyPartyOutcomeUnknownError`, which holds the `signedTopology` too.
   */
  readonly allocate: () => Promise<CantonPrivyPartyAllocation>;
}

/** What `policy.party.onAllocated` receives: a party allocated or recovered for `caller`. */
export interface CantonPrivyPartyAllocatedEvent<TCaller> {
  /** The caller, as the app authenticated it. */
  readonly caller: TCaller;
  /** The account `policy.account` confirmed. */
  readonly account: Cip103Account;
  /** The party, which exists on the participant. */
  readonly partyId: string;
  /** The party ID's hint, the part before `::`. */
  readonly partyHint: string;
  /** `recovered`: `findParty` found it on the participant; nothing was allocated by this call. */
  readonly outcome: "created" | "already-existed" | "recovered";
  /** True when an existing party was found (`outcome` `recovered`) and nothing was allocated. */
  readonly recovered: boolean;
}

/** What a command policy judges: one submission's commands, for one account. */
export interface CantonPrivyCommandCheckInput<TCaller = unknown> {
  /**
   * `prepare` for every prepared transaction; `execute` when its execute asks again, and `organization.execute` for an
   * organization operation's execute (the policy in force then decides too). At execute the commands, disclosed
   * contracts, synchronizer and package preference are the ones prepare was asked about, kept in the binding token.
   */
  readonly operation: "prepare" | "execute" | "organization.execute";
  /** The account the commands act as; `organization: true` for an organization operation. */
  readonly account: CantonPrivyAccount;
  /** The submission's commands, in order (1 to 32). */
  readonly commands: readonly Cip103Command[];
  /** The contracts the caller discloses with the submission. */
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  /** A read-only view of the server's ledger (for example a preapproval coverage read). */
  readonly ledger: CantonLedgerReader;
  /** The caller's request, at `prepare`: once it aborts, the decision is no longer read. */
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
      /** The disclosed contracts to submit instead of the caller's; read at `prepare` only. */
      readonly replaceDisclosedContracts?: readonly Cip103DisclosedContract[];
    }
  | {
      readonly allow: false;
      /** The refusal's `error.data.backendCode`; none when left out. */
      readonly code?: "DISCLOSED_CONTRACT_REFUSED" | "POLICY_DENIED";
      /** Sent to the caller as `error.data.reason`: one line, at most 300 characters, never a secret. */
      readonly reason?: string;
    };

/**
 * The server's write policy for commands: asked with every command of a submission at `prepare`, and again at `execute`
 * (an organization operation's before the replay claim; any other's refusal claims, and so closes, the operation first,
 * or answers -32002 when it was already claimed). Deny wins: a throw or anything but `{ allow: true }` denies (-32000
 * `category: "not-allowed"`, 4100 at an organization operation's execute; a throw is -32603), with `submitted: false`.
 * At execute, unless the server's replay store declares `shared: true`, an account's refusal is -32002 (outcome unknown)
 * with the same `category`, `backendCode` and `reason`: another instance may have executed it. At execute a
 * `replaceDisclosedContracts` is ignored, not checked: the transaction was prepared already.
 */
export interface CantonPrivyCommandPolicy<TCaller = unknown> {
  /** Judges one submission; only `{ allow: true }` allows it. */
  check(
    input: CantonPrivyCommandCheckInput<TCaller>,
  ): Promise<CantonPrivyCommandDecision>;
}

/**
 * The server's `policy`: who may write, which account a caller is, and what it may create, approve and submit.
 *
 * Evaluation order, for every request `handle` and `call` serve (each step only for the operations it covers):
 *
 * 1. `writes(caller, op)`: for a write (`prepare`, `execute`, `prepareParty`, `allocateParty`, and `findParty` when
 *    `party.onAllocated` is set), after authentication and the rate limit.
 * 2. `account(caller, claimed, op)`: every operation that names an account.
 * 3. The party and organization hooks: `organization.actor` first when the operation is an organization's (`propose`
 *    at `prepare` and `prepareParty`, `execute` at `execute` and `allocateParty`), then `party.allow` (`prepareParty`)
 *    or `party.allocate` (`allocateParty`).
 * 4. `commands.check`: at `prepare`, and again at `execute` (an organization operation's before the replay claim).
 *
 * The first step that refuses ends the request: no later step is asked, nothing is claimed and nothing reaches the
 * ledger (`submitted: false`). The one exception is `commands.check` refusing at `execute` an operation that is not an
 * organization's: the operation is claimed first, so a retry of one already accepted answers -32002 instead (and, unless
 * the replay store declares `shared: true`, any such refusal). Deny wins and deny is the default: only exactly `true` (`{ allow: true }` for
 * `commands`, a returned account for `account`) allows. Anything else refuses, and so does a throw or a rejection (a
 * throw is never read as an allow; `writes`, `commands` and the party hooks answer it -32603, `account` and
 * `organization.actor` 4100).
 *
 * A hook that could not ask Privy throws a `CantonPrivyError` with code `PRIVY_UNAVAILABLE` or `PRIVY_RATE_LIMITED`, as
 * the SDK's own Privy lookups do: `writes`, `account`, `organization.actor` (for a transaction or party), `party.allow`,
 * `party.allocate` before `allocate()` and `commands` then answer HTTP 503 (-32603 or -32005, category `unavailable` or
 * `rate-limited`, `submitted: false`, and `retryAfterMs` with a `retry-after` header when the error has it), so an
 * outage never reads as a refusal of the caller. `commands` at an account's `execute` keeps the exception above.
 *
 * The organization marker: an account `account` returns with `organization: true` writes only as an organization. Its
 * `prepare`, `prepareParty` and `allocateParty` without the request's `organization` flag are refused before step 3
 * (-32602), and its `execute` runs only an organization operation's token, so `organization.actor` is always asked for
 * it.
 *
 * When a step refuses, the server's `onError` receives the request's decisions so far, in this order
 * (`CantonPrivyServerErrorEvent.decisions`, a list of {@link CantonPrivyPolicyDecision}).
 */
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
   * the preapproval coverage read. Asked at `prepare` and again at `execute`, so a rule that now denies refuses an
   * operation signed before it changed.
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
     * Deny by default: may `caller` take `action` for this organization? Required with the server's `organization`
     * option. For a transaction or party (`kind` `transaction`, `party`): asked at `prepare` and `prepareParty`
     * (`propose`), at `organizationAction` (`approve`, `reject`, `close`) and at `execute` and `allocateParty`
     * (`execute`, before the replay claim). For a signers or change proposal (`kind` `signers`, `change`): asked by
     * `server.organization(spec)` for `propose`, `approve`, `reject` and `resume`, with `from` and `to` (or the change),
     * before any Privy write; a refusal or throw is `MANAGED_POLICY_DENIED`. A message (`kind` `message`) is asked the
     * same, with its text, and `resume` before its signature is returned. Check the app's own record of the
     * organization's members and delegates, and its signer policy (see {@link CantonPrivyOrganizationActorInput}):
     * Privy checks only that each approval is a quorum member's.
     */
    actor?(
      input: CantonPrivyOrganizationActorInput<TCaller>,
    ): boolean | Promise<boolean>;
  };
}

/**
 * A step of {@link CantonPrivyPolicy}, as a {@link CantonPrivyPolicyDecision} names it: the hook asked
 * (`writes`, `account`, `organization.actor`, `party.allow`, `party.allocate`, `commands`).
 */
export type CantonPrivyPolicyStep =
  | "writes"
  | "account"
  | "organization.actor"
  | "party.allow"
  | "party.allocate"
  | "commands";

/**
 * Why a policy step refused:
 *
 * - `DENIED`: the hook answered anything but an allow (`false`, `null`, a denial without a code, a
 *   `CantonPrivyPartyRefusedError`).
 * - `THREW`: the hook threw or rejected (deny, never allow).
 * - `INVALID`: the hook's answer could not be used (a command policy's invalid `replaceDisclosedContracts`, a
 *   `party.allocate` hook that returned without calling `allocate()`).
 * - `DISCLOSED_CONTRACT_REFUSED`, `POLICY_DENIED`: a command policy's own denial code.
 */
export type CantonPrivyPolicyRefusalCode =
  | "DENIED"
  | "THREW"
  | "INVALID"
  | "DISCLOSED_CONTRACT_REFUSED"
  | "POLICY_DENIED";

/**
 * One policy step's answer for one request. The decisions of a request reach `onError` in evaluation order when a step
 * refused (the last one is the refusal). A decision never holds the caller, the account, a command, a token, a key or
 * a hook's error: only the step, the answer, a refusal code and, for a command policy's denial or a
 * `CantonPrivyPartyRefusedError`, its bounded, showable reason.
 */
export interface CantonPrivyPolicyDecision {
  /** The hook that was asked. */
  readonly step: CantonPrivyPolicyStep;
  /** Whether the hook allowed the request. */
  readonly allowed: boolean;
  /** Set on a refusal. */
  readonly code?: CantonPrivyPolicyRefusalCode;
  /**
   * The refusal's own bounded, single-line reason, when it gave one: a command policy's denial `reason` or a
   * `CantonPrivyPartyRefusedError`'s, the text the caller is sent as `error.data.reason` (an organization operation's
   * execute answers 4100 without it).
   */
  readonly reason?: string;
}
