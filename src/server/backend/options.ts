/** The CIP-0103 backend's options, hooks and the types they take. */

import type {
  CantonPrivyCip103Account,
  CantonPrivyCip103Command,
  CantonPrivyCip103DisclosedContract,
} from "../../core/cip103-types.js";
import type { CantonPrivyCip103ErrorCategory } from "../../core/rpc-errors.js";
import type { CantonPrivyCip103Wire } from "../../core/wire.js";
import { CANTON_PRIVY_MAX_PREPARED_TTL_MS } from "../../internal/lifetime.js";
import type { CantonPrivyBurnPolicy } from "../../internal/rules.js";
import type { CantonPrivyTokenWalletCommand } from "../../internal/token-wallet.js";
import type { PrivyKeyQuorumOwner } from "../managed/types.js";
import { handle } from "./dispatch.js";
import type {
  CantonPrivyCip103HashingScheme,
  CantonPrivyCip103Ledger,
  CantonPrivyPartyLedger,
} from "./ports.js";
import type { CantonPrivyReplayStore } from "./replay-store.js";

/**
 * What the backend's `authorize` hook judges: the command and its context, before the command policy runs. `action` is
 * the token-wallet action the command is (`parseCantonPrivyTokenWalletCommand`), or null for anything else.
 */
export interface CantonPrivyCip103AuthorizeInput<TAuth> {
  readonly auth: TAuth;
  readonly account: CantonPrivyCip103Account;
  readonly command: CantonPrivyCip103Command;
  readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
  /** The synchronizer the caller asked for, when it named one. */
  readonly synchronizerId?: string;
  /** The vetted package IDs the caller asked the ledger to prefer, when it named any. */
  readonly packageIdSelectionPreference?: readonly string[];
  /** The token-wallet action the command is, or null for anything else. */
  readonly action: CantonPrivyTokenWalletCommand | null;
  /**
   * True for an organization operation (a `prepare` with the `organization` flag, which `resolveAccount`'s
   * `organization: true` marker requires, and its `execute` re-check); false for any other account's command. One
   * backend can so serve personal and organization accounts with different policies.
   */
  readonly organization: boolean;
}

export interface CantonPrivyCip103Response {
  readonly status: number;
  readonly body:
    | { readonly result: unknown }
    | {
        readonly error: {
          readonly code: number;
          readonly message: string;
          readonly data?: unknown;
        };
      };
}

export interface CantonPrivyCip103Backend<TAuth> {
  /**
   * Handle one POSTed JSON body for the authenticated caller `auth`; send back `status` and `body` as JSON. `signal`
   * (optional) is the caller's request: the party listing stops waiting on the ledger once it aborts, and the
   * `allocate` hook receives it.
   */
  readonly handle: (
    body: unknown,
    auth: TAuth,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyCip103Response>;
}

/**
 * What a caller does to an organization wallet's operation, as `organization.authorizeActor` is asked. For a party
 * proposal (`kind: "party"`), `execute` is the party's allocation.
 */
export type CantonPrivyOrganizationAction =
  "propose" | "approve" | "reject" | "close" | "execute";

/**
 * Which organization operation `organization.authorizeActor` is asked about: a `transaction` (a prepared Ledger API
 * command) or a `party` (the organization's own party, created through
 * {@link proposeCantonPrivyOrganizationParty}).
 */
export type CantonPrivyOrganizationOperationKind = "transaction" | "party";

/** What the backend's `organization.authorizeActor` hook judges. */
export interface CantonPrivyOrganizationActorInput<TAuth> {
  /** The caller, as the app authenticated it (for an approval, the approving member or delegate). */
  readonly auth: TAuth;
  /** The organization's party, as `resolveAccount` confirmed it (for a party proposal, the party to create). */
  readonly account: CantonPrivyCip103Account;
  readonly action: CantonPrivyOrganizationAction;
  /** A transaction or the organization's party. */
  readonly kind: CantonPrivyOrganizationOperationKind;
  /** The prepared operation, for `approve`, `reject`, `close` and `execute`. */
  readonly operationId?: string;
}

/**
 * The longest an organization operation may wait for approval: Canton's default `preparationTimeRecordTimeTolerance`,
 * 24 hours, past which the synchronizer refuses a prepared transaction however it was signed.
 */
export const CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS =
  CANTON_PRIVY_MAX_PREPARED_TTL_MS;

/**
 * The longest an organization's party proposal may wait for approval: 7 days, the backend's default and maximum
 * `organization.maxPartyTtlMs`. Canton sets no deadline between generating an external party's topology and allocating
 * it (the topology is a serial-1 `Replace` transaction with no timestamp; `allocateExternalParty` checks only that
 * serial and the synchronizer's protocol version), so the bound is the app's: how long Privy's intent stays open.
 */
export const CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS = 7 * 24 * 60 * 60_000;

/** The CIP-0103 backend operations, as `resolveAccount` sees them. */
export type CantonPrivyCip103Op = keyof CantonPrivyCip103Wire;

/**
 * What `resolveAccount` returns to admit the caller: the claimed account, plus `organization: true` when it is an
 * organization's (a key-quorum wallet's) party. A personal account returns just `{ partyId, publicKeyBase64 }` (or
 * `organization: false`).
 */
export interface CantonPrivyCip103ResolvedAccount extends CantonPrivyCip103Account {
  /**
   * True for an organization's party: the backend then refuses its `prepare`, `prepareParty`, `execute` and
   * `allocateParty` unless they are an organization's (-32602, `submitted: false`), so a caller (for example one
   * reaching an organization backend over HTTP) cannot skip `organization.authorizeActor` by leaving the
   * `organization` flag out. Any value but `true`, `false` or absent refuses the call (4100).
   */
  readonly organization?: boolean;
}

/**
 * What the onboarding's `allocate` hook receives: the verified party about to be allocated for `auth`, and `allocate`,
 * the ledger allocation itself. The hook runs the app's critical section around it (lock, recheck, `await allocate()`,
 * persist) and returns once it is done.
 */
export interface CantonPrivyPartyAllocateInput<TAuth> {
  readonly auth: TAuth;
  readonly account: CantonPrivyCip103Account;
  readonly partyId: string;
  readonly partyHint: string;
  /**
   * The caller's request, when the transport gave one (`createCantonPrivyServer` passes the HTTP request's signal). The
   * backend sets no deadline on the hook: it must settle on its own, and may use this to give up waiting on a lock.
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

/** What the onboarding's `onAllocated` hook receives: a party allocated or recovered for `auth`. */
export interface CantonPrivyPartyAllocatedEvent<TAuth> {
  readonly auth: TAuth;
  readonly account: CantonPrivyCip103Account;
  readonly partyId: string;
  readonly partyHint: string;
  /** `recovered`: `findParty` found it on the participant; nothing was allocated by this call. */
  readonly outcome: "created" | "already-existed" | "recovered";
  readonly recovered: boolean;
}

/** What the backend's `onError` hook receives for each error it answers. */
export interface CantonPrivyCip103ErrorEvent {
  /** The operation, once the request named a known one. */
  readonly op?: CantonPrivyCip103Op;
  /** The claimed account's party, once the request named one. */
  readonly partyId?: string;
  /** The CIP-0103 code and message the response carries. */
  readonly code: number;
  readonly message: string;
  readonly category?: CantonPrivyCip103ErrorCategory;
  readonly cantonErrorId?: string;
  /** The caller, as the backend's `subjectOf(auth)` names it, when that option is given. */
  readonly subject?: string;
  /** What threw, when something did (the ledger port, a policy, `resolveAccount`). Server logs only. */
  readonly cause?: unknown;
}

/**
 * Added to the backend's `ttlMs` for the ledger's command deduplication period: allowance for clock skew between the
 * instances that issue and verify a binding token and the participant. The participant's maximum deduplication
 * duration (Canton's default is 7 days) must stay above `ttlMs` plus this.
 */
export const CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS = 5 * 60_000;

/**
 * How far a prepared transaction's `preparationTime` may lie outside the backend's prepare call (before the request,
 * after the answer): the allowance for clock skew between the backend and the participant.
 */
export const CANTON_PRIVY_CIP103_CLOCK_SKEW_MS = 5 * 60_000;

/**
 * The server half of every provider, for both wallet kinds: mount `handle` on one POST route, after authenticating
 * the caller (a `user-signed` provider reaches it over HTTP); a `privy-managed` provider calls it in-process with its
 * own `auth`, so both kinds pass the same checks.
 *
 * Every call is pinned to the account the caller claimed and `resolveAccount` confirmed: `prepare` acts as that party
 * only, `execute` accepts only that party's own prepared operations (once, through the replay store), `ledgerApi`
 * forwards only ledger-end and active-contract reads filtered to that party, and `prepareParty` / `allocateParty`
 * (with `onboarding`) create only that party. `allocateParty` is not claimed in the replay store: a repeat of the same
 * signed topology reaches `allocate` again, which must report the existing party as `already-existed`. The exception
 * is an organization's party proposal (`organization: true`), claimed once per proposal, so a rejected or expired
 * proposal is never allocated and an approved one is allocated at most once.
 *
 * Prepared operations are bound with an HMAC-SHA256 token over `secret`, so any instance holding it can verify a
 * submission.
 */
/** The options of {@link createCantonPrivyCip103Backend}. */
export interface BackendOptions<TAuth> {
  /** The binding audience; providers pass the same value. */
  readonly audience: string;
  /** At least 32 bytes of secret key material, shared by every instance that verifies submissions. */
  readonly secret: string | Uint8Array;
  /**
   * Defaults to {@link createInMemoryCantonPrivyReplayStore}, which covers this process only. Across instances the
   * replay guard is the ledger's command deduplication (`deduplicationPeriodMs`), which `createNodeSdkCip103Ledger` (`@fairmint/canton-privy-sdk/node-sdk`)
   * forwards; a custom ledger port that cannot forward it needs a shared store here. Required with `organization`: one
   * durable store shared by every instance, since an organization operation whose Privy intent ended unsigned is
   * reported as not submitted only when its claim here is the first. An organization's party proposal is claimed under
   * a key derived from its operation ID, request ID and issue time (every proposal of one party has the same operation
   * ID), passed to the store as `operationId`.
   */
  readonly replayStore?: CantonPrivyReplayStore;
  /**
   * How long a prepared operation stays signable (approval included). Defaults to 5 minutes
   * (`CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS`); at least 1 second and at most 24 hours (`CANTON_PRIVY_MAX_PREPARED_TTL_MS`,
   * CIP-0107's window for end-user CC transactions), else construction throws `INVALID_SIGNING_REQUEST`. A transaction's
   * expiry is clamped to a transfer's or burn request's `executeBefore` and to the `maxRecordTime` the prepared
   * transaction carries (hashing scheme V3; a later one than requested is refused). Raise the
   * providers' `maxPreparedTtlMs` with it. An organization operation may ask for its own lifetime, up to
   * `organization.maxTtlMs`. Every execute asks the ledger to deduplicate the command for the longer of
   * `ttlMs` and the operation's own lifetime (another instance may have prepared it, up to 24 hours), plus
   * {@link CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS}.
   */
  readonly ttlMs?: number;
  /**
   * The hashing scheme every transaction is prepared and signed under; the backend asks the ledger for it and refuses
   * an answer under another. Defaults to `HASHING_SCHEME_VERSION_V2`. Under `HASHING_SCHEME_VERSION_V3` the backend
   * also sends the operation's expiry as `maxRecordTime` and requires the transaction to carry it, so the signed bytes
   * themselves expire with the operation; V2's hash does not cover `maxRecordTime`. Anything else throws
   * `INVALID_SIGNING_REQUEST` at construction.
   */
  readonly hashingSchemeVersion?: CantonPrivyCip103HashingScheme;
  readonly now?: () => number;
  readonly ledger: CantonPrivyCip103Ledger;
  /**
   * Authenticate the caller and confirm it owns the claimed account. For a user-signed caller, typically
   * `assertPrivyIdentityLinkedCantonKey({ verifiedIdentity, publicKeyBase64: claimed.publicKeyBase64 })` plus, except
   * for `listParties`, `findParty`, `prepareParty` and `allocateParty` (the party may not exist or be recorded yet), the
   * app's own record mapping that key to `claimed.partyId`. For a managed caller, the key the SDK resolved (also for
   * `organizationAction`, which only the organization functions call). Return the account, or null (or throw) to
   * refuse with 4100.
   *
   * For an organization's party (with `organization`), return it with `organization: true`: its writes are then
   * refused unless marked an organization's, so `organization.authorizeActor` is always asked, even when this backend
   * is served over HTTP and the client leaves the flag out. It is the only gate of `findParty` and `listParties`,
   * which no actor hook is asked for. Without the marker, the hook is asked only for calls that carry the flag (the
   * SDK's own in-process calls for a `keyQuorum` wallet always do), for whichever account they name: deny accounts that
   * are not an organization's there.
   */
  readonly resolveAccount: (
    auth: TAuth,
    claimed: CantonPrivyCip103Account,
    context: { readonly op: CantonPrivyCip103Op },
  ) => Promise<CantonPrivyCip103ResolvedAccount | null>;
  /**
   * Deny-by-default write policy. Defaults to {@link cantonPrivyTokenWalletPolicy} with this backend's ledger: exactly
   * `@fairmint/canton-node-sdk`'s token-wallet actions, with their argument checks and the preapproval coverage read.
   * It receives `auth`, so managed parties can get a narrower allowlist; keep managed rules at least as narrow as
   * user-signed ones. For an organization operation it is asked again at `execute` (with the executing caller's
   * `auth`, before the replay claim), so the policy in force then decides: `cantonPrivyOrganizationTokenActions(...)
   * .commandPolicy` is built for this. `organization` tells an organization operation from any other account's
   * command (that policy takes `personal` for the others, and denies them without it).
   */
  readonly authorizeCommand?: (input: {
    readonly auth: TAuth;
    readonly account: CantonPrivyCip103Account;
    readonly command: CantonPrivyCip103Command;
    readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
    /** The synchronizer the caller asked for, when it named one. */
    readonly synchronizerId?: string;
    /**
     * The vetted package IDs the caller asked the ledger to prefer, when it named any. It can pin which vetted version
     * a `#pkg:Module:Entity` reference resolves to; {@link allowCantonPrivyCip103Choices} refuses any.
     */
    readonly packageIdSelectionPreference?: readonly string[];
    /** True for an organization operation, false otherwise (see {@link CantonPrivyCip103AuthorizeInput}). */
    readonly organization: boolean;
  }) => Promise<boolean> | boolean;
  /**
   * Options of the default token-wallet policy: `burn` narrows burn requests, for example
   * `{ maxExecuteBeforeMs: 8 * 24 * 60 * 60_000, requireUtcInstant: true }`. Construction throws
   * `INVALID_SIGNING_REQUEST` when it is combined with `authorizeCommand` (whose own policy would leave it unused), when
   * it is not an object, or when it has a key other than `burn`.
   */
  readonly tokenWallet?: { readonly burn?: CantonPrivyBurnPolicy };
  /**
   * The app's own check, run before the command policy (`authorizeCommand`, or the default token-wallet policy). It can
   * only narrow: both must return exactly true, and a false from either (deny wins) or a throw refuses. A denial here
   * skips the policy and its coverage read. Like `authorizeCommand`, it is asked again at an organization operation's
   * `execute`.
   */
  readonly authorize?: (
    input: CantonPrivyCip103AuthorizeInput<TAuth>,
  ) => boolean | Promise<boolean>;
  /**
   * Used when neither the request nor its disclosed contracts name a synchronizer, and for onboarding. Defaults to the
   * ledger's one connected synchronizer (`ledger.connectedSynchronizers()`), cached for 60 seconds.
   */
  readonly synchronizerId?: string | (() => Promise<string>);
  /** The largest `maxPageSize` of a paged read. Defaults to 1000; at least 200. */
  readonly maxPageSize?: number;
  /**
   * Called for every error the backend answers, with the real cause (`cause`: what the ledger port, a policy or
   * `resolveAccount` threw, when something threw). For the app's server logs only: the cause may name contracts,
   * parties or URLs, so never send it to the browser. The response carries only `code`, `message` and the bounded
   * `data` (`category`, `cantonErrorId`, `status`). A throwing hook is ignored. The hook never receives `auth` (which
   * often holds an access token or a session); give `subjectOf` to name the caller in `event.subject`.
   */
  readonly onError?: (event: CantonPrivyCip103ErrorEvent) => void;
  /**
   * Names the caller for `onError` (`event.subject`), for example `(auth) => auth.userId`. Return a stable ID, never a
   * token. A throw or a non-string leaves `subject` out.
   */
  readonly subjectOf?: (auth: TAuth) => string;
  /**
   * Organization (key-quorum) wallets. Without it, a `prepare` that names `organization` is refused (-32602) and
   * `organizationAction` is -32601.
   */
  readonly organization?: {
    /**
     * Deny by default: may `auth` take `action` for this organization party? Asked at `prepare` and `prepareParty`
     * (`propose`), at `organizationAction` (`approve`, `reject`, `close`) and at `execute` and `allocateParty`
     * (`execute`, before the replay claim), for every call marked an organization's: the organization functions and a
     * key-quorum wallet's synchronous provider and onboarding mark theirs. Only exactly true allows; false or a throw
     * is 4100 (`data.submitted: false`). Check the app's own record of the organization's members and delegates: Privy
     * checks only that each approval is a quorum member's, not who in the app may act.
     *
     * Never asked for `findParty` or `listParties`, including the lookup a party proposal or onboarding runs first and
     * the recovery after -32002: `resolveAccount` gates them. A lookup decides nothing: a party it finds already has the
     * wallet key's namespace and is hosted here, so the quorum signed its topology.
     *
     * At a transaction's `execute`, once this allowed it, `authorize` and `authorizeCommand` are asked again with the
     * command, the disclosed contracts and the caller's synchronizer and package preference the binding token kept from
     * `prepare`. A denial there is 4100 (`category: "not-allowed"`, `submitted: false`), a throw -32603 (`submitted:
     * false`), and the operation stays unclaimed: removing an action from the policy fails proposals still pending, and
     * allowing it again lets them execute.
     */
    readonly authorizeActor: (
      input: CantonPrivyOrganizationActorInput<TAuth>,
    ) => boolean | Promise<boolean>;
    /**
     * The organization's signers as the app declares them now: the same key quorum the SDK's `wallet.keyQuorum`
     * carries for `account` (the organization's party; for a party proposal, the party to create). Required, and
     * the backend's own record of whose approval an operation needs: an organization `prepare` or `prepareParty`
     * keeps a digest of it in the binding token, and `execute` and `allocateParty` ask again before the replay claim.
     * An operation prepared under other signers is then closed (claimed, so it can never execute) and refused with
     * `submitted: false` (-32000, `data.superseded: true`); one already claimed is -32002. So a signers change fails
     * every operation prepared under the old ones, whoever submits a signature and however, an organization backend
     * served over HTTP included (the SDK's own check of whose approvals produced a signature runs only in its resume
     * and approve calls). A throw or an answer that is not a valid key quorum refuses the call (-32603,
     * `submitted: false`) and leaves the operation unclaimed. `organizationAction` `close` of an executed intent
     * (the SDK's, after the current signers did not approve it) asks it too.
     */
    readonly keyQuorum: (input: {
      readonly auth: TAuth;
      readonly account: CantonPrivyCip103Account;
      readonly kind: CantonPrivyOrganizationOperationKind;
    }) => PrivyKeyQuorumOwner | Promise<PrivyKeyQuorumOwner>;
    /**
     * The longest lifetime an organization `prepare` may ask for (`organization.ttlMs`), so that several people can
     * approve one prepared operation. Defaults to and at most {@link CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS} (24 hours);
     * lower it when your synchronizer's `preparationTimeRecordTimeTolerance` is lower. As for every transaction, a
     * token-wallet command's own `executeBefore` and (under hashing scheme V3) the prepared transaction's `maxRecordTime`
     * shorten the lifetime further (the requested `ttlMs` or, without one, the backend's `ttlMs`), measured at
     * issuance. Every execute deduplicates for
     * the operation's whole lifetime, so the participant's maximum deduplication duration (7 days by default) must stay
     * above it plus 5 minutes.
     */
    readonly maxTtlMs?: number;
    /**
     * The longest lifetime an organization's party proposal may ask for (`prepareParty`'s `organization.ttlMs`).
     * Defaults to and at most {@link CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS} (7 days); at least 15 minutes. Canton
     * sets no deadline on a party topology, so this bounds only how long the members have to approve (Privy's intent
     * expires with it). A party proposal needs `onboarding` too.
     */
    readonly maxPartyTtlMs?: number;
  };
  /**
   * Party onboarding. Without it, `listParties`, `findParty`, `prepareParty` and `allocateParty` are -32601. With it,
   * `ledger` must implement `findParty` and `listParties` (construction refuses a port without either).
   */
  readonly onboarding?: {
    readonly ledger: CantonPrivyPartyLedger;
    /**
     * Deny-by-default: may this caller create this party? Asked for `prepareParty` only (a lookup creates nothing).
     * False refuses it (-32000 "Party not allowed."); throw {@link CantonPrivyPartyRefusedError} with a `reason` to tell
     * the browser why. Any other throw is -32603.
     */
    readonly authorizeParty: (input: {
      readonly auth: TAuth;
      readonly account: CantonPrivyCip103Account;
      readonly partyHint: string;
    }) => Promise<boolean> | boolean;
    /**
     * Wraps the ledger allocation of `allocateParty`, once the signed topology is verified: the app's critical section
     * (lock, recheck its own rules, `await input.allocate()`, persist). Throw {@link CantonPrivyPartyRefusedError}
     * before calling `allocate()` to refuse the party (-32000, `submitted: false`); any other throw before it is
     * -32603, `submitted: false`. Once `allocate()` was called, a failure is -32002 (outcome unknown). Returning without
     * calling `allocate()` is -32603, `submitted: false`. `onAllocated` still runs after it. An organization's party
     * proposal is claimed in the replay store inside `allocate()`, just before the ledger is asked, so a refusal before
     * it leaves the proposal allocatable; a proposal already allocated or closed makes `allocate()` reject (-32002).
     */
    readonly allocate?: (
      input: CantonPrivyPartyAllocateInput<TAuth>,
    ) => Promise<void> | void;
    /**
     * Stores the app's own record of the party; awaited. Called for every allocated party (`created` or
     * `already-existed`) and every party `findParty` finds (`recovered`). It may run more than once for the same party,
     * so make it an upsert. If it throws after an allocation, the answer is -32603 with the `partyId`; onboarding
     * again recovers the party and calls it again. For an organization's party it may run for any caller
     * `resolveAccount` admits (a `findParty` asks no actor hook); it is not the organization's approval.
     */
    readonly onAllocated?: (
      event: CantonPrivyPartyAllocatedEvent<TAuth>,
    ) => void | Promise<void>;
  };
}
