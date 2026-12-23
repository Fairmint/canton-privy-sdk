/** The session's public types: what the page pushes in, the snapshot it renders and the results of each step. */

import type { CantonPrivyTransport } from "../../core/wire.js";
import type { CantonPrivyStorageLike } from "../../internal/observable.js";
import type {
  CantonPrivyPartyChoice,
  CantonPrivyPartyHintError,
  CantonPrivyPartyPolicy,
} from "../../internal/party-choice.js";
import type { Cip103Provider } from "../../provider/core.js";
import type { PrivyIdentityTokenReader } from "../identity-token.js";
import type {
  CantonPrivyAppConfirm,
  PrivyCantonBrowserWallet,
  PrivyCantonSignRawHashInput,
  PrivyUserLike,
} from "../user-wallet.js";
import { authenticated, phase, walletStep } from "./derived.js";
import {
  choose,
  create,
  createBlocker,
  load,
  refreshParties,
} from "./steps.js";
import { createWallet } from "./wallet-create.js";

// ---------------------------------------------------------------------------
// Inputs.

/** What the page reads from Privy's hooks each render. Pass it to `session.update()` whenever it changes. */
export interface CantonPrivyHookState<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  /** `usePrivy().ready`. */
  readonly ready: boolean;
  /** `usePrivy().authenticated`. */
  readonly authenticated: boolean;
  /**
   * `usePrivy().user` (`linkedAccounts`, and `id` when given: a change from one `id` to another is handled as a logout
   * followed by a login).
   */
  readonly user: PrivyUserLike | null;
  /** Whether `wallets` is Privy's settled list. Defaults to `ready`. */
  readonly walletsReady?: boolean;
  /**
   * The user's Privy `canton` wallets. Defaults to the user's linked `canton` embedded wallets (Privy has no
   * wallet-list hook for extended chains, so its linked accounts are the list). Each must carry its `publicKey`.
   */
  readonly wallets?: readonly TWallet[];
  /**
   * Linked `canton` wallets that are not this user's own (an organization's key-quorum wallet the user is a member of,
   * as the app's backend session answer lists them; Canton fingerprints, compared exactly). Privy lists such a wallet
   * among the user's linked accounts like the user's own embedded wallet. The session never lists, selects, signs with
   * or records them, and they never hold off a create: they are dropped from `wallets` (the default list and one the
   * app passes) and from `user`'s linked accounts. A selected wallet that a later `update()` excludes is deselected
   * (its provider is dropped), and `setWallet()` with an excluded address selects no wallet, as for an address that is
   * not listed. Pass `walletsReady: false` until the backend has answered, so nothing is selected or created first.
   * Defaults to none.
   */
  readonly excludedWalletAddresses?: readonly string[];
  /**
   * `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains`. A new function identity does not
   * rebuild the provider: it is read at each call.
   */
  signRawHash(input: PrivyCantonSignRawHashInput): Promise<unknown>;
  /**
   * `useCreateWallet().createWallet` from `@privy-io/react-auth/extended-chains`, for `createWallet()`; the session calls
   * it with `{ chainType: "canton" }`. Leave it out to disable that step.
   */
  createWallet?(input: { readonly chainType: string }): Promise<unknown>;
  /**
   * Privy's login (`/react` passes `useLogin().login` as a promise that rejects when the user closes the modal, so
   * `connect()` fails at once), or the app's own login flow: `connect()` calls it once when the user
   * is logged out, then waits for `update()` to report the login. Leave it out and `connect()` refuses a logged-out
   * user with `PRIVY_IDENTITY_REQUIRED`. The wait is bounded, and past it `connect()` rejects
   * `PRIVY_IDENTITY_REQUIRED`: 5 minutes when `login` returns no promise or its
   * promise never settles, 10 seconds after a returned promise settles (the flow ended
   * without a session), at once when it rejects. A login `update()` reports ends the wait even while the promise is
   * pending, and the connect `signal` or `dispose()` ends it too.
   */
  login?(): unknown;
}

/** The hook state with its wallet list resolved. */
export type ResolvedHookState<TWallet extends PrivyCantonBrowserWallet> =
  CantonPrivyHookState<TWallet> & {
    readonly wallets: readonly TWallet[];
    readonly walletsReady: boolean;
    /** `excludedWalletAddresses` as a set (empty when none). */
    readonly excluded: ReadonlySet<string>;
  };

/** The app's backend facts for this session, as the app's server answered them: never derived by the SDK. */
export interface CantonPrivySessionContext {
  /** The backend's binding audience. */
  readonly audience: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  /** The app's stored party and why it would refuse a choice, if the app has such a policy. */
  readonly partyPolicy?: CantonPrivyPartyPolicy;
}

/**
 * Why the session asks for a backend client, so the app can vary its headers per call (for example, a header that lets
 * the server store the party the user chose, on `choose-party` and `create-party` only).
 */
export type CantonPrivyTransportPurpose =
  | "list-parties"
  | "recover-party"
  | "choose-party"
  | "create-party"
  | "provider";

/**
 * The page's write latch, structurally: any object with this `run` (a wallet library's latch, or the app's own).
 * Each setup step runs inside `run`, so a step never overlaps the page's other writes. `getSnapshot` and `subscribe`,
 * when present, let the session report `busy` while anyone holds the latch, hold the provider build
 * until it is free, and retry a returning visit's restore when it frees.
 *
 * `run` resolves with `status` `done` or `failed` (the run ended in its own context), `dropped` or `unknown-outcome`
 * (the latch abandoned it), or `refused` with `reason` `busy` (another run holds the latch) or `disposed`. Any other
 * refusal, or a `run` that rejects, is reported as `latch-unavailable`.
 */
export interface CantonPrivyWriteLatch {
  /** Runs `fn` alone, or refuses. Its answer says how the run ended, never what `fn` returned. */
  run<T>(
    label: string,
    fn: (context: {
      readonly signal: AbortSignal;
      /** Called just before a step hands anything to the wallet or ledger to submit (topology for a new party). */
      markSubmitted?(): void;
    }) => Promise<T>,
  ): Promise<{ readonly status: string; readonly reason?: string }>;
  /** Who holds the latch, or null when it is free. */
  getSnapshot?(): { readonly holder: object | null };
  /** Calls `listener` when the holder changes; returns the unsubscribe function. */
  subscribe?(listener: () => void): () => void;
}

/** What {@link createCantonPrivySession} takes. */
export interface CantonPrivySessionOptions {
  /** A transport per call purpose. `signal` aborts when the wallet, party or session changes. */
  readonly transport: (input: {
    readonly purpose: CantonPrivyTransportPurpose;
    readonly signal: AbortSignal;
  }) => CantonPrivyTransport;
  /** Loads the app's context (its session route, a connected-synchronizer check). Throwing fails `load`. */
  readonly loadContext: (
    signal: AbortSignal,
  ) => Promise<CantonPrivySessionContext>;
  /**
   * Re-reads the party policy after a choice or creation. Defaults to `loadContext(signal)`'s `partyPolicy`. A failure
   * is ignored (best effort): `lastChoice.policyFollowed` is then null.
   */
  readonly refreshPolicy?: (
    signal: AbortSignal,
  ) => Promise<CantonPrivyPartyPolicy | undefined>;
  /**
   * The app's approval dialog (`createCantonPrivyConfirmQueue().confirm`): the only consent to every signature, since
   * Privy shows no approval UI for a `canton` wallet's raw-hash signature.
   */
  readonly confirm: CantonPrivyAppConfirm;
  /** The base of `listParties`' suggested hint. Defaults to `wallet`. Public and permanent: never personal data. */
  readonly hintBase?: string;
  /**
   * The longest prepared-operation lifetime accepted, for a new party and every transaction. Defaults to 5 minutes; 1 ms
   * to 24 hours, anything else is refused when the session is created. Must be at least the server's `ttlMs`, or every
   * new party and transaction is refused before the user is asked.
   */
  readonly maxPreparedTtlMs?: number;
  /**
   * Where the hint last used per wallet address is remembered: one entry per wallet, key
   * `${storageKey}.party-prefix:${address}`, value the hint as a plain string (public data). Recovery only preselects a
   * listed, hosted party of the wallet's own key with that hint. Defaults to `globalThis.localStorage`; null disables
   * it. Pass React Native's `AsyncStorage` as is: each method may answer with a promise. A read that throws, rejects or
   * takes over 2 seconds behaves as empty; writes are never awaited.
   */
  readonly storage?: CantonPrivyStorageLike | null;
  /** Defaults to `canton-privy`. */
  readonly storageKey?: string;
  /** Shared with the page's other writers. Defaults to a latch of the session's own steps. */
  readonly latch?: CantonPrivyWriteLatch;
  /** The label each step holds the latch with. Defaults to `privy`. */
  readonly latchLabel?: string;
  /**
   * The page's identity-token reader (`createPrivyIdentityTokenReader`). The session calls its `userChanged(userId)` at
   * every user change it sees through `update()` (a login, a logout, another user `id`), with the new user's `id` (null
   * after a logout; no argument when `update()` got no `id`), so a fetch that ran under another user's Privy session
   * never answers this one. An app that passes it here need not call `userChanged()` itself.
   */
  readonly identityTokenReader?: Pick<PrivyIdentityTokenReader, "userChanged">;
}

// ---------------------------------------------------------------------------
// Snapshot and results.

/** A row of the session's party step: {@link CantonPrivyPartyChoice} plus what this session found out about it. */
export interface CantonPrivySessionPartyChoice extends CantonPrivyPartyChoice {
  /**
   * True when this session looked the party up (a returning visit's recovery, or `choose`) and the backend answered
   * that the participant does not have it, for example a stored party that is gone. Only a row the list left out
   * (`listed: false`) can be missing. `create` may take its hint
   * again; `choose` looks it up again (a party that appeared since is chosen and the mark cleared). Any lookup that
   * finds the party, a later recovery included, clears the mark. Reset when the parties are listed again, except for a
   * row the new list still leaves out.
   */
  readonly missing: boolean;
}

/** What the setup shows. */
export type CantonPrivySessionPhase =
  /** Privy is not ready, or the user is not logged in. */
  | "login"
  /** Logged in, no `canton` wallet selected (`walletStep` says why). */
  | "wallet"
  /** Wallet selected; the context or the key's parties are not loaded. */
  | "load"
  /** Loaded; no party in use. */
  | "choose-party"
  /** Party in use; the provider is building (or failed: `error.phase === "build-provider"`). */
  | "build-provider"
  /** `provider` is set. */
  | "ready";

/** A setup step that holds the latch. */
export type CantonPrivySessionStep =
  "create-wallet" | "load" | "list-parties" | "choose-party" | "create-party";

/** Where a failure happened. */
export type CantonPrivySessionErrorPhase =
  CantonPrivySessionStep | "build-provider";

/**
 * The wallet step: `loading` until Privy's wallet list is ready (`createWallet()` refuses `not-ready` meanwhile: the
 * list may still bring the user's embedded wallet); `select` when it lists a wallet; `create` when it lists none and
 * nothing holds the create; `unlisted` otherwise (the session waits for Privy; `createWallet()` refuses
 * `wallet-exists` meanwhile). The create is held, whatever is selected, while: Privy lists an embedded wallet (the step
 * is then `select`); `linkedAccounts` links a `canton` embedded wallet; an embedded wallet is selected or held over a
 * momentary empty or loading list; or a create hold is on (below). Each is read from the current state: nothing is
 * remembered across renders for this, because Privy itself refuses a second embedded wallet (its `createWallet()`
 * without `createAdditional`, which the session never passes, throws "User already has an embedded wallet."), and
 * `createWallet()` answers that refusal `wallet-exists`. A selected or held external wallet never makes it `unlisted`.
 *
 * A create hold starts when `createWallet()` calls Privy's create, not when it answers, so a create a wallet change
 * superseded holds while Privy still runs it too, for at most 60 seconds after the supersession; a create Privy
 * rejects (or that throws) releases it. Once Privy answers with a wallet, the hold stays until logout or another user,
 * whatever Privy lists meanwhile, so a list that has not caught up (empty, or with only external wallets) and stale
 * `linkedAccounts` never offer a second create. Logout and another user end every create hold, never a wallet change
 * (`setWallet`).
 *
 * Selection: after a later login in the page (after a logout, or another `id`), Privy's list may still be the previous
 * user's for any number of updates (an app calls `update()` on every render), and may list it beside the new user's
 * own. For the page's lifetime the session records each embedded wallet's owner: the login (its `id`, or that login
 * alone while it has none) on whose ready list it appeared while not another owner's, or that created it. An embedded
 * wallet recorded for another owner is excluded: never auto-selected, never held over an empty or loading list, and
 * not counted as the current user's for the create guards, unless the current user's `linkedAccounts` links its
 * address (authoritative: it then records the wallet for them). Auto-select picks among the other wallets, an embedded
 * wallet `linkedAccounts` links first. So the `select` step may list the previous user's wallet, with nothing selected
 * (and create allowed when nothing else holds it), until Privy catches up. A user returning with the same `id` gets
 * their own wallet again, whatever logins came between. `setWallet()` may still select an excluded wallet (the user's
 * choice); it is then kept while listed but not held over an empty list. A page's first login excludes nothing. A
 * create that settles after a logout or another user selects nothing. The rule is id-based: while Privy's first states
 * after a logout still carry the old user object, or carry no `id`, it cannot tell the users apart, and a wallet recorded for the wrong user then stays excluded for the other until `linkedAccounts` links it; Privy
 * itself still refuses a real second wallet (`wallet-exists`). Known gap: another user is seen only by a logout or a
 * new non-empty `id`, so an in-place switch whose first states carry no `id` (or a switch from a login that never had
 * one) is taken for the same user until an `id` arrives.
 */
export type CantonPrivyWalletStep =
  "loading" | "create" | "select" | "unlisted";

/** The last party chosen or created through the session. */
export interface CantonPrivySessionChoice {
  /** The party in use. */
  readonly partyId: string;
  /** True when an existing party was recovered (nothing signed); false when it was created. */
  readonly recovered: boolean;
  /**
   * After the policy re-read: true when the app's stored party is now this one; false when another party is still
   * stored; null when none is stored or the re-read failed.
   */
  readonly policyFollowed: boolean | null;
}

/** What the session shows. Frozen, and the same object until something it holds changes. */
export interface CantonPrivySessionSnapshot<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  /** What the setup waits for. */
  readonly phase: CantonPrivySessionPhase;
  /** The step in flight, or null. */
  readonly operation: CantonPrivySessionStep | null;
  /** True while `operation` is set or anyone holds the shared latch: the setup controls wait. */
  readonly busy: boolean;
  /** Whether the user selects, creates or waits for a wallet. */
  readonly walletStep: CantonPrivyWalletStep;
  /** The user's own `canton` wallets, without the excluded ones. */
  readonly wallets: readonly TWallet[];
  /** The selected wallet when Privy lists it, else null. */
  readonly wallet: TWallet | null;
  /** The selected wallet key's Canton fingerprint, or null. */
  readonly keyFingerprint: string | null;
  /** The loaded context, or null before `load`. Kept across a wallet change; cleared on logout. */
  readonly context: CantonPrivySessionContext | null;
  /** The party step's rows for the selected key (`cantonPrivyPartyChoices`), or null before the list loaded. */
  readonly parties: readonly CantonPrivySessionPartyChoice[] | null;
  /** `listParties`' `complete`: false when the participant's list was cut short. */
  readonly partiesComplete: boolean;
  /** The confirmed-free hint for "create another party" (`""` before the list). */
  readonly suggestedHint: string;
  /** The party in use, or null. Always the selected key's (it ends in `::keyFingerprint`). */
  readonly partyId: string | null;
  /** The built provider (phase `ready`), else null. */
  readonly provider: Cip103Provider | null;
  /** The last choice or creation, for the app's notice. */
  readonly lastChoice: CantonPrivySessionChoice | null;
  /**
   * True when the provider build failed for the party in use: `retry()` builds it again. It stays true until the retry
   * or until the build is torn down (another party, wallet or login), whatever other step runs or fails meanwhile.
   */
  readonly buildFailed: boolean;
  /**
   * The last failure. A step's failure is cleared when a step starts, when a party is recovered or
   * chosen, and by `clearError()`. With none, a failed provider build shows here (`build-provider`) until `retry()` or
   * until the build is torn down: `clearError()` does not hide it.
   */
  readonly error: {
    readonly phase: CantonPrivySessionErrorPhase;
    /** What was thrown, usually a `CantonPrivyError`. */
    readonly error: unknown;
  } | null;
}

/** Why the session refused a call (nothing ran). */
export type CantonPrivySessionRefusal =
  /** A step or another latch holder is running. */
  | "busy"
  /** The session, or the shared latch, is disposed. */
  | "disposed"
  /** The shared latch rejected the run, or refused it for a reason other than `busy` or `disposed`. */
  | "latch-unavailable"
  | "logged-out"
  /** No signing-capable wallet is selected. */
  | "no-wallet"
  /** `load()` has not succeeded for this wallet. */
  | "not-loaded"
  /** `choose(hint)` for a hint none of `parties` has. */
  | "unknown-party"
  /**
   * `choose(hint)` for a listed party whose hint starts or ends with whitespace (made by another tool): the SDK never
   * trims a hint and refuses one with surrounding whitespace, so it does not use that party.
   */
  | "unsupported-hint"
  /** `choose(hint)`: the backend answered that the participant does not have the party. Choosing never creates one. */
  | "missing-party"
  /**
   * `createWallet()` while Privy lists an embedded wallet (whatever is selected), an embedded wallet is selected or
   * held, Privy already has a linked `canton` embedded wallet, one this login created is still held (see
   * {@link CantonPrivyWalletStep}), or a create is still running in Privy; and when Privy's create itself refuses
   * because the user already has an embedded wallet (it is selected once Privy lists it).
   */
  | "wallet-exists"
  /**
   * `createWallet()` while Privy's wallet list is not ready (`walletStep` `loading`): the list may still bring the
   * user's embedded wallet, so no create is run until it is ready.
   */
  | "not-ready"
  /** `createWallet()` with no `createWallet` in the hook state. */
  | "create-wallet-unavailable"
  | "nothing-to-retry"
  /** `create(hint)`: the hint is `empty`, `too-long`, `charset` or `taken`. */
  | CantonPrivyPartyHintError
  /** `create(hint)` while `partyPolicy.choiceBlocker` is set. */
  | "policy";

/** How a session call ended. */
export type CantonPrivySessionResult =
  | { readonly status: "done" }
  | {
      readonly status: "refused";
      readonly reason: CantonPrivySessionRefusal;
    }
  /** `snapshot.error` holds the failure. */
  | { readonly status: "failed" }
  /**
   * The wallet, login or session changed (or the shared latch abandoned the step) before the step took effect: nothing
   * was published. A step that took effect first (a party in use, a list loaded) reports `done` instead, and keeps it.
   */
  | { readonly status: "superseded" };

/**
 * The session's live provider, for a wallet connector (`createCantonPrivyProviderAdapter`, dapp-sdk) or an app's own
 * store: `subscribe` hears every change, `getProvider` is `snapshot.provider` (phase `ready`) or null, and
 * `getRetainKey` is `snapshot.partyId`, so a provider rebuilt for the same party keeps the page's connection.
 */
export interface CantonPrivyLiveProvider {
  /** Calls `listener` at every change; returns the unsubscribe function. */
  subscribe(listener: () => void): () => void;
  /** The connected provider, or null when there is none. */
  getProvider(): Cip103Provider | null;
  /** The party in use, or null: the same key means the same connection. */
  getRetainKey(): string | null;
}

/** The options of {@link CantonPrivySessionLike.connect}. */
export interface CantonPrivySessionConnectOptions {
  /**
   * Ends the call, whatever it waits for or runs: `connect` rejects with `SIGNING_ABORTED`, an open approval closes and
   * a late answer creates nothing. Its `outcome` is `unknown` once a party creation was sent: connecting again finds
   * that party. A wallet Privy is already creating is still created.
   */
  readonly signal?: AbortSignal;
  /**
   * The party to use, by hint (trimmed). After the login and the wallet steps, the key's party with this hint is chosen
   * when this participant hosts it (a lookup: nothing signed), else a new party is created under it (the user approves
   * its topology). Left out, the remembered or stored party is recovered, as described on `connect`.
   */
  readonly partyHint?: string;
}

/**
 * What a wallet connector needs from a browser session, and nothing more. `createCantonPrivySession` returns one;
 * so can an app's own session.
 */
export interface CantonPrivySessionLike {
  /**
   * Runs the whole setup and resolves with the provider: Privy login (the hook state's `login`) when logged out, the
   * user's `canton` wallet (created when the user has none), the key's party (the remembered or stored one recovered,
   * else the first hosted one chosen, else a new one created under the suggested hint: the user approves its
   * topology), then the provider. Over an incomplete party list that shows none, it rejects `STATE_CONFLICT` instead of
   * creating one, unless `partyHint` is given. Rejects with a `CantonPrivyError` when a step fails or is refused. While Privy's
   * list still shows only another login's wallet (it lags a logout or a user switch), the user's wallet is created
   * when nothing holds the create, else the list is waited for; a wallet that does not arrive within 30 seconds
   * rejects `NO_CANTON_WALLET`. The login's wait is bounded too (see the hook state's `login`). Privy not `ready` within
   * 30 seconds rejects `PRIVY_UNAVAILABLE` (retryable); while Privy is ready and the app passes `walletsReady: false`,
   * the wait has no bound. A step another `connect()` or latch holder got ahead of (`busy`) waits for it and runs again.
   * A logout or another user ends it (often `SIGNING_ABORTED`): nothing is set up for a user who did not ask. A
   * provider that was disconnected (CIP-0103 `disconnect`) is connected again.
   */
  connect(options?: CantonPrivySessionConnectOptions): Promise<Cip103Provider>;
  /**
   * A returning visit, silently: recovers the remembered or stored party (a lookup only: no approval, no signature)
   * and resolves with its provider, or null when there is nothing to recover without the user (logged out, no wallet,
   * no known party, or a failure, which `snapshot.error` shows).
   */
  restore(): Promise<Cip103Provider | null>;
  /** Aborts every call and disconnects the built provider (cancelling its pending approvals). Idempotent. */
  dispose(): void;
  /** The live provider, for a wallet connector or an app's own store. */
  readonly live: CantonPrivyLiveProvider;
}

/** The Privy setup controller. Observable with `subscribe` and `getSnapshot` (`useSyncExternalStore`). */
export interface CantonPrivySession<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> extends CantonPrivySessionLike {
  /** Calls `listener` at every change; returns the unsubscribe function. */
  subscribe(listener: () => void): () => void;
  /** The current state: frozen, and the same object until something it holds changes. */
  getSnapshot(): CantonPrivySessionSnapshot<TWallet>;
  /** Pushes Privy's hook outputs. Cheap and idempotent: it publishes only when something it uses changed. */
  update(state: CantonPrivyHookState<TWallet>): void;
  /**
   * Selects a wallet by address (null clears). Another wallet aborts the old one's calls and clears its parties and
   * party.
   * It keeps the hold on a created wallet Privy does not list yet: no second `createWallet()` meanwhile.
   */
  setWallet(address: string | null): void;
  /**
   * Creates the user's first `canton` embedded wallet (never an additional one: that is another key, so another party)
   * and selects it, holding the selection while Privy does not list it yet. Refused `not-ready` while Privy's wallet
   * list is not ready. Refused `wallet-exists` while anything holds the create (see {@link CantonPrivyWalletStep}):
   * Privy lists an embedded wallet (whatever is selected, or with nothing selected), an embedded wallet is selected or
   * held, Privy links one, or a create hold is on; and when Privy's create refuses because the user already has an
   * embedded wallet (calls Privy's create with no options, so never `createAdditional`). Both are checked again when
   * the latch runs the step, so a list that changed while the latch held it never lets the create through. A
   * selected external wallet does not block it by itself: with no embedded wallet listed, the new wallet is created
   * beside it and replaces the selection, and `update()` does not re-select a listed wallet meanwhile.
   */
  createWallet(): Promise<CantonPrivySessionResult>;
  /**
   * `loadContext`, then the selected key's parties. With `recoverPreferred` (a returning visit), it also recovers
   * `preferredCantonPrivyParty` (the stored party, else the hint this wallet used last), with purpose `recover-party`.
   * Recovery only looks the party up (`findParty`): it never approves, signs or allocates, and it is not a choice. When
   * the backend answers that the participant does not have the party, the session stays at `choose-party` (a row the
   * list left out is marked `missing`). A failed lookup (-32601 included) is the step's error and binds nothing.
   */
  load(options?: {
    readonly recoverPreferred?: boolean;
  }): Promise<CantonPrivySessionResult>;
  /** Lists the key's parties again. Requires `load` first. */
  refreshParties(): Promise<CantonPrivySessionResult>;
  /**
   * Uses one of `parties` by its hint, with purpose `choose-party`. It only looks the party up (`findParty`), every
   * time, even for a row marked `missing`: it never approves, signs or allocates, so `lastChoice.recovered` is true.
   * When the backend answers that the participant lacks the party it is refused `missing-party` (an unlisted row is
   * marked `missing`); creating a party is `create`. A failed lookup (-32601 included) is the step's error and binds
   * nothing. The hint is not validated: an existing party keeps its own hint, which may not pass the rule for new ones. Then it remembers the hint and
   * re-reads the policy (`lastChoice.policyFollowed`).
   */
  choose(hint: string): Promise<CantonPrivySessionResult>;
  /**
   * Creates the party `hint::keyFingerprint` with purpose `create-party` (the user approves the topology). Refused
   * with {@link CantonPrivySession.createBlocker}'s code. Then it remembers the hint, lists the parties again (best
   * effort) and re-reads the policy.
   */
  create(hint: string): Promise<CantonPrivySessionResult>;
  /** Builds the provider again after a `build-provider` failure; otherwise refused `nothing-to-retry`. */
  retry(): CantonPrivySessionResult;
  /** Clears a step's failure; a failed provider build stays until `retry()`. */
  clearError(): void;
  /**
   * Why `create(hint)` would be refused, for the button: `policy`, a hint code, or null. A `missing` row's hint is
   * neither `taken` nor held to the rule for new hints; every other row's is `taken`, since creating it could sign a topology for a party that already exists.
   */
  createBlocker(hint: string): CantonPrivyPartyHintError | "policy" | null;
  /** Aborts every call and disconnects the built provider (cancelling its pending approvals). Idempotent. */
  dispose(): void;
}
