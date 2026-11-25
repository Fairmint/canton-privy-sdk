/**
 * The Privy wallet's whole setup in the browser as one framework-free controller: Privy login and `canton` wallet, the
 * app's backend context, the key's parties (list, recover, choose, create) and the user-signed CIP-0103 provider. The
 * page pushes Privy's hook outputs in with `update()` and renders `getSnapshot()`; every result and snapshot field is a
 * code, never English. Browser-safe; re-exported from `@fairmint/canton-privy-sdk/browser`.
 */
import {
  cantonPrivyCreatePartyBlocker,
  cantonPrivyPartyChoices,
  deriveCantonEd25519PublicKeyFingerprint,
  preferredCantonPrivyParty,
  privyCantonWalletPublicKeyBase64,
  type CantonPrivyCip103Client,
  type CantonPrivyCip103Provider,
  type CantonPrivyPartyChoice,
  type CantonPrivyPartyDiscovery,
  type CantonPrivyPartyHintError,
  type CantonPrivyPartyPolicy,
  type CantonPrivyPartyResult,
} from "../index.js";
import {
  createCantonPrivyCip103Provider,
  createCantonPrivyUserSignedWallet,
  hasLinkedCantonEmbeddedWallet,
  isPrivyCantonEmbeddedWallet,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
  pickPrivyCantonWallet,
  privyCantonEmbeddedWallets,
  type CantonPrivyAppConfirm,
  type CantonPrivyUserSignedWallet,
  type PrivyCantonBrowserWallet,
  type PrivyCantonSignRawHashInput,
  type PrivyUserLike,
} from "../browser.js";
import type { PrivyIdentityTokenReader } from "./identity-token.js";
import { lookUpPartyCore, type CantonPrivyPartyLookup } from "./provider.js";
import {
  defaultLocalStorage,
  notifyListeners,
  type StorageLike,
} from "./observable.js";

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
   * The user's Privy `canton` wallets. Defaults to `privyCantonEmbeddedWallets(user)` (Privy has no wallet-list hook
   * for extended chains, so its linked accounts are the list). Each must carry its `publicKey`.
   */
  readonly wallets?: readonly TWallet[];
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
}

/** The hook state with its wallet list resolved. */
type ResolvedHookState<TWallet extends PrivyCantonBrowserWallet> =
  CantonPrivyHookState<TWallet> & {
    readonly wallets: readonly TWallet[];
    readonly walletsReady: boolean;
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
export type CantonPrivyBackendPurpose =
  | "list-parties"
  | "recover-party"
  | "choose-party"
  | "create-party"
  | "provider";

/**
 * The page's write latch, structurally (node-sdk's `WriteLatch` from `@fairmint/canton-node-sdk/wallets` satisfies
 * it). Each setup step runs inside `run`, so a step never overlaps the page's other writes. `getSnapshot` and
 * `subscribe`, when present, let the session report `busy` while anyone holds the latch, hold the provider build
 * until it is free, and retry a returning visit's restore when it frees.
 *
 * `run` resolves with `status` `done` or `failed` (the run ended in its own context), `dropped` or `unknown-outcome`
 * (the latch abandoned it), or `refused` with `reason` `busy` (another run holds the latch) or `disposed`. Any other
 * refusal, or a `run` that rejects, is reported as `latch-unavailable`.
 */
export interface CantonPrivyWriteLatch {
  run<T>(
    label: string,
    fn: (context: {
      readonly signal: AbortSignal;
      /** Called just before a step hands anything to the wallet or ledger to submit (topology for a new party). */
      markSubmitted?(): void;
    }) => Promise<T>,
  ): Promise<{ readonly status: string; readonly reason?: string }>;
  getSnapshot?(): { readonly holder: object | null };
  subscribe?(listener: () => void): () => void;
}

/** What {@link createCantonPrivySession} takes. */
export interface CantonPrivySessionInput {
  /** A backend client per call purpose. `signal` aborts when the wallet, party or session changes. */
  readonly backend: (input: {
    readonly purpose: CantonPrivyBackendPurpose;
    readonly signal: AbortSignal;
  }) => CantonPrivyCip103Client;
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
   * Where the hint last used per wallet address is remembered (a JSON map under `${storageKey}.party-prefix`; public
   * data). Defaults to `globalThis.localStorage`; null disables it. A storage that throws behaves as empty.
   */
  readonly storage?: StorageLike | null;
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
   * (`listed: false`) can be missing; a backend without the lookup (-32601) never marks one. `create` may take its hint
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
  readonly phase: CantonPrivySessionPhase;
  /** The step in flight, or null. */
  readonly operation: CantonPrivySessionStep | null;
  /** True while `operation` is set or anyone holds the shared latch: the setup controls wait. */
  readonly busy: boolean;
  readonly walletStep: CantonPrivyWalletStep;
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
  readonly provider: CantonPrivyCip103Provider | null;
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
  /** `choose(hint)`: the backend answered that the participant does not have the party. Choosing never creates one. */
  | "missing-party"
  /**
   * `choose(hint)` when the backend has no lookup (-32601) for a row the list left out (`listed: false`), whose
   * existence nothing confirms, or a listed `not-hosted` row, which cannot sign here: it is not bound (and not marked
   * `missing`). Its hint stays `taken` for `create` too: on such a backend `create`'s onboarding cannot look the party
   * up either, so it would ask the user to approve and sign a topology for a party that may already exist. The way on
   * is another hint, or a backend that answers `findParty`.
   */
  | "lookup-unavailable"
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
 * The session as a live wallet option, structurally `LiveWalletOption` from `@fairmint/canton-node-sdk/wallets`
 * (privy-sdk does not depend on node-sdk). Keep it in step with node-sdk's shape: widen it only compatibly.
 */
export interface CantonPrivyWalletOption {
  readonly mode: "live";
  /** Defaults to `privy`. */
  readonly key: string;
  readonly kind: "privy";
  /** Defaults to `Privy`. */
  readonly name: string;
  readonly icon?: string;
  availability(network: "devnet" | "mainnet"): { readonly available: true };
  readonly live: {
    subscribe(listener: () => void): () => void;
    /** `snapshot.provider` (phase `ready`), else null. */
    getProvider(): CantonPrivyCip103Provider | null;
    /** `snapshot.partyId`: a rebuilt provider for the same party keeps the page's connection. */
    getRetainKey(): string | null;
    /**
     * A returning visit: once logged in with a wallet selected and nothing loaded, the session runs
     * `load({ recoverPreferred: true })` once. A logout or another wallet arms it again, and so does calling
     * `restore()` again while nothing is loaded (after a failed or superseded restore).
     */
    restore(): void;
  };
}

/** The Privy setup controller. Observable with `subscribe` and `getSnapshot` (`useSyncExternalStore`). */
export interface CantonPrivySession<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  subscribe(listener: () => void): () => void;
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
   * list left out is marked `missing`). A backend without the lookup (-32601) recovers a listed party by its listed ID
   * and leaves an unlisted one unbound and unmarked (its hint stays `taken`).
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
   * marked `missing`); creating a party is `create`. When the backend has no lookup (-32601), a listed row is bound by
   * its listed party ID unless it is `not-hosted`; that row and an unlisted one are refused `lookup-unavailable`. The
   * hint is not validated: an existing party keeps its own, possibly older, hint. Then it remembers the hint and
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
  clearError(): void;
  /**
   * Why `create(hint)` would be refused, for the button: `policy`, a hint code, or null. A `missing` row's hint is not
   * `taken`; every other row's is, a listed one or one whose lookup was unavailable (-32601), since creating it could
   * sign a topology for a party that already exists.
   */
  createBlocker(hint: string): CantonPrivyPartyHintError | "policy" | null;
  /** The session as a live wallet option for node-sdk's connector. */
  asWalletOption(options?: {
    readonly key?: string;
    readonly name?: string;
    readonly icon?: string;
  }): CantonPrivyWalletOption;
  /** Aborts every call and disconnects the built provider (cancelling its pending approvals). Idempotent. */
  dispose(): void;
}

// ---------------------------------------------------------------------------
// Implementation.

/** What the session builds providers with; tests replace it. */
export interface CantonPrivySessionDeps {
  readonly buildProvider: typeof createCantonPrivyCip103Provider;
  readonly listParties: typeof listCantonPrivyParties;
  readonly onboard: typeof onboardCantonPrivyParty;
  /**
   * Lookup only (`findParty`) of `partyHint::fingerprint`: `found`, `not-found` (a positive answer), or `unavailable`
   * (the backend has no lookup, -32601).
   */
  readonly findParty: (options: {
    readonly publicKeyBase64: string;
    readonly backend: CantonPrivyCip103Client;
    readonly partyHint: string;
    readonly signal: AbortSignal;
  }) => Promise<CantonPrivyPartyLookup>;
}

const DEFAULT_DEPS: CantonPrivySessionDeps = {
  buildProvider: (options) => createCantonPrivyCip103Provider(options),
  listParties: (options) => listCantonPrivyParties(options),
  onboard: (options) => onboardCantonPrivyParty(options),
  findParty: (options) =>
    lookUpPartyCore({
      client: options.backend,
      publicKeyBase64: options.publicKeyBase64,
      partyHint: options.partyHint,
      signal: options.signal,
    }),
};

/** Thrown inside a step whose context ended: the step publishes nothing. */
class Superseded extends Error {
  constructor() {
    super("superseded");
    this.name = "Superseded";
  }
}

/**
 * How long a superseded `createWallet()` whose Privy call has not settled still holds off a second create. Privy's
 * create normally answers in seconds; past this, the session offers "create" again rather than block it for the rest
 * of the login. A late answer still records the wallet it created, and the hold returns.
 */
export const SUPERSEDED_CREATE_HOLD_MS = 60_000;

const DONE: CantonPrivySessionResult = Object.freeze({ status: "done" });
const FAILED: CantonPrivySessionResult = Object.freeze({ status: "failed" });
const SUPERSEDED: CantonPrivySessionResult = Object.freeze({
  status: "superseded",
});
function refused(reason: CantonPrivySessionRefusal): CantonPrivySessionResult {
  return Object.freeze({ status: "refused", reason });
}

/**
 * Creates the Privy setup controller. One session per backend context: when the app's backend changes (another stage,
 * API target or Canton provider), dispose this session and create another. Inside it, a wallet change aborts the old
 * wallet's calls and a party change aborts the old provider's.
 */
export function createCantonPrivySession<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
>(input: CantonPrivySessionInput): CantonPrivySession<TWallet> {
  return createCantonPrivySessionCore<TWallet>(input, DEFAULT_DEPS);
}

/** {@link createCantonPrivySession} with its provider and onboarding calls injected (tests). */
export function createCantonPrivySessionCore<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
>(
  input: CantonPrivySessionInput,
  deps: CantonPrivySessionDeps,
): CantonPrivySession<TWallet> {
  const listeners = new Set<() => void>();
  const latchLabel = input.latchLabel ?? "privy";
  const storageKey = `${input.storageKey ?? "canton-privy"}.party-prefix`;
  const storage =
    input.storage === undefined ? defaultLocalStorage() : input.storage;
  const latch: CantonPrivyWriteLatch = input.latch ?? createOwnLatch();

  let disposed = false;
  let hook: ResolvedHookState<TWallet> | null = null;
  let selectedAddress: string | null = null;
  // The selected wallet as Privy last listed it, held while the list is not definitive (loading or empty).
  let heldWallet: TWallet | null = null;
  // A wallet createWallet() created, held selected until Privy lists it or the app selects another (or none).
  let pendingCreatedAddress: string | null = null;
  // A wallet Privy created for this login: while set, no second create is offered or run. Kept apart from the
  // selection hold above: a wallet change never clears it, and neither does any list that leaves it out (an empty one,
  // or one that momentarily drops the embedded wallet while
  // `linkedAccounts` is stale). Set when Privy's create resolves, even when a wallet change superseded the step;
  // cleared only on logout or another user.
  let createdWallet: string | null = null;
  // Who each embedded wallet belongs to, for the page's lifetime: a user `id`, or the sentinel of a login that had none
  // (unique to that login, so it never matches a later one). Recorded only for a login's own wallets (see
  // `recordOwnWallet`), so Privy's list lagging after a logout or switch never records the previous user's wallet for
  // the next one. A later login never takes a wallet recorded for another owner (see `excludedWallet`).
  const walletOwners = new Map<string, WalletOwner>();
  // The current login's owner sentinel while it has no `id`: replaced at every logout or switch.
  let idLessLogin: WalletOwner = Symbol("id-less login");
  // Privy's create is running for this user (from the moment createWallet() calls it until it settles): while set,
  // no second create is offered or run either. Cleared when the call settles for the same user, on logout or another
  // user, or {@link SUPERSEDED_CREATE_HOLD_MS} after the step was superseded with the call still pending.
  let createInFlight = false;
  // Which create `createInFlight` belongs to, so an earlier create's late answer or timer never clears a later one's.
  let createToken = 0;
  // The running create step's signal, while that step is current: `autoSelect` leaves the selection alone meanwhile.
  // A logout, another user or any supersession aborts it, so the skip never outlives the step's own wallet scope.
  let createStep: AbortSignal | null = null;
  // Bumped at every logout (and user switch), so a create that resolves afterwards sets no hold for the next user.
  let userEpoch = 0;
  // The Privy user as `update()` last saw it: logged in or not, and the last known `id` (null when none was given).
  let wasAuthenticated = false;
  let seenUserId: string | null = null;
  // The last login pushed to the identity-token reader carried no `id`.
  let pushedWithoutId = false;
  let walletScope = new AbortController();
  let context: CantonPrivySessionContext | null = null;
  let discovery: CantonPrivyPartyDiscovery | null = null;
  let partyId: string | null = null;
  let operation: CantonPrivySessionStep | null = null;
  let lastChoice: CantonPrivySessionChoice | null = null;
  // The parties of the current list a lookup found missing (replaced, never mutated, so the rows memo sees a change).
  let missingPartyIds: ReadonlySet<string> = EMPTY_SET;
  let error: CantonPrivySessionSnapshot<TWallet>["error"] = null;
  let provider: CantonPrivyCip103Provider | null = null;
  let buildIdentity: string | null = null;
  let buildScope: AbortController | null = null;
  let buildAttempt = 0;
  let buildFailed = false;
  let buildError: CantonPrivySessionSnapshot<TWallet>["error"] = null;
  let restoreWanted = false;
  let restoreStarted = false;
  // A restore's load is queued or running: no second one starts meanwhile.
  let restoreInFlight = false;
  // A restore refused `busy` retries at once at most this often before waiting for the latch's next change.
  let restoreBusyRetries = 0;
  let snapshot: CantonPrivySessionSnapshot<TWallet> | null = null;

  // Memoized derivations, so an unchanged input keeps the same object in the snapshot.
  // The last list derived from `user.linkedAccounts`, reused while its wallets are the same objects.
  let derivedWallets: readonly TWallet[] = EMPTY_WALLETS;
  let keyMemo: {
    address: string | null;
    publicKey: unknown;
    value: WalletKey | null;
  } = { address: null, publicKey: undefined, value: null };
  let choicesMemo: {
    discovery: CantonPrivyPartyDiscovery | null;
    fingerprint: string | null;
    partyId: string | null;
    policy: CantonPrivyPartyPolicy | undefined;
    missing: ReadonlySet<string>;
    value: readonly CantonPrivySessionPartyChoice[] | null;
  } | null = null;

  const unsubscribeLatch = latch.subscribe?.(() => {
    restoreBusyRetries = 0;
    sync();
  });

  // -------------------------------------------------------------------------
  // Derived state.

  function authenticated(): boolean {
    return hook !== null && hook.ready && hook.authenticated;
  }

  function selectedWallet(): TWallet | null {
    if (!hook || selectedAddress === null) return null;
    const listed = hook.wallets.find((w) => w.address === selectedAddress);
    if (listed) {
      heldWallet = listed;
      return listed;
    }
    return holdingSelection() ? heldWallet : null;
  }

  /**
   * Privy's list is not definitive (still loading, or momentarily empty) and the selected wallet was listed before:
   * the selection, and so its party and provider, holds until a list that really leaves the wallet out. Logout and
   * another user clear the selection, so it never holds over to the next user.
   */
  function holdingSelection(): boolean {
    return (
      hook !== null &&
      selectedAddress !== null &&
      heldWallet !== null &&
      heldWallet.address === selectedAddress &&
      (!hook.walletsReady || hook.wallets.length === 0) &&
      // Another login's wallet, selected by hand, is not held over a list that may be the current user's.
      !excludedWallet(selectedAddress)
    );
  }

  /** The current login as a wallet owner: its `id`, or its own sentinel while it has none. */
  function currentOwner(): WalletOwner {
    return seenUserId ?? idLessLogin;
  }

  /**
   * Whether this embedded wallet belongs to another login: recorded for an owner other than the current login (another
   * `id`, or an earlier id-less login), and not linked by the current user's `linkedAccounts`. A wallet with no record
   * (so every wallet of the page's first login) is never excluded; a returning user with the same `id` matches its own
   * records. The rule is id-based: while Privy's first states after a logout still carry the old user object, or carry
   * no `id`, it cannot tell the users apart, and a wallet recorded for the wrong user then stays excluded for the other until `linkedAccounts` links it. Privy itself still refuses a real second wallet.
   */
  function excludedWallet(address: string): boolean {
    const owner = walletOwners.get(address);
    if (owner === undefined || owner === currentOwner()) return false;
    return !linksCantonEmbeddedAddress(hook?.user, address);
  }

  /**
   * Records an embedded wallet for the current login when it is this login's own (not excluded: unrecorded, already
   * this login's, or linked by its `linkedAccounts`). An existing owner is replaced only when `linkedAccounts` links the
   * address, which is authoritative.
   */
  function recordOwnWallet(address: string): void {
    if (excludedWallet(address)) return;
    const owner = currentOwner();
    const recorded = walletOwners.get(address);
    if (recorded === owner) return;
    if (
      recorded === undefined ||
      linksCantonEmbeddedAddress(hook?.user, address)
    ) {
      walletOwners.set(address, owner);
    }
  }

  /**
   * The hook state with its list resolved: `wallets` defaults to the user's linked `canton` embedded wallets (the same
   * array while its wallets are the same objects, so an unchanged list never republishes), `walletsReady` to `ready`.
   */
  function resolveHookState(
    state: CantonPrivyHookState<TWallet>,
  ): ResolvedHookState<TWallet> {
    let wallets = state.wallets;
    if (wallets === undefined) {
      const derived = privyCantonEmbeddedWallets(
        state.user,
      ) as readonly TWallet[];
      wallets =
        derivedWallets.length === derived.length &&
        derived.every((wallet, index) => wallet === derivedWallets[index])
          ? derivedWallets
          : Object.freeze([...derived]);
      derivedWallets = wallets;
    }
    return {
      ...state,
      // Methods are read from the app's own object at each call, so a bound hook keeps its receiver.
      signRawHash: (signInput) => state.signRawHash(signInput),
      ...(state.createWallet
        ? {
            createWallet: (createInput: { readonly chainType: string }) =>
              state.createWallet!(createInput),
          }
        : {}),
      wallets,
      walletsReady: state.walletsReady ?? state.ready,
    };
  }

  /**
   * The wallet's key and fingerprint, or null when it cannot sign: not a Privy `canton` embedded wallet, no public key,
   * or an address that is not exactly the key's fingerprint.
   */
  function keyOf(wallet: TWallet | null): WalletKey | null {
    // Eligibility is checked on every call, before the memo: the memo is keyed by address and key only, so a wallet
    // whose chain type or client changed must not get its earlier key back.
    if (!wallet || !isPrivyCantonEmbeddedWallet(wallet)) return null;
    const address = wallet.address;
    const publicKey: unknown = wallet.publicKey;
    if (keyMemo.address === address && keyMemo.publicKey === publicKey) {
      return keyMemo.value;
    }
    const value = walletKey(wallet);
    keyMemo = { address, publicKey, value };
    return value;
  }

  /** {@link keyOf} without the memo, for checking several wallets at once. */
  function walletKey(wallet: TWallet): WalletKey | null {
    if (!isPrivyCantonEmbeddedWallet(wallet)) return null;
    try {
      const publicKeyBase64 = privyCantonWalletPublicKeyBase64(wallet);
      return {
        publicKeyBase64,
        fingerprint: deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
      };
    } catch {
      return null;
    }
  }

  function currentFingerprint(): string | null {
    return keyOf(selectedWallet())?.fingerprint ?? null;
  }

  function choices(): readonly CantonPrivySessionPartyChoice[] | null {
    const fingerprint = currentFingerprint();
    const policy = context?.partyPolicy;
    if (
      choicesMemo &&
      choicesMemo.discovery === discovery &&
      choicesMemo.fingerprint === fingerprint &&
      choicesMemo.partyId === partyId &&
      choicesMemo.policy === policy &&
      choicesMemo.missing === missingPartyIds
    ) {
      return choicesMemo.value;
    }
    const value =
      discovery === null || fingerprint === null
        ? null
        : Object.freeze(
            cantonPrivyPartyChoices({
              parties: discovery.parties,
              publicKeyFingerprint: fingerprint,
              currentPartyId: partyId,
              ...(policy ? { partyPolicy: policy } : {}),
            }).map((choice) =>
              Object.freeze({
                ...choice,
                // Only a row the list left out can be missing: a listed party exists.
                missing: !choice.listed && missingPartyIds.has(choice.partyId),
              }),
            ),
          );
    choicesMemo = {
      discovery,
      fingerprint,
      partyId,
      policy,
      missing: missingPartyIds,
      value,
    };
    return value;
  }

  function latchHeld(): boolean {
    try {
      return latch.getSnapshot?.().holder != null;
    } catch {
      return false;
    }
  }

  function walletStep(): CantonPrivyWalletStep {
    if (!hook || !hook.walletsReady) return "loading";
    if (hook.wallets.length > 0) return "select";
    // A wallet just created and not listed yet: waiting for Privy, never another create.
    return createHeld() ? "unlisted" : "create";
  }

  /**
   * Why no create is offered or run, from the current state only: Privy's list is not ready yet (it may still list the
   * user's embedded wallet), Privy lists an embedded wallet (whatever is selected), `linkedAccounts` links one, an
   * embedded (or this login's created) wallet is selected or held (a momentary empty list keeps it), this login
   * created one (until logout or another user), or a create is still running in Privy. Privy itself refuses a second
   * embedded wallet (`createWallet()` without `createAdditional`), so nothing is remembered across renders for this. A
   * selected external wallet never blocks a create by itself: with no embedded wallet listed, the embedded wallet is
   * created beside it, and an external wallet held over an empty list leaves the user a way on.
   */
  function createHeld(): boolean {
    return (
      !hook?.walletsReady ||
      embeddedListed() ||
      embeddedSelected() ||
      createdWallet !== null ||
      createInFlight ||
      hasLinkedCantonEmbeddedWallet(hook?.user)
    );
  }

  /**
   * Whether Privy's current list has an embedded wallet: the user already has one, so a create would make a second
   * key, even when `linkedAccounts` is absent or stale. Another login's wallets (`excludedWallet`) do not count:
   * a list still lagging after a logout or switch never blocks the new user's create for good (Privy itself refuses a
   * real second wallet, answered `wallet-exists`).
   */
  function embeddedListed(): boolean {
    return (
      hook?.wallets.some(
        (wallet) =>
          isPrivyCantonEmbeddedWallet(wallet) &&
          !excludedWallet(wallet.address),
      ) ?? false
    );
  }

  /** Whether the selected wallet, listed or held, is Privy's embedded wallet or one this session created. */
  function embeddedSelected(): boolean {
    if (selectedAddress === null) return false;
    if (
      selectedAddress === createdWallet ||
      selectedAddress === pendingCreatedAddress
    )
      return true;
    return isPrivyCantonEmbeddedWallet(selectedWallet());
  }

  function phase(): CantonPrivySessionPhase {
    if (!authenticated()) return "login";
    if (selectedWallet() === null) return "wallet";
    if (context === null || discovery === null) {
      // A recovered party with the list still loading is not possible: recovery runs after the list.
      return "load";
    }
    if (partyId === null) return "choose-party";
    return provider === null ? "build-provider" : "ready";
  }

  function buildSnapshot(): CantonPrivySessionSnapshot<TWallet> {
    return {
      phase: phase(),
      operation,
      busy: operation !== null || latchHeld(),
      walletStep: walletStep(),
      wallets: hook?.wallets ?? EMPTY_WALLETS,
      wallet: selectedWallet(),
      keyFingerprint: currentFingerprint(),
      context,
      parties: choices(),
      partiesComplete: discovery?.complete ?? false,
      suggestedHint: discovery?.suggestedHint ?? "",
      partyId,
      provider,
      lastChoice,
      buildFailed,
      error: error ?? buildError,
    };
  }

  function publish(): void {
    const next = buildSnapshot();
    if (snapshot && shallowEqual(snapshot, next)) return;
    snapshot = Object.freeze(next);
    notifyListeners(listeners);
  }

  // -------------------------------------------------------------------------
  // Contexts.

  function resetWalletScope(): void {
    walletScope.abort();
    walletScope = new AbortController();
    // Another wallet, or none: a returning visit's restore may run again for what comes next.
    restoreStarted = false;
    restoreBusyRetries = 0;
  }

  function selectWallet(
    address: string | null,
    options: { readonly preservePending?: boolean } = {},
  ): void {
    if (!options.preservePending && pendingCreatedAddress !== address) {
      pendingCreatedAddress = null;
    }
    if (address === selectedAddress) return;
    selectedAddress = address;
    heldWallet = null;
    resetWalletScope();
    // Another key has other parties.
    discovery = null;
    missingPartyIds = EMPTY_SET;
    partyId = null;
    lastChoice = null;
    // The old wallet's failure is not this one's.
    error = null;
  }

  function logOut(): void {
    const hadState =
      selectedAddress !== null ||
      pendingCreatedAddress !== null ||
      createdWallet !== null ||
      createInFlight ||
      context !== null ||
      discovery !== null ||
      partyId !== null ||
      // A step in flight (the first createWallet included) belongs to the logged-out user: supersede it.
      operation !== null;
    selectedAddress = null;
    heldWallet = null;
    pendingCreatedAddress = null;
    createdWallet = null;
    createInFlight = false;
    createStep = null;
    userEpoch += 1;
    // The next login is a returning visit of its own: restore may run again.
    restoreStarted = false;
    context = null;
    discovery = null;
    missingPartyIds = EMPTY_SET;
    partyId = null;
    lastChoice = null;
    // The logged-out user's failure is not the next user's.
    error = null;
    if (hadState) resetWalletScope();
  }

  /** Logged in: keeps a listed selection, holds a just-created wallet until listed, else picks Privy's embedded one. */
  function autoSelect(): void {
    if (!hook || !hook.walletsReady || holdingSelection()) return;
    // A current create step selects its own wallet: re-selecting a listed one now would supersede it. Once the step
    // was superseded (a logout, another user, a wallet change), or ends, `autoSelect` runs as usual.
    if (createStep !== null && !createStep.aborted) return;
    const wallets = hook.wallets;
    if (
      selectedAddress !== null &&
      wallets.some((wallet) => wallet.address === selectedAddress)
    ) {
      if (pendingCreatedAddress === selectedAddress)
        pendingCreatedAddress = null;
      return;
    }
    if (
      pendingCreatedAddress !== null &&
      selectedAddress === pendingCreatedAddress
    ) {
      return;
    }
    // After a later login, Privy's list may still show an earlier login's wallets for as many updates as the app
    // sends: those are never taken (unless `linkedAccounts` links them, or the same user returned). Among the others,
    // an embedded wallet `linkedAccounts` links goes first.
    let candidates: readonly TWallet[] = wallets;
    if (laterLogin()) {
      candidates = wallets.filter(
        (wallet) =>
          !isPrivyCantonEmbeddedWallet(wallet) ||
          !excludedWallet(wallet.address),
      );
      const linked = candidates.filter(
        (wallet) =>
          isPrivyCantonEmbeddedWallet(wallet) &&
          linksCantonEmbeddedAddress(hook?.user, wallet.address),
      );
      if (linked.length > 0) candidates = linked;
    }
    // Only a wallet that can sign is taken by default: a keyless or mismatched one listed first must not hide a usable one.
    const next =
      pickPrivyCantonWallet(
        candidates.filter((wallet) => walletKey(wallet) !== null),
      )?.address ?? null;
    if (next !== selectedAddress) selectWallet(next);
  }

  /** Whether another owner (an earlier login) has a recorded wallet: the page's first login is unchanged. */
  function laterLogin(): boolean {
    const owner = currentOwner();
    for (const recorded of walletOwners.values()) {
      if (recorded !== owner) return true;
    }
    return false;
  }

  /** The provider's identity: wallet, party, backend and attempt. Null while it cannot be built. */
  function wantedIdentity(): string | null {
    if (!authenticated() || context === null || partyId === null) return null;
    const wallet = selectedWallet();
    const fingerprint = currentFingerprint();
    if (!wallet || !fingerprint || !partyId.endsWith(`::${fingerprint}`)) {
      return null;
    }
    return [
      wallet.address,
      partyId,
      context.audience,
      context.networkId,
      String(buildAttempt),
    ].join("\n");
  }

  function tearDownProvider(): void {
    buildScope?.abort();
    buildScope = null;
    buildIdentity = null;
    buildFailed = false;
    buildError = null;
    if (provider) {
      void disconnectProvider(provider);
      provider = null;
    }
  }

  function syncProvider(): void {
    const wanted = disposed ? null : wantedIdentity();
    if (wanted !== buildIdentity && buildIdentity !== null) tearDownProvider();
    if (
      wanted === null ||
      buildIdentity !== null ||
      operation !== null ||
      latchHeld()
    ) {
      return;
    }
    const wallet = selectedWallet();
    const ctx = context;
    const party = partyId;
    if (!wallet || !ctx || party === null) return;
    buildIdentity = wanted;
    buildFailed = false;
    buildError = null;
    const scope = new AbortController();
    buildScope = scope;
    let started: Promise<CantonPrivyCip103Provider>;
    try {
      started = deps.buildProvider({
        wallet: userSignedWallet(wallet),
        audience: ctx.audience,
        partyId: party,
        networkId: ctx.networkId,
        backend: input.backend({ purpose: "provider", signal: scope.signal }),
      });
    } catch (caught) {
      started = Promise.reject(caught);
    }
    started.then(
      (created) => {
        if (scope.signal.aborted) {
          void disconnectProvider(created);
          return;
        }
        provider = created;
        publish();
      },
      (caught: unknown) => {
        if (scope.signal.aborted) return;
        buildFailed = true;
        buildError = Object.freeze({ phase: "build-provider", error: caught });
        publish();
      },
    );
  }

  function syncRestore(): void {
    if (!restoreWanted || restoreStarted || restoreInFlight || disposed) return;
    if (!authenticated() || selectedWallet() === null) return;
    if (discovery !== null || partyId !== null) {
      // This wallet's parties are already loaded: there is nothing left to restore. (The backend context alone may be
      // left over from another wallet; it does not count.)
      restoreStarted = true;
      return;
    }
    if (operation !== null || latchHeld()) return;
    restoreStarted = true;
    restoreInFlight = true;
    queueMicrotask(() => {
      void load({ recoverPreferred: true }).then((result) => {
        restoreInFlight = false;
        if (result.status !== "refused" || result.reason !== "busy") {
          restoreBusyRetries = 0;
          // A logout or wallet change re-armed restore while this one ran (and was superseded): run it for them now.
          if (!restoreStarted) sync();
          return;
        }
        // Refused by a writer that took the latch first: the latch's next change (its `subscribe`) or the next
        // `update()` tries again. When the latch already looks free, its release came before this answer: retry once
        // now, never in a loop (a latch without `subscribe` or `getSnapshot` waits for the next `update()`).
        restoreStarted = false;
        if (
          latch.subscribe &&
          latch.getSnapshot &&
          !latchHeld() &&
          restoreBusyRetries < 1
        ) {
          restoreBusyRetries += 1;
          sync();
        }
      });
    });
  }

  function sync(): void {
    if (disposed) return;
    syncProvider();
    syncRestore();
    publish();
  }

  // -------------------------------------------------------------------------
  // Wallet, storage.

  function userSignedWallet(
    privyWallet: TWallet,
  ): CantonPrivyUserSignedWallet<TWallet> {
    return createCantonPrivyUserSignedWallet<TWallet>({
      privyWallet,
      signRawHash: (signInput) => {
        if (!hook) {
          return Promise.reject(new Error("Privy is not available."));
        }
        return hook.signRawHash(signInput);
      },
      appConfirm: input.confirm,
    });
  }

  function rememberedHint(address: string): string | null {
    if (!storage) return null;
    try {
      const stored: unknown = JSON.parse(storage.getItem(storageKey) ?? "{}");
      if (typeof stored !== "object" || stored === null) return null;
      const hint: unknown = Reflect.get(stored, address);
      return typeof hint === "string" && hint !== "" ? hint : null;
    } catch {
      return null;
    }
  }

  function rememberHint(address: string, hint: string): void {
    if (!storage) return;
    try {
      const stored: unknown = JSON.parse(storage.getItem(storageKey) ?? "{}");
      const next: Record<string, string> = {};
      if (
        typeof stored === "object" &&
        stored !== null &&
        !Array.isArray(stored)
      ) {
        for (const [key, value] of Object.entries(stored)) {
          if (typeof value === "string") next[key] = value;
        }
      }
      next[address] = hint;
      storage.setItem(storageKey, JSON.stringify(next));
    } catch {
      // Storage refused: a later visit recovers the stored party, or waits for the user's pick.
    }
  }

  // -------------------------------------------------------------------------
  // Steps.

  interface StepScope {
    readonly signal: AbortSignal;
    /** Awaits `promise`, ending the step as superseded as soon as its context ends. */
    guard<T>(promise: Promise<T>): Promise<T>;
    /** Throws {@link Superseded} when the context ended. */
    check(): void;
    /**
     * `check()`, then `value`: wrap every `await` of a helper (`scope.resumed(await helper(...))`). A helper's own
     * final check does not cover its caller, which resumes a microtask later: a wallet change or logout can land in
     * between, so the caller checks again before it writes state or calls anything that does.
     */
    resumed<T>(value: T): T;
    /**
     * Marks the step as having taken effect (published state the user sees). A step superseded afterwards, while its
     * wallet is still selected, keeps that state and reports `done`.
     */
    commit(): void;
    /** Tells the latch the step is about to hand something to the wallet or ledger to submit. */
    markSubmitted(): void;
  }

  async function runStep(
    step: CantonPrivySessionStep,
    /** Resolves with a refusal when the step found it cannot go on (it took no action). */
    body: (scope: StepScope) => Promise<CantonPrivySessionRefusal | void>,
  ): Promise<CantonPrivySessionResult> {
    if (disposed) return refused("disposed");
    if (operation !== null) return refused("busy");
    const owner = walletScope;
    let result: CantonPrivySessionResult = FAILED;
    let ran = false;
    // The wallet scope current when the step took effect (a created wallet's own, after `createWallet`), or null.
    let committed: AbortController | null = null;
    let outcome: { readonly status: string; readonly reason?: string };
    try {
      outcome = await latch.run(latchLabel, async (latchContext) => {
        ran = true;
        const controller = new AbortController();
        const abort = () => controller.abort();
        const sources = [owner.signal, latchContext.signal];
        for (const source of sources) {
          if (source.aborted) controller.abort();
          else source.addEventListener("abort", abort, { once: true });
        }
        const { signal } = controller;
        const check = () => {
          if (signal.aborted || disposed) throw new Superseded();
        };
        const scope: StepScope = {
          signal,
          check,
          resumed: (value) => {
            check();
            return value;
          },
          commit: () => {
            committed = walletScope;
          },
          markSubmitted: () => {
            latchContext.markSubmitted?.();
          },
          guard: (promise) =>
            new Promise((resolve, reject) => {
              const onAbort = () => reject(new Superseded());
              // The work is always observed, so its late rejection after an abort is never unhandled.
              promise.then(
                (value) => {
                  signal.removeEventListener("abort", onAbort);
                  if (signal.aborted) onAbort();
                  else resolve(value);
                },
                (caught: unknown) => {
                  signal.removeEventListener("abort", onAbort);
                  if (signal.aborted) onAbort();
                  else reject(caught);
                },
              );
              if (signal.aborted) onAbort();
              else signal.addEventListener("abort", onAbort, { once: true });
            }),
        };
        operation = step;
        // A step that starts again supersedes the earlier step failure (a failed build stays in `buildError`).
        error = null;
        publish();
        try {
          check();
          const refusal = await body(scope);
          result = refusal ? refused(refusal) : DONE;
        } catch (caught) {
          if (caught instanceof Superseded || signal.aborted || disposed) {
            result = tookEffect() ? DONE : SUPERSEDED;
          } else {
            error = Object.freeze({ phase: step, error: caught });
            result = FAILED;
          }
        } finally {
          for (const source of sources) {
            source.removeEventListener("abort", abort);
          }
          operation = null;
        }
      });
    } catch {
      outcome = { status: "failed" };
    }
    if (!ran) {
      if (disposed) return refused("disposed");
      if (outcome.status === "refused" && outcome.reason === "busy") {
        return refused("busy");
      }
      if (outcome.status === "refused" && outcome.reason === "disposed") {
        return refused("disposed");
      }
      return refused("latch-unavailable");
    }
    if (outcome.status !== "done" && outcome.status !== "failed") {
      // The latch abandoned the run (a context change): unless the step already took effect, it is not published.
      if (result === DONE && !tookEffect()) result = SUPERSEDED;
    }
    sync();
    return result;

    /** The step published state that is still current: its wallet is selected and the session is alive. */
    function tookEffect(): boolean {
      return committed !== null && !committed.signal.aborted && !disposed;
    }
  }

  function stepPreconditions(): CantonPrivySessionRefusal | null {
    if (disposed) return "disposed";
    if (operation !== null) return "busy";
    if (!authenticated()) return "logged-out";
    if (!selectedWallet() || !currentFingerprint()) return "no-wallet";
    return null;
  }

  async function listInto(
    wallet: TWallet,
    scope: StepScope,
  ): Promise<CantonPrivyPartyDiscovery> {
    const listed = await scope.guard(
      deps.listParties({
        wallet: userSignedWallet(wallet),
        backend: input.backend({
          purpose: "list-parties",
          signal: scope.signal,
        }),
        ...(input.hintBase !== undefined ? { hintBase: input.hintBase } : {}),
        signal: scope.signal,
      }),
    );
    scope.check();
    return Object.freeze({ ...listed });
  }

  async function onboardHint(
    wallet: TWallet,
    ctx: CantonPrivySessionContext,
    hint: string,
    scope: StepScope,
  ): Promise<CantonPrivyPartyResult> {
    // Creating allocates the party (topology the user signs).
    scope.markSubmitted();
    const result = await scope.guard(
      deps.onboard({
        wallet: userSignedWallet(wallet),
        audience: ctx.audience,
        backend: input.backend({
          purpose: "create-party",
          signal: scope.signal,
        }),
        partyHint: hint,
        signal: scope.signal,
      }),
    );
    scope.check();
    return result;
  }

  /**
   * Recovery or a choice: looks the party up and never approves, signs or allocates. `missing` only on the backend's
   * positive not-found answer; `unavailable` when it has no lookup (-32601).
   */
  async function lookUpHint(
    wallet: TWallet,
    hint: string,
    purpose: "recover-party" | "choose-party",
    scope: StepScope,
  ): Promise<CantonPrivyPartyLookup> {
    const found = await scope.guard(
      deps.findParty({
        publicKeyBase64: privyCantonWalletPublicKeyBase64(wallet),
        backend: input.backend({ purpose, signal: scope.signal }),
        partyHint: hint,
        signal: scope.signal,
      }),
    );
    scope.check();
    return found;
  }

  /**
   * A row's party from a lookup: the found party, else the listed party ID when the backend has no lookup and the
   * participant listed the party as one it hosts (a listed `not-hosted` party cannot sign here), else why not. Marks
   * an unlisted row `missing` on a positive not-found answer only, and clears the mark on a hit.
   */
  function resolveRow(
    row: Pick<CantonPrivySessionPartyChoice, "partyId" | "listed" | "blocker">,
    found: CantonPrivyPartyLookup,
  ): string | "missing-party" | "lookup-unavailable" {
    if (found.status === "found") {
      if (
        missingPartyIds.has(row.partyId) ||
        missingPartyIds.has(found.partyId)
      ) {
        const next = new Set(missingPartyIds);
        next.delete(row.partyId);
        next.delete(found.partyId);
        missingPartyIds = next;
      }
      return found.partyId;
    }
    if (found.status === "unavailable") {
      return row.listed && row.blocker === null
        ? row.partyId
        : "lookup-unavailable";
    }
    if (!row.listed && !missingPartyIds.has(row.partyId)) {
      missingPartyIds = new Set([...missingPartyIds, row.partyId]);
    }
    return "missing-party";
  }

  /** Re-reads the policy after a choice, best effort, and says whether the stored party followed. */
  async function followPolicy(
    chosen: string,
    scope: StepScope,
  ): Promise<boolean | null> {
    let policy: CantonPrivyPartyPolicy | undefined;
    try {
      policy = await scope.guard(
        input.refreshPolicy
          ? input.refreshPolicy(scope.signal)
          : input.loadContext(scope.signal).then((next) => next.partyPolicy),
      );
    } catch (caught) {
      if (caught instanceof Superseded) throw caught;
      return null;
    }
    scope.check();
    // A successful refresh replaces the cached policy, an absent one included; only a failed refresh keeps it.
    if (context) {
      const { partyPolicy: _previous, ...rest } = context;
      context = Object.freeze(policy ? { ...rest, partyPolicy: policy } : rest);
    }
    const stored = policy?.storedPartyId;
    if (typeof stored !== "string" || stored === "") return null;
    return stored === chosen;
  }

  function load(
    options: { readonly recoverPreferred?: boolean } = {},
  ): Promise<CantonPrivySessionResult> {
    const blocked = stepPreconditions();
    if (blocked) return Promise.resolve(refused(blocked));
    return runStep("load", async (scope) => {
      const wallet = selectedWallet();
      const fingerprint = currentFingerprint();
      if (!wallet || !fingerprint) throw new Superseded();
      const loaded = await scope.guard(input.loadContext(scope.signal));
      scope.check();
      const ctx: CantonPrivySessionContext = Object.freeze({ ...loaded });
      const listed = scope.resumed(await listInto(wallet, scope));
      // The context and the list take effect together.
      context = ctx;
      discovery = listed;
      // Only a row the new list still leaves out can stay missing.
      missingPartyIds = keepUnlisted(missingPartyIds, listed.parties);
      scope.commit();
      if (!options.recoverPreferred || partyId !== null) return;
      const preferred = preferredCantonPrivyParty({
        parties: listed.parties,
        publicKeyFingerprint: fingerprint,
        rememberedHint: rememberedHint(wallet.address),
        ...(ctx.partyPolicy ? { partyPolicy: ctx.partyPolicy } : {}),
      });
      if (!preferred) return;
      // A miss (the stored party is gone) leaves the session at choose-party: creating one is the user's action.
      const listedPreferred = listed.parties.find(
        (party) => party.partyId === preferred.partyId,
      );
      const recovered = resolveRow(
        {
          partyId: preferred.partyId,
          listed: listedPreferred !== undefined,
          blocker:
            listedPreferred && !listedPreferred.hostedHere
              ? "not-hosted"
              : null,
        },
        scope.resumed(
          await lookUpHint(wallet, preferred.partyHint, "recover-party", scope),
        ),
      );
      // An unlisted row the backend positively lacks is now shown `missing`, so `create` may take its hint again.
      if (recovered === "missing-party" || recovered === "lookup-unavailable") {
        return;
      }
      partyId = recovered;
      error = null;
    });
  }

  function refreshParties(): Promise<CantonPrivySessionResult> {
    const blocked = stepPreconditions();
    if (blocked) return Promise.resolve(refused(blocked));
    if (context === null) return Promise.resolve(refused("not-loaded"));
    return runStep("list-parties", async (scope) => {
      const wallet = selectedWallet();
      if (!wallet) throw new Superseded();
      discovery = scope.resumed(await listInto(wallet, scope));
      // Only a row the new list still leaves out can stay missing.
      missingPartyIds = keepUnlisted(missingPartyIds, discovery.parties);
      scope.commit();
    });
  }

  async function settleChoice(
    wallet: TWallet,
    hint: string,
    onboarded: Pick<CantonPrivyPartyResult, "partyId" | "recovered">,
    relist: boolean,
    scope: StepScope,
  ): Promise<void> {
    // Its caller resumed from an await: the step may have ended since.
    scope.check();
    // The party is in use from here on, whatever happens to the follow-ups below.
    partyId = onboarded.partyId;
    if (missingPartyIds.has(onboarded.partyId)) {
      const next = new Set(missingPartyIds);
      next.delete(onboarded.partyId);
      missingPartyIds = next;
    }
    error = null;
    const choice: CantonPrivySessionChoice = Object.freeze({
      partyId: onboarded.partyId,
      recovered: onboarded.recovered,
      policyFollowed: null,
    });
    lastChoice = choice;
    rememberHint(wallet.address, hint);
    scope.commit();
    // Tears down the old party's provider at once (no write may sign as it); the new one builds after the step.
    sync();
    if (relist) {
      // The new party joins the list, and the next suggestion moves on. Best effort.
      try {
        discovery = scope.resumed(await listInto(wallet, scope));
        // Only a row the new list still leaves out can stay missing.
        missingPartyIds = keepUnlisted(missingPartyIds, discovery.parties);
      } catch (caught) {
        if (caught instanceof Superseded) throw caught;
      }
    }
    const policyFollowed = scope.resumed(
      await followPolicy(onboarded.partyId, scope),
    );
    if (policyFollowed !== null) {
      lastChoice = Object.freeze({ ...choice, policyFollowed });
    }
  }

  function choose(hint: string): Promise<CantonPrivySessionResult> {
    const blocked = stepPreconditions();
    if (blocked) return Promise.resolve(refused(blocked));
    const rows = choices();
    if (context === null || rows === null) {
      return Promise.resolve(refused("not-loaded"));
    }
    const trimmed = typeof hint === "string" ? hint.trim() : "";
    const row = rows.find((candidate) => candidate.partyHint === trimmed);
    if (!row) return Promise.resolve(refused("unknown-party"));
    // A `missing` row is looked up again, not refused up front: the party may have appeared since.
    return runStep("choose-party", async (scope) => {
      const wallet = selectedWallet();
      if (!wallet || !context) throw new Superseded();
      // A choice only binds an existing party: it never approves, signs or allocates (creating is `create`).
      const resolved = resolveRow(
        row,
        scope.resumed(await lookUpHint(wallet, trimmed, "choose-party", scope)),
      );
      if (resolved === "missing-party" || resolved === "lookup-unavailable") {
        return resolved;
      }
      await settleChoice(
        wallet,
        trimmed,
        { partyId: resolved, recovered: true },
        false,
        scope,
      );
    });
  }

  function createBlocker(
    hint: string,
  ): CantonPrivyPartyHintError | "policy" | null {
    const policy = context?.partyPolicy;
    return cantonPrivyCreatePartyBlocker({
      hint: typeof hint === "string" ? hint : "",
      // A missing row's hint is free to create again (only an unlisted row is ever missing: a listed one is taken).
      // An unlisted row whose lookup was unavailable stays taken: without `findParty`, `create`'s onboarding cannot
      // recover an existing party and would prompt for and sign its topology.
      choices:
        choices()?.filter((choice) => !choice.missing) ??
        discovery?.parties ??
        [],
      ...(policy ? { partyPolicy: policy } : {}),
    });
  }

  function create(hint: string): Promise<CantonPrivySessionResult> {
    const blocked = stepPreconditions();
    if (blocked) return Promise.resolve(refused(blocked));
    if (context === null || discovery === null) {
      return Promise.resolve(refused("not-loaded"));
    }
    const blocker = createBlocker(hint);
    if (blocker !== null) return Promise.resolve(refused(blocker));
    const trimmed = hint.trim();
    return runStep("create-party", async (scope) => {
      const wallet = selectedWallet();
      const ctx = context;
      if (!wallet || !ctx) throw new Superseded();
      const onboarded = scope.resumed(
        await onboardHint(wallet, ctx, trimmed, scope),
      );
      await settleChoice(wallet, trimmed, onboarded, true, scope);
    });
  }

  /** `userId` is the new user's id, null after a logout, or undefined when `update()` gave none. */
  function notifyUserChanged(userId: string | null | undefined): void {
    try {
      input.identityTokenReader?.userChanged(userId);
    } catch {
      // The reader's failure is not the session's.
    }
  }

  /**
   * Why `createWallet()` cannot call Privy now: `not-ready` while Privy's wallet list is not ready (it may still list
   * the user's embedded wallet); `wallet-exists` when Privy lists an embedded wallet, one is selected or held, Privy
   * links one, this login created one, or a create is still running in Privy (see `createHeld`); otherwise null.
   */
  function walletCreateBlocker(): "not-ready" | "wallet-exists" | null {
    if (!hook?.walletsReady) return "not-ready";
    return createHeld() ? "wallet-exists" : null;
  }

  function createWallet(): Promise<CantonPrivySessionResult> {
    if (disposed) return Promise.resolve(refused("disposed"));
    if (operation !== null) return Promise.resolve(refused("busy"));
    if (!authenticated()) return Promise.resolve(refused("logged-out"));
    const createPrivyWallet = hook?.createWallet;
    if (!createPrivyWallet) {
      return Promise.resolve(refused("create-wallet-unavailable"));
    }
    const blocker = walletCreateBlocker();
    if (blocker !== null) return Promise.resolve(refused(blocker));
    const ran = runStep("create-wallet", async (scope) => {
      // Checked again once the latch runs the step: a latch that runs it later (an app's shared latch) leaves time for
      // an `update()` that lists an embedded wallet, or a list that went back to loading.
      const late = walletCreateBlocker();
      if (late !== null) return late;
      createStep = scope.signal;
      try {
        return await runCreate(scope, createPrivyWallet);
      } finally {
        if (createStep === scope.signal) createStep = null;
      }
    });
    // `update()` left the selection alone while the step ran: catch up now (a wallet listed meanwhile, the step's
    // failure, or a supersession that left nothing selected), as the next `update()` would.
    return ran.then((result) => {
      if (!disposed && authenticated()) {
        autoSelect();
        sync();
      }
      return result;
    });

    async function runCreate(
      scope: StepScope,
      createPrivyWallet: NonNullable<
        CantonPrivyHookState<TWallet>["createWallet"]
      >,
    ): Promise<"wallet-exists" | void> {
      const epoch = userEpoch;
      const token = ++createToken;
      const current = () => !disposed && epoch === userEpoch;
      const release = () => {
        if (token !== createToken) return;
        createInFlight = false;
        if (scope.signal.aborted) publish();
      };
      // Held from the call on, not from its answer: a wallet change can supersede the step while Privy still creates.
      createInFlight = true;
      let creation: Promise<unknown>;
      try {
        creation = Promise.resolve(createPrivyWallet({ chainType: "canton" }));
      } catch (cause) {
        createInFlight = false;
        throw cause;
      }
      // Bounded: a superseded create Privy never settles releases the hold after SUPERSEDED_CREATE_HOLD_MS, and
      // "create" is offered again (unless an embedded wallet is selected or held). A late success still records the
      // wallet.
      let timer: ReturnType<typeof setTimeout> | undefined;
      const startTimer = () => {
        timer = setTimeout(() => {
          if (current()) release();
        }, SUPERSEDED_CREATE_HOLD_MS);
      };
      if (scope.signal.aborted) startTimer();
      else scope.signal.addEventListener("abort", startTimer, { once: true });
      const settled = () => {
        scope.signal.removeEventListener("abort", startTimer);
        if (timer !== undefined) clearTimeout(timer);
      };
      // Privy's create takes effect whether or not this step is still current: once it resolves for the same user,
      // hold off a second create, even when a wallet change superseded the step (a logout or another user did not).
      // Registered before the step's own await, so the hold moves from `createInFlight` to `createdWallet` first.
      creation.then(
        (created) => {
          settled();
          if (!current()) return;
          const address = readWalletAddress(created);
          if (address !== null) {
            createdWallet = address;
            recordOwnWallet(address);
          }
          release();
        },
        () => {
          settled();
          if (current()) release();
        },
      );
      let created: unknown;
      try {
        created = await scope.guard(creation);
      } catch (cause) {
        // Privy refuses a second embedded wallet (no `createAdditional`): the user has one it has not listed yet. The
        // hold was released above; the session selects the wallet once Privy lists it.
        if (
          !(cause instanceof Superseded) &&
          isEmbeddedWalletExistsError(cause)
        ) {
          return "wallet-exists";
        }
        throw cause;
      }
      scope.check();
      const address = readWalletAddress(created);
      if (address !== null) {
        pendingCreatedAddress = address;
        createdWallet = address;
        recordOwnWallet(address);
        selectWallet(address, { preservePending: true });
        scope.commit();
      }
    }
  }

  // -------------------------------------------------------------------------
  // The controller.

  const session: CantonPrivySession<TWallet> = {
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getSnapshot() {
      if (snapshot === null) snapshot = Object.freeze(buildSnapshot());
      return snapshot;
    },
    update(state) {
      if (disposed) return;
      hook = resolveHookState(state);
      const authenticatedNow = state.authenticated;
      const userId = readUserId(state.user);
      // Another known user without a logout in between: forget the old user's state as a logout would.
      const switched =
        authenticatedNow &&
        userId !== null &&
        seenUserId !== null &&
        userId !== seenUserId;
      const userChanged = switched || authenticatedNow !== wasAuthenticated;
      // The login that ends now (a logout or a switch): the next one is id-less until an `id` arrives.
      if (wasAuthenticated && (!authenticatedNow || switched)) {
        idLessLogin = Symbol("id-less login");
      } else if (
        authenticatedNow &&
        wasAuthenticated &&
        seenUserId === null &&
        userId !== null
      ) {
        // The same login's `id` arrives: the wallets it recorded while id-less are that id's.
        for (const [address, owner] of walletOwners) {
          if (owner === idLessLogin) walletOwners.set(address, userId);
        }
      }
      wasAuthenticated = authenticatedNow;
      if (!authenticatedNow) seenUserId = null;
      else if (userId !== null) seenUserId = userId;
      if (!authenticatedNow || switched) logOut();
      if (authenticatedNow && hook.walletsReady) {
        for (const wallet of hook.wallets) {
          if (isPrivyCantonEmbeddedWallet(wallet))
            recordOwnWallet(wallet.address);
        }
      }
      if (authenticatedNow) autoSelect();
      if (userChanged) {
        notifyUserChanged(authenticatedNow ? (userId ?? undefined) : null);
        pushedWithoutId = authenticatedNow && userId === null;
      } else if (pushedWithoutId && userId !== null) {
        // A login pushed with no `id`: push the `id` once it arrives, so the reader keys this user's session by it.
        pushedWithoutId = false;
        notifyUserChanged(userId);
      }
      sync();
    },
    setWallet(address) {
      if (disposed) return;
      selectWallet(typeof address === "string" ? address : null);
      sync();
    },
    createWallet,
    load,
    refreshParties,
    choose,
    create,
    retry() {
      if (disposed) return refused("disposed");
      if (!buildFailed || buildIdentity === null) {
        return refused("nothing-to-retry");
      }
      buildAttempt += 1;
      sync();
      return DONE;
    },
    clearError() {
      if (disposed || error === null) return;
      error = null;
      publish();
    },
    createBlocker,
    asWalletOption(options = {}) {
      const available = Object.freeze({ available: true as const });
      return Object.freeze({
        mode: "live" as const,
        key: options.key ?? "privy",
        kind: "privy" as const,
        name: options.name ?? "Privy",
        ...(options.icon !== undefined ? { icon: options.icon } : {}),
        availability: () => available,
        live: Object.freeze({
          subscribe: (listener: () => void) => session.subscribe(listener),
          getProvider: () => session.getSnapshot().provider,
          getRetainKey: () => session.getSnapshot().partyId,
          restore: () => {
            if (disposed) return;
            restoreWanted = true;
            // Asked again: runs again when nothing is loaded (after a logout, a failure or a superseded restore).
            if (!restoreInFlight) restoreStarted = false;
            sync();
          },
        }),
      });
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      walletScope.abort();
      tearDownProvider();
      unsubscribeLatch?.();
      publish();
      listeners.clear();
    },
  };

  return session;
}

const EMPTY_WALLETS: readonly never[] = Object.freeze([]);
const EMPTY_SET: ReadonlySet<string> = new Set<string>();

/** A selected wallet's checked Ed25519 key (canonical DER base64) and its Canton fingerprint. */
interface WalletKey {
  readonly publicKeyBase64: string;
  readonly fingerprint: string;
}

/** An embedded wallet's owner: a Privy user `id`, or the sentinel of a login that had none. */
type WalletOwner = string | symbol;

/** The ids a new list still leaves out (the same set when nothing changed, so the rows memo holds). */
function keepUnlisted(
  ids: ReadonlySet<string>,
  parties: readonly { readonly partyId: string }[],
): ReadonlySet<string> {
  if (ids.size === 0) return ids;
  const kept = [...ids].filter(
    (id) => !parties.some((party) => party.partyId === id),
  );
  if (kept.length === ids.size) return ids;
  return kept.length === 0 ? EMPTY_SET : new Set(kept);
}

function shallowEqual<T extends object>(left: T, right: T): boolean {
  const keys = Object.keys(left) as (keyof T)[];
  if (keys.length !== Object.keys(right).length) return false;
  return keys.every((key) => Object.is(left[key], right[key]));
}

/** The created wallet's address: Privy's extended-chains `createWallet` answers `{ user, wallet }`. */
function readWalletAddress(created: unknown): string | null {
  if (typeof created !== "object" || created === null) return null;
  const nested: unknown = Reflect.get(created, "wallet");
  const wallet =
    typeof nested === "object" && nested !== null ? nested : created;
  const address: unknown = Reflect.get(wallet, "address");
  return typeof address === "string" && address !== "" ? address : null;
}

async function disconnectProvider(
  provider: CantonPrivyCip103Provider,
): Promise<void> {
  try {
    await provider.request({ method: "disconnect" });
  } catch {
    // A provider that already lost its session needs no disconnect.
  }
}

/** The session's own latch when the app shares none: its steps are single-flight among themselves. */
function createOwnLatch(): CantonPrivyWriteLatch {
  let held = false;
  return {
    async run(_label, fn) {
      if (held) return { status: "refused", reason: "busy" };
      held = true;
      const controller = new AbortController();
      try {
        await fn({ signal: controller.signal });
        return { status: "done" };
      } catch {
        return { status: "failed" };
      } finally {
        held = false;
      }
    },
  };
}

/**
 * Privy's refusal of a second embedded wallet: `createWallet()` without `createAdditional` throws
 * `Error("User already has an embedded wallet.")` (and reports `embedded_wallet_already_exists` to `onError`).
 */
function isEmbeddedWalletExistsError(cause: unknown): boolean {
  if (typeof cause !== "object" || cause === null) return false;
  try {
    const code: unknown = Reflect.get(cause, "code");
    if (
      typeof code === "string" &&
      code.toLowerCase() === "embedded_wallet_already_exists"
    ) {
      return true;
    }
    const message: unknown = Reflect.get(cause, "message");
    return (
      typeof message === "string" &&
      message.includes("User already has an embedded wallet")
    );
  } catch {
    return false;
  }
}

/** Whether `linkedAccounts` links this address as a `canton` embedded wallet of the user. */
function linksCantonEmbeddedAddress(
  user: PrivyUserLike | null | undefined,
  address: string,
): boolean {
  try {
    const accounts: unknown = user?.linkedAccounts;
    if (!Array.isArray(accounts)) return false;
    return accounts.some(
      (account: unknown) =>
        typeof account === "object" &&
        account !== null &&
        Reflect.get(account, "type") === "wallet" &&
        Reflect.get(account, "walletClientType") === "privy" &&
        Reflect.get(account, "chainType") === "canton" &&
        Reflect.get(account, "address") === address,
    );
  } catch {
    return false;
  }
}

/** `user.id` when it is a non-empty string, else null (an unknown id never counts as another user). */
function readUserId(user: PrivyUserLike | null): string | null {
  try {
    const id: unknown = user?.id;
    return typeof id === "string" && id !== "" ? id : null;
  } catch {
    return null;
  }
}
