/** What one session's steps share: its input, its dependencies and its state, built once by {@link createCantonPrivySessionCore}. */

import type { CantonPrivyPartyDiscovery } from "../../core/party.js";
import type { CantonPrivyTransport } from "../../core/wire.js";
import type { CantonPrivyStorageLike } from "../../internal/observable.js";
import type { CantonPrivyPartyPolicy } from "../../internal/party-choice.js";
import type { Cip103Provider } from "../../provider/core.js";
import type { CantonPrivyPartyLookup } from "../../provider/onboarding.js";
import {
  createCantonPrivyProvider,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
  type PrivyCantonBrowserWallet,
  type PrivyUserLike,
} from "../user-wallet.js";
import type { WalletKey, WalletOwner } from "./helpers.js";
import type {
  CantonPrivySessionChoice,
  CantonPrivySessionContext,
  CantonPrivySessionOptions,
  CantonPrivySessionPartyChoice,
  CantonPrivySessionSnapshot,
  CantonPrivySessionStep,
  CantonPrivyWriteLatch,
  ResolvedHookState,
} from "./types.js";
import type { StepCaller } from "./steps.js";

/** What the session builds providers with; tests replace it. */
export interface CantonPrivySessionDeps {
  readonly buildProvider: typeof createCantonPrivyProvider;
  readonly listParties: typeof listCantonPrivyParties;
  readonly onboard: typeof onboardCantonPrivyParty;
  /**
   * Lookup only (`findParty`) of `partyHint::fingerprint`: `found` or `not-found` (a positive answer). A failed lookup
   * rejects.
   */
  readonly findParty: (options: {
    readonly publicKeyDer: string;
    readonly transport: CantonPrivyTransport;
    readonly partyHint: string;
    readonly signal: AbortSignal;
  }) => Promise<CantonPrivyPartyLookup>;
}

/**
 * One session's inputs and state. The `readonly` fields are fixed when the session is created; the others are the
 * session's mutable state, read and written by its steps.
 */
export interface SessionContext<TWallet extends PrivyCantonBrowserWallet> {
  readonly input: CantonPrivySessionOptions;
  readonly deps: CantonPrivySessionDeps;
  readonly listeners: Set<() => void>;
  readonly latchLabel: string;
  readonly storageKey: string;
  readonly storage: CantonPrivyStorageLike | null;
  readonly latch: CantonPrivyWriteLatch;
  /**
   * The hint this session last remembered per wallet address, with the sequence number of its write (see
   * `rememberHint`): read back before the storage, and used to write the newest again after a late write.
   */
  readonly rememberedHints: Map<
    string,
    { readonly seq: number; readonly hint: string }
  >;
  /** The sequence number of this session's last `rememberHint`. */
  hintWrites: number;
  /**
   * `connect()`'s and `restore()`'s waiters, called each time a restore's load settles (see `syncRestore`), after every
   * `update()` and once at `dispose()`.
   */
  readonly restoreSettled: Set<() => void>;
  disposed: boolean;
  hook: ResolvedHookState<TWallet> | null;
  selectedAddress: string | null;
  /** The selected wallet as Privy last listed it, held while the list is not definitive (loading or empty). */
  heldWallet: TWallet | null;
  /** A wallet createWallet() created, held selected until Privy lists it or the app selects another (or none). */
  pendingCreatedAddress: string | null;
  /**
   * A wallet Privy created for this login: while set, no second create is offered or run. Kept apart from the
   * selection hold above: a wallet change never clears it, and neither does any list that leaves it out (an empty one,
   * or one that momentarily drops the embedded wallet while
   * `linkedAccounts` is stale). Set when Privy's create resolves, even when a wallet change superseded the step;
   * cleared on logout or another user, and when `excludedWalletAddresses` names it (never set for such an address).
   */
  createdWallet: string | null;
  /**
   * Who each embedded wallet belongs to, for the page's lifetime: a user `id`, or the sentinel of a login that had none
   * (unique to that login, so it never matches a later one). Recorded only for a login's own wallets (see
   * `recordOwnWallet`), so Privy's list lagging after a logout or switch never records the previous user's wallet for
   * the next one. A later login never takes a wallet recorded for another owner (see `excludedWallet`).
   */
  readonly walletOwners: Map<string, WalletOwner>;
  /** The current login's owner sentinel while it has no `id`: replaced at every logout or switch. */
  idLessLogin: WalletOwner;
  /**
   * Privy's create is running for this user (from the moment createWallet() calls it until it settles): while set,
   * no second create is offered or run either. Cleared when the call settles for the same user, on logout or another
   * user, or {@link SUPERSEDED_CREATE_HOLD_MS} after the step was superseded with the call still pending.
   */
  createInFlight: boolean;
  /** Which create `createInFlight` belongs to, so an earlier create's late answer or timer never clears a later one's. */
  createToken: number;
  /**
   * The running create step's signal, while that step is current: `autoSelect` leaves the selection alone meanwhile.
   * A logout, another user or any supersession aborts it, so the skip never outlives the step's own wallet scope.
   */
  createStep: AbortSignal | null;
  /** Bumped at every logout (and user switch), so a create that resolves afterwards sets no hold for the next user. */
  userEpoch: number;
  /** The Privy user as `update()` last saw it: logged in or not, and the last known `id` (null when none was given). */
  wasAuthenticated: boolean;
  seenUserId: string | null;
  /** The last login pushed to the identity-token reader carried no `id`. */
  pushedWithoutId: boolean;
  walletScope: AbortController;
  context: CantonPrivySessionContext | null;
  discovery: CantonPrivyPartyDiscovery | null;
  /** The `connect()` that loaded `discovery`, or null when the page did. */
  discoveryLoader: StepCaller | null;
  partyId: string | null;
  operation: CantonPrivySessionStep | null;
  lastChoice: CantonPrivySessionChoice | null;
  /** The parties of the current list a lookup found missing (replaced, never mutated, so the rows memo sees a change). */
  missingPartyIds: ReadonlySet<string>;
  error: CantonPrivySessionSnapshot<TWallet>["error"];
  provider: Cip103Provider | null;
  buildIdentity: string | null;
  buildScope: AbortController | null;
  buildAttempt: number;
  buildFailed: boolean;
  buildError: CantonPrivySessionSnapshot<TWallet>["error"];
  restoreWanted: boolean;
  restoreStarted: boolean;
  /** A restore's load is queued or running: no second one starts meanwhile. */
  restoreInFlight: boolean;
  /** A restore refused `busy` retries at once at most this often before waiting for the latch's next change. */
  restoreBusyRetries: number;
  /** The pause before the session reads a busy latch again, while it runs: one at a time. */
  restoreRetry: ReturnType<typeof setTimeout> | null;
  snapshot: CantonPrivySessionSnapshot<TWallet> | null;
  /**
   * Memoized derivations, so an unchanged input keeps the same object in the snapshot.
   * The last list derived from `user.linkedAccounts`, reused while its wallets are the same objects.
   */
  derivedWallets: readonly TWallet[];
  /** The last app-supplied list with its excluded wallets dropped, reused while its wallets are the same objects. */
  filteredWallets: readonly TWallet[];
  /** The last user with its excluded wallets removed, reused while the user and the excluded list are the same. */
  personalUserMemo: {
    user: PrivyUserLike | null;
    key: string;
    value: PrivyUserLike | null;
  } | null;
  keyMemo: {
    address: string | null;
    publicKey: unknown;
    value: WalletKey | null;
  };
  choicesMemo: {
    discovery: CantonPrivyPartyDiscovery | null;
    fingerprint: string | null;
    partyId: string | null;
    policy: CantonPrivyPartyPolicy | undefined;
    missing: ReadonlySet<string>;
    value: readonly CantonPrivySessionPartyChoice[] | null;
  } | null;
}
