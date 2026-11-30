/**
 * The Privy wallet's whole setup in the browser as one framework-free controller: Privy login and `canton` wallet, the
 * app's backend context, the key's parties (list, recover, choose, create) and the user-signed CIP-0103 provider. The
 * page pushes Privy's hook outputs in with `update()` and renders `getSnapshot()`; every result and snapshot field is a
 * code, never English. Browser-safe; re-exported from `@fairmint/canton-privy-sdk/browser`.
 */

import { defaultLocalStorage } from "../../internal/observable.js";
import { lookUpPartyCore } from "../../provider/onboarding.js";
import {
  createCantonPrivyCip103Provider,
  isPrivyCantonEmbeddedWallet,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
  type PrivyCantonBrowserWallet,
} from "../user-wallet.js";
import type { CantonPrivySessionDeps, SessionContext } from "./context.js";
import {
  autoSelect,
  logOut,
  selectWallet,
  sync,
  tearDownProvider,
} from "./contexts.js";
import {
  buildSnapshot,
  publish,
  recordOwnWallet,
  resolveHookState,
} from "./derived.js";
import {
  createOwnLatch,
  DONE,
  EMPTY_SET,
  EMPTY_WALLETS,
  readUserId,
  refused,
  type WalletOwner,
} from "./helpers.js";
import {
  choose,
  create,
  createBlocker,
  load,
  refreshParties,
} from "./steps.js";
import type {
  CantonPrivySession,
  CantonPrivySessionInput,
  CantonPrivyWriteLatch,
} from "./types.js";
import { createWallet, notifyUserChanged } from "./wallet-create.js";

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
  const walletOwners = new Map<string, WalletOwner>();
  const session: SessionContext<TWallet> = {
    input,
    deps,
    listeners,
    latchLabel,
    storageKey,
    storage,
    latch,
    disposed: false,
    hook: null,
    selectedAddress: null,
    heldWallet: null,
    pendingCreatedAddress: null,
    createdWallet: null,
    walletOwners,
    idLessLogin: Symbol("id-less login"),
    createInFlight: false,
    createToken: 0,
    createStep: null,
    userEpoch: 0,
    wasAuthenticated: false,
    seenUserId: null,
    pushedWithoutId: false,
    walletScope: new AbortController(),
    context: null,
    discovery: null,
    partyId: null,
    operation: null,
    lastChoice: null,
    missingPartyIds: EMPTY_SET,
    error: null,
    provider: null,
    buildIdentity: null,
    buildScope: null,
    buildAttempt: 0,
    buildFailed: false,
    buildError: null,
    restoreWanted: false,
    restoreStarted: false,
    restoreInFlight: false,
    restoreBusyRetries: 0,
    snapshot: null,
    derivedWallets: EMPTY_WALLETS,
    keyMemo: { address: null, publicKey: undefined, value: null },
    choicesMemo: null,
  };

  const unsubscribeLatch = session.latch.subscribe?.(() => {
    session.restoreBusyRetries = 0;
    sync(session);
  });

  const controller: CantonPrivySession<TWallet> = {
    subscribe(listener) {
      session.listeners.add(listener);
      return () => {
        session.listeners.delete(listener);
      };
    },
    getSnapshot() {
      if (session.snapshot === null)
        session.snapshot = Object.freeze(buildSnapshot(session));
      return session.snapshot;
    },
    update(state) {
      if (session.disposed) return;
      session.hook = resolveHookState(session, state);
      const authenticatedNow = state.authenticated;
      const userId = readUserId(state.user);
      // Another known user without a logout in between: forget the old user's state as a logout would.
      const switched =
        authenticatedNow &&
        userId !== null &&
        session.seenUserId !== null &&
        userId !== session.seenUserId;
      const userChanged =
        switched || authenticatedNow !== session.wasAuthenticated;
      // The login that ends now (a logout or a switch): the next one is id-less until an `id` arrives.
      if (session.wasAuthenticated && (!authenticatedNow || switched)) {
        session.idLessLogin = Symbol("id-less login");
      } else if (
        authenticatedNow &&
        session.wasAuthenticated &&
        session.seenUserId === null &&
        userId !== null
      ) {
        // The same login's `id` arrives: the wallets it recorded while id-less are that id's.
        for (const [address, owner] of session.walletOwners) {
          if (owner === session.idLessLogin)
            session.walletOwners.set(address, userId);
        }
      }
      session.wasAuthenticated = authenticatedNow;
      if (!authenticatedNow) session.seenUserId = null;
      else if (userId !== null) session.seenUserId = userId;
      if (!authenticatedNow || switched) logOut(session);
      if (authenticatedNow && session.hook.walletsReady) {
        for (const wallet of session.hook.wallets) {
          if (isPrivyCantonEmbeddedWallet(wallet))
            recordOwnWallet(session, wallet.address);
        }
      }
      if (authenticatedNow) autoSelect(session);
      if (userChanged) {
        notifyUserChanged(
          session,
          authenticatedNow ? (userId ?? undefined) : null,
        );
        session.pushedWithoutId = authenticatedNow && userId === null;
      } else if (session.pushedWithoutId && userId !== null) {
        // A login pushed with no `id`: push the `id` once it arrives, so the reader keys this user's session by it.
        session.pushedWithoutId = false;
        notifyUserChanged(session, userId);
      }
      sync(session);
    },
    setWallet(address) {
      if (session.disposed) return;
      selectWallet(session, typeof address === "string" ? address : null);
      sync(session);
    },
    createWallet: (...args) => createWallet(session, ...args),
    load: (...args) => load(session, ...args),
    refreshParties: (...args) => refreshParties(session, ...args),
    choose: (...args) => choose(session, ...args),
    create: (...args) => create(session, ...args),
    retry() {
      if (session.disposed) return refused("disposed");
      if (!session.buildFailed || session.buildIdentity === null) {
        return refused("nothing-to-retry");
      }
      session.buildAttempt += 1;
      sync(session);
      return DONE;
    },
    clearError() {
      if (session.disposed || session.error === null) return;
      session.error = null;
      publish(session);
    },
    createBlocker: (...args) => createBlocker(session, ...args),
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
          subscribe: (listener: () => void) => controller.subscribe(listener),
          getProvider: () => controller.getSnapshot().provider,
          getRetainKey: () => controller.getSnapshot().partyId,
          restore: () => {
            if (session.disposed) return;
            session.restoreWanted = true;
            // Asked again: runs again when nothing is loaded (after a logout, a failure or a superseded restore).
            if (!session.restoreInFlight) session.restoreStarted = false;
            sync(session);
          },
        }),
      });
    },
    dispose() {
      if (session.disposed) return;
      session.disposed = true;
      session.walletScope.abort();
      tearDownProvider(session);
      unsubscribeLatch?.();
      publish(session);
      session.listeners.clear();
    },
  };

  return controller;
}
