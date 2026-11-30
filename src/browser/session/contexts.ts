/** The session's contexts: wallet selection, login changes, the provider build and the restore, plus the remembered hint. */

import type { CantonPrivyCip103Provider } from "../../provider/core.js";
import {
  type CantonPrivyUserSignedWallet,
  createCantonPrivyUserSignedWallet,
  isPrivyCantonEmbeddedWallet,
  pickPrivyCantonWallet,
  type PrivyCantonBrowserWallet,
} from "../user-wallet.js";
import type { SessionContext } from "./context.js";
import {
  authenticated,
  currentFingerprint,
  currentOwner,
  excludedWallet,
  holdingSelection,
  latchHeld,
  phase,
  publish,
  selectedWallet,
  walletKey,
} from "./derived.js";
import {
  disconnectProvider,
  EMPTY_SET,
  linksCantonEmbeddedAddress,
} from "./helpers.js";
import { load } from "./steps.js";

export function resetWalletScope<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  session.walletScope.abort();
  session.walletScope = new AbortController();
  // Another wallet, or none: a returning visit's restore may run again for what comes next.
  session.restoreStarted = false;
  session.restoreBusyRetries = 0;
}

export function selectWallet<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string | null,
  options: { readonly preservePending?: boolean } = {},
): void {
  if (!options.preservePending && session.pendingCreatedAddress !== address) {
    session.pendingCreatedAddress = null;
  }
  if (address === session.selectedAddress) return;
  session.selectedAddress = address;
  session.heldWallet = null;
  resetWalletScope(session);
  // Another key has other parties.
  session.discovery = null;
  session.missingPartyIds = EMPTY_SET;
  session.partyId = null;
  session.lastChoice = null;
  // The old wallet's failure is not this one's.
  session.error = null;
}

export function logOut<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  const hadState =
    session.selectedAddress !== null ||
    session.pendingCreatedAddress !== null ||
    session.createdWallet !== null ||
    session.createInFlight ||
    session.context !== null ||
    session.discovery !== null ||
    session.partyId !== null ||
    // A step in flight (the first createWallet included) belongs to the logged-out user: supersede it.
    session.operation !== null;
  session.selectedAddress = null;
  session.heldWallet = null;
  session.pendingCreatedAddress = null;
  session.createdWallet = null;
  session.createInFlight = false;
  session.createStep = null;
  session.userEpoch += 1;
  // The next login is a returning visit of its own: restore may run again.
  session.restoreStarted = false;
  session.context = null;
  session.discovery = null;
  session.missingPartyIds = EMPTY_SET;
  session.partyId = null;
  session.lastChoice = null;
  // The logged-out user's failure is not the next user's.
  session.error = null;
  if (hadState) resetWalletScope(session);
}

/** Logged in: keeps a listed selection, holds a just-created wallet until listed, else picks Privy's embedded one. */
export function autoSelect<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  if (!session.hook || !session.hook.walletsReady || holdingSelection(session))
    return;
  // A current create step selects its own wallet: re-selecting a listed one now would supersede it. Once the step
  // was superseded (a logout, another user, a wallet change), or ends, `autoSelect` runs as usual.
  if (session.createStep !== null && !session.createStep.aborted) return;
  const wallets = session.hook.wallets;
  if (
    session.selectedAddress !== null &&
    wallets.some((wallet) => wallet.address === session.selectedAddress)
  ) {
    if (session.pendingCreatedAddress === session.selectedAddress)
      session.pendingCreatedAddress = null;
    return;
  }
  if (
    session.pendingCreatedAddress !== null &&
    session.selectedAddress === session.pendingCreatedAddress
  ) {
    return;
  }
  // After a later login, Privy's list may still show an earlier login's wallets for as many updates as the app
  // sends: those are never taken (unless `linkedAccounts` links them, or the same user returned). Among the others,
  // an embedded wallet `linkedAccounts` links goes first.
  let candidates: readonly TWallet[] = wallets;
  if (laterLogin(session)) {
    candidates = wallets.filter(
      (wallet) =>
        !isPrivyCantonEmbeddedWallet(wallet) ||
        !excludedWallet(session, wallet.address),
    );
    const linked = candidates.filter(
      (wallet) =>
        isPrivyCantonEmbeddedWallet(wallet) &&
        linksCantonEmbeddedAddress(session.hook?.user, wallet.address),
    );
    if (linked.length > 0) candidates = linked;
  }
  // Only a wallet that can sign is taken by default: a keyless or mismatched one listed first must not hide a usable one.
  const next =
    pickPrivyCantonWallet(
      candidates.filter((wallet) => walletKey(session, wallet) !== null),
    )?.address ?? null;
  if (next !== session.selectedAddress) selectWallet(session, next);
}

/** Whether another owner (an earlier login) has a recorded wallet: the page's first login is unchanged. */
export function laterLogin<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  const owner = currentOwner(session);
  for (const recorded of session.walletOwners.values()) {
    if (recorded !== owner) return true;
  }
  return false;
}

/** The provider's identity: wallet, party, backend and attempt. Null while it cannot be built. */
export function wantedIdentity<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): string | null {
  if (
    !authenticated(session) ||
    session.context === null ||
    session.partyId === null
  )
    return null;
  const wallet = selectedWallet(session);
  const fingerprint = currentFingerprint(session);
  if (
    !wallet ||
    !fingerprint ||
    !session.partyId.endsWith(`::${fingerprint}`)
  ) {
    return null;
  }
  return [
    wallet.address,
    session.partyId,
    session.context.audience,
    session.context.networkId,
    String(session.buildAttempt),
  ].join("\n");
}

export function tearDownProvider<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  session.buildScope?.abort();
  session.buildScope = null;
  session.buildIdentity = null;
  session.buildFailed = false;
  session.buildError = null;
  if (session.provider) {
    void disconnectProvider(session.provider);
    session.provider = null;
  }
}

export function syncProvider<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  const wanted = session.disposed ? null : wantedIdentity(session);
  if (wanted !== session.buildIdentity && session.buildIdentity !== null)
    tearDownProvider(session);
  if (
    wanted === null ||
    session.buildIdentity !== null ||
    session.operation !== null ||
    latchHeld(session)
  ) {
    return;
  }
  const wallet = selectedWallet(session);
  const ctx = session.context;
  const party = session.partyId;
  if (!wallet || !ctx || party === null) return;
  session.buildIdentity = wanted;
  session.buildFailed = false;
  session.buildError = null;
  const scope = new AbortController();
  session.buildScope = scope;
  let started: Promise<CantonPrivyCip103Provider>;
  try {
    started = session.deps.buildProvider({
      wallet: userSignedWallet(session, wallet),
      audience: ctx.audience,
      partyId: party,
      networkId: ctx.networkId,
      backend: session.input.backend({
        purpose: "provider",
        signal: scope.signal,
      }),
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
      session.provider = created;
      publish(session);
    },
    (caught: unknown) => {
      if (scope.signal.aborted) return;
      session.buildFailed = true;
      session.buildError = Object.freeze({
        phase: "build-provider",
        error: caught,
      });
      publish(session);
    },
  );
}

export function syncRestore<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  if (
    !session.restoreWanted ||
    session.restoreStarted ||
    session.restoreInFlight ||
    session.disposed
  )
    return;
  if (!authenticated(session) || selectedWallet(session) === null) return;
  if (session.discovery !== null || session.partyId !== null) {
    // This wallet's parties are already loaded: there is nothing left to restore. (The backend context alone may be
    // left over from another wallet; it does not count.)
    session.restoreStarted = true;
    return;
  }
  if (session.operation !== null || latchHeld(session)) return;
  session.restoreStarted = true;
  session.restoreInFlight = true;
  queueMicrotask(() => {
    void load(session, { recoverPreferred: true }).then((result) => {
      session.restoreInFlight = false;
      if (result.status !== "refused" || result.reason !== "busy") {
        session.restoreBusyRetries = 0;
        // A logout or wallet change re-armed restore while this one ran (and was superseded): run it for them now.
        if (!session.restoreStarted) sync(session);
        return;
      }
      // Refused by a writer that took the latch first: the latch's next change (its `subscribe`) or the next
      // `update()` tries again. When the latch already looks free, its release came before this answer: retry once
      // now, never in a loop (a latch without `subscribe` or `getSnapshot` waits for the next `update()`).
      session.restoreStarted = false;
      if (
        session.latch.subscribe &&
        session.latch.getSnapshot &&
        !latchHeld(session) &&
        session.restoreBusyRetries < 1
      ) {
        session.restoreBusyRetries += 1;
        sync(session);
      }
    });
  });
}

export function sync<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  if (session.disposed) return;
  syncProvider(session);
  syncRestore(session);
  publish(session);
}

export function userSignedWallet<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  privyWallet: TWallet,
): CantonPrivyUserSignedWallet<TWallet> {
  return createCantonPrivyUserSignedWallet<TWallet>({
    privyWallet,
    signRawHash: (signInput) => {
      if (!session.hook) {
        return Promise.reject(new Error("Privy is not available."));
      }
      return session.hook.signRawHash(signInput);
    },
    appConfirm: session.input.confirm,
  });
}

export function rememberedHint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
): string | null {
  if (!session.storage) return null;
  try {
    const stored: unknown = JSON.parse(
      session.storage.getItem(session.storageKey) ?? "{}",
    );
    if (typeof stored !== "object" || stored === null) return null;
    const hint: unknown = Reflect.get(stored, address);
    return typeof hint === "string" && hint !== "" ? hint : null;
  } catch {
    return null;
  }
}

export function rememberHint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
  hint: string,
): void {
  if (!session.storage) return;
  try {
    const stored: unknown = JSON.parse(
      session.storage.getItem(session.storageKey) ?? "{}",
    );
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
    session.storage.setItem(session.storageKey, JSON.stringify(next));
  } catch {
    // Storage refused: a later visit recovers the stored party, or waits for the user's pick.
  }
}
