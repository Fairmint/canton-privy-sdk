/** The session's contexts: wallet selection, login changes, the provider build and the restore, plus the remembered hint. */

import { CantonPrivyError } from "../../core/errors.js";
import {
  type CantonPrivyStorageLike,
  notifyListeners,
} from "../../internal/observable.js";
import type { Cip103Provider } from "../../provider/core.js";
import {
  type CantonPrivyUserWallet,
  isCantonEmbeddedWallet,
  type PrivyCantonSignRawHashInput,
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
  CONNECT_BUSY_RETRY_MS,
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
  // Always: a step still waiting for a shared latch belongs to the logged-out user too.
  resetWalletScope(session);
}

/** Logged in: keeps a listed selection, holds a just-created wallet until listed, else picks Privy's embedded one. */
export function autoSelect<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  if (!session.hook) return;
  dropExcluded(session, session.hook.excluded);
  if (!session.hook.walletsReady || holdingSelection(session)) return;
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
        !isCantonEmbeddedWallet(wallet) ||
        !excludedWallet(session, wallet.address),
    );
    const linked = candidates.filter(
      (wallet) =>
        isCantonEmbeddedWallet(wallet) &&
        linksCantonEmbeddedAddress(session.hook?.user, wallet.address),
    );
    if (linked.length > 0) candidates = linked;
  }
  // Only a wallet that can sign is taken by default: a keyless or mismatched one listed first must not hide a usable one.
  const next =
    candidates.find(
      (wallet) =>
        isCantonEmbeddedWallet(wallet) && walletKey(session, wallet) !== null,
    )?.address ?? null;
  if (next !== session.selectedAddress) selectWallet(session, next);
}

/**
 * Forgets every hold on a wallet `excludedWalletAddresses` now names (an organization's): its selection (aborting the
 * wallet scope, so a step in flight for it, such as a party creation waiting for the user's confirmation, never signs
 * with it), its pending-create selection and this login's created-wallet hold (so `createWallet()` is offered again).
 * Runs before every other rule, whether or not Privy's list is ready and while a create step runs.
 */
function dropExcluded<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  excluded: ReadonlySet<string>,
): void {
  if (excluded.size === 0) return;
  if (session.createdWallet !== null && excluded.has(session.createdWallet))
    session.createdWallet = null;
  if (
    session.pendingCreatedAddress !== null &&
    excluded.has(session.pendingCreatedAddress)
  )
    session.pendingCreatedAddress = null;
  if (session.selectedAddress !== null && excluded.has(session.selectedAddress))
    selectWallet(session, null);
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
  let started: Promise<Cip103Provider>;
  try {
    started = session.deps.buildProvider({
      wallet: sessionUserWallet(session, wallet),
      audience: ctx.audience,
      partyId: party,
      networkId: ctx.networkId,
      transport: session.input.transport({
        purpose: "provider",
        signal: scope.signal,
      }),
      ...(session.input.maxPreparedTtlMs !== undefined
        ? { maxPreparedTtlMs: session.input.maxPreparedTtlMs }
        : {}),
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

/** Syncs again after a pause, while a `restore()` or `connect()` waits: one timer, however often asked. */
function syncLater<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  if (session.restoreRetry !== null || session.restoreSettled.size === 0)
    return;
  session.restoreRetry = setTimeout(() => {
    session.restoreRetry = null;
    sync(session);
  }, CONNECT_BUSY_RETRY_MS);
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
  if (session.operation !== null) return;
  // The latch's next change runs this again (see `watchSilentLatch` for one without `subscribe`).
  if (latchHeld(session)) return;
  session.restoreStarted = true;
  session.restoreInFlight = true;
  queueMicrotask(() => {
    void load(session, { recoverPreferred: true }).then((result) => {
      session.restoreInFlight = false;
      const busy = result.status === "refused" && result.reason === "busy";
      // Refused `busy`, it runs again below: `restore()`'s waiters keep waiting for that one.
      if (busy) session.restoreStarted = false;
      // `restore()`'s waiters read the outcome now (the step already published its snapshot).
      notifyListeners(session.restoreSettled);
      if (!busy) {
        session.restoreBusyRetries = 0;
        // A logout or wallet change re-armed restore while this one ran (and was superseded): run it for them now.
        if (!session.restoreStarted) sync(session);
        return;
      }
      // Refused by a writer that took the latch first: the latch's next change (its `subscribe`) or the next
      // `update()` tries again. When the latch already looks free, its release came before this answer: retry once
      // now, never in a loop. A latch that does not say it is held is asked again after a pause, while `restore()` waits.
      const observable = session.latch.subscribe && session.latch.getSnapshot;
      if (observable && latchHeld(session)) return;
      if (observable && session.restoreBusyRetries < 1) {
        session.restoreBusyRetries += 1;
        sync(session);
      } else {
        syncLater(session);
      }
    });
  });
}

export function sync<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  if (session.disposed) return;
  syncProvider(session);
  const started = session.restoreStarted;
  syncRestore(session);
  publish(session);
  // `restore()` waits on this too, and no snapshot shows it: there may have been nothing to load.
  if (!started && session.restoreStarted)
    notifyListeners(session.restoreSettled);
  watchSilentLatch(session);
}

/** A latch that shows its holder but has no `subscribe` never says it is free: while a call waits, it is read again. */
export function watchSilentLatch<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  if (session.latch.subscribe || !session.latch.getSnapshot) return;
  if (session.disposed) return;
  if (latchHeld(session) || session.snapshot?.busy) syncLater(session);
}

export function sessionUserWallet<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  privyWallet: TWallet,
): CantonPrivyUserWallet<TWallet> {
  return Object.freeze({
    kind: "user" as const,
    privyWallet,
    walletId: typeof privyWallet.id === "string" ? privyWallet.id : null,
    signRawHash: (signInput: PrivyCantonSignRawHashInput) => {
      if (!session.hook) {
        return Promise.reject(new Error("Privy is not available."));
      }
      // A provider or signer the app kept from before an exclusion outlives its teardown: the list is read at the
      // moment of signing, so a wallet the app's backend now calls an organization's never signs (fail closed).
      if (
        session.hook.excluded.has(signInput.address) ||
        session.hook.excluded.has(privyWallet.address)
      ) {
        return Promise.reject(
          new CantonPrivyError(
            "PRIVY_LINKED_WALLET_REQUIRED",
            "identity",
            "This wallet is excluded (excludedWalletAddresses): only the user's own wallet signs.",
          ),
        );
      }
      return session.hook.signRawHash(signInput);
    },
    appConfirm: session.input.confirm,
  });
}

/** How long a storage read may take before the session goes on without it (no remembered hint). */
const STORAGE_TIMEOUT_MS = 2_000;

/**
 * The storage entry holding one wallet's remembered hint. The format: one entry per wallet address, key
 * `${storageKey}:${address}` (`storageKey` is `${options.storageKey ?? "canton-privy"}.party-prefix`), value the hint
 * itself as a plain string. A write never reads or merges another wallet's entry, so writes for different wallets
 * (from any session, tab or app sharing the storage) can never overwrite each other, however late one lands.
 */
function hintStorageKey<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
): string {
  return `${session.storageKey}:${address}`;
}

/**
 * Reads one storage entry: its string, or null when it holds nothing, the storage threw, rejected, answered something
 * other than a string, or took longer than {@link STORAGE_TIMEOUT_MS}. Only reads: a failed read never changes the
 * storage.
 */
async function readStorage(
  storage: CantonPrivyStorageLike,
  key: string,
): Promise<string | null> {
  const timedOut = Symbol("timed out");
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const value: unknown = await Promise.race([
      Promise.resolve().then(() => storage.getItem(key)),
      new Promise<typeof timedOut>((resolve) => {
        timer = setTimeout(() => resolve(timedOut), STORAGE_TIMEOUT_MS);
      }),
    ]);
    return typeof value === "string" ? value : null;
  } catch {
    return null;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * The hint this wallet used last, or null: this session's own latest `rememberHint` for the wallet when it made one
 * (so a hint just remembered is read back without waiting for the storage), else the wallet's storage entry
 * (synchronous or asynchronous storage, the read bounded by {@link STORAGE_TIMEOUT_MS}).
 *
 * The hint is only a preselection: `load({ recoverPreferred })` takes it only through `preferredCantonPrivyParty`
 * (the app's stored party wins; else a party of this wallet's key, listed and hosted here, with that hint) and then
 * looks the party up before using it. A stale hint can therefore recover another of the user's own parties, or none
 * (the user picks), never a party outside this key's listed, hosted ones.
 */
export async function rememberedHint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
): Promise<string | null> {
  const own = session.rememberedHints.get(address);
  if (own) return own.hint;
  const storage = session.storage;
  if (!storage) return null;
  const hint = await readStorage(storage, hintStorageKey(session, address));
  return hint === null || hint === "" ? null : hint;
}

/**
 * Remembers the hint this wallet used: best effort, in the background, and never awaited, so a storage that throws,
 * rejects or never answers blocks nothing (no later write, no read, no step).
 *
 * Each wallet has its own entry (see {@link hintStorageKey}), so nothing is read or merged and another wallet's hint is
 * never touched. Within one wallet's entry, a plain key-value storage has no compare-and-set: a write that lands late
 * replaces whatever is there. This session guards its own writes: each carries a per-session sequence number, and when
 * an asynchronous write settles after this session remembered a newer hint for the same wallet, the newest is written
 * again, so the entry ends on the session's latest choice once the storage answers. The residual case is two sessions
 * (or tabs) remembering different hints for the same wallet at once, with the earlier write landing last: the entry
 * keeps the earlier hint, and a later visit's recovery preselects that party of the user's own key (validated as
 * {@link rememberedHint} says) instead of the latest one.
 */
export function rememberHint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
  hint: string,
): void {
  session.hintWrites += 1;
  const seq = session.hintWrites;
  session.rememberedHints.set(address, Object.freeze({ seq, hint }));
  writeHint(session, address, seq, hint);
}

function writeHint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
  seq: number,
  hint: string,
): void {
  const storage = session.storage;
  if (!storage) return;
  let written: unknown;
  try {
    written = storage.setItem(hintStorageKey(session, address), hint);
  } catch {
    // Storage refused: a later visit recovers the stored party, or waits for the user's pick.
    return;
  }
  // A synchronous write landed in call order: nothing can land after a newer one.
  if (!isThenable(written)) return;
  const settled = (): void => {
    const latest = session.rememberedHints.get(address);
    // A newer hint for this wallet was remembered while this write was pending: this one may have landed over it.
    if (latest && latest.seq > seq) {
      writeHint(session, address, latest.seq, latest.hint);
    }
  };
  Promise.resolve(written).then(settled, settled);
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" || typeof value === "function") &&
    value !== null &&
    typeof Reflect.get(value, "then") === "function"
  );
}
