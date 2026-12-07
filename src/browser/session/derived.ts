/** The session's derived state: the selected wallet, its key and party choices, the phase and the snapshot. */

import { privyCantonWalletPublicKeyDer } from "../../core/privy-keys.js";
import { cantonPublicKeyFingerprint } from "../../internal/keys.js";
import { notifyListeners } from "../../internal/observable.js";
import { cantonPrivyPartyChoices } from "../../internal/party-choice.js";
import {
  excludedAddressSet,
  isCantonEmbeddedWallet,
  linkedCantonWallets,
  linksCantonWallet,
  personalUserOf,
  type PrivyCantonBrowserWallet,
  type PrivyUserLike,
} from "../user-wallet.js";
import type { SessionContext } from "./context.js";
import {
  EMPTY_WALLETS,
  linksCantonEmbeddedAddress,
  shallowEqual,
  type WalletKey,
  type WalletOwner,
} from "./helpers.js";
import type {
  CantonPrivyHookState,
  CantonPrivySessionPartyChoice,
  CantonPrivySessionPhase,
  CantonPrivySessionSnapshot,
  CantonPrivyWalletStep,
  ResolvedHookState,
} from "./types.js";
import { createWallet } from "./wallet-create.js";

export function authenticated<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  return (
    session.hook !== null && session.hook.ready && session.hook.authenticated
  );
}

export function selectedWallet<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): TWallet | null {
  if (!session.hook || session.selectedAddress === null) return null;
  const listed = session.hook.wallets.find(
    (w) => w.address === session.selectedAddress,
  );
  if (listed) {
    session.heldWallet = listed;
    return listed;
  }
  return holdingSelection(session) ? session.heldWallet : null;
}

/**
 * Privy's list is not definitive (still loading, or momentarily empty) and the selected wallet was listed before:
 * the selection, and so its party and provider, holds until a list that really leaves the wallet out. Logout and
 * another user clear the selection, so it never holds over to the next user.
 */
export function holdingSelection<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  return (
    session.hook !== null &&
    session.selectedAddress !== null &&
    session.heldWallet !== null &&
    session.heldWallet.address === session.selectedAddress &&
    (!session.hook.walletsReady || session.hook.wallets.length === 0) &&
    // A wallet the app's backend says is not the user's own (an organization's) is never held.
    !session.hook.excluded.has(session.selectedAddress) &&
    // Another login's wallet, selected by hand, is not held over a list that may be the current user's.
    !excludedWallet(session, session.selectedAddress)
  );
}

/** The current login as a wallet owner: its `id`, or its own sentinel while it has none. */
export function currentOwner<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): WalletOwner {
  return session.seenUserId ?? session.idLessLogin;
}

/**
 * Whether this embedded wallet belongs to another login: recorded for an owner other than the current login (another
 * `id`, or an earlier id-less login), and not linked by the current user's `linkedAccounts`. A wallet with no record
 * (so every wallet of the page's first login) is never excluded; a returning user with the same `id` matches its own
 * records. The rule is id-based: while Privy's first states after a logout still carry the old user object, or carry
 * no `id`, it cannot tell the users apart, and a wallet recorded for the wrong user then stays excluded for the other until `linkedAccounts` links it. Privy itself still refuses a real second wallet.
 */
export function excludedWallet<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
): boolean {
  const owner = session.walletOwners.get(address);
  if (owner === undefined || owner === currentOwner(session)) return false;
  return !linksCantonEmbeddedAddress(session.hook?.user, address);
}

/**
 * Records an embedded wallet for the current login when it is this login's own (not excluded: unrecorded, already
 * this login's, or linked by its `linkedAccounts`). An existing owner is replaced only when `linkedAccounts` links the
 * address, which is authoritative.
 */
export function recordOwnWallet<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  address: string,
): void {
  if (excludedWallet(session, address)) return;
  const owner = currentOwner(session);
  const recorded = session.walletOwners.get(address);
  if (recorded === owner) return;
  if (
    recorded === undefined ||
    linksCantonEmbeddedAddress(session.hook?.user, address)
  ) {
    session.walletOwners.set(address, owner);
  }
}

/**
 * The hook state with its list resolved: `wallets` defaults to the user's linked `canton` embedded wallets (the same
 * array while its wallets are the same objects, so an unchanged list never republishes), `walletsReady` to `ready`.
 * `excludedWalletAddresses` are dropped from the list (the default one and the app's) and from `user`'s linked
 * accounts, so every rule that reads either (selection, the owner records, the create guards) sees only the user's own.
 */
export function resolveHookState<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  state: CantonPrivyHookState<TWallet>,
): ResolvedHookState<TWallet> {
  const excluded = excludedAddressSet(state.excludedWalletAddresses);
  const user = personalUser(session, state.user, excluded);
  let wallets = state.wallets;
  if (wallets !== undefined && excluded.size > 0) {
    const kept = wallets.filter((wallet) => !excluded.has(wallet.address));
    if (kept.length !== wallets.length) {
      // The same array while its wallets are the same objects, as for the default list: an identical update with an
      // excluded wallet in the app's list never republishes.
      wallets = sameWallets(session.filteredWallets, kept)
        ? session.filteredWallets
        : Object.freeze(kept);
      session.filteredWallets = wallets;
    }
  }
  if (wallets === undefined) {
    const derived = linkedCantonWallets(user) as readonly TWallet[];
    wallets = sameWallets(session.derivedWallets, derived)
      ? session.derivedWallets
      : Object.freeze([...derived]);
    session.derivedWallets = wallets;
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
    user,
    wallets,
    walletsReady: state.walletsReady ?? state.ready,
    excluded,
  };
}

/** Whether two lists hold the same wallet objects in the same order. */
function sameWallets<TWallet>(
  previous: readonly TWallet[],
  next: readonly TWallet[],
): boolean {
  return (
    previous.length === next.length &&
    next.every((wallet, index) => wallet === previous[index])
  );
}

/** `user` without its excluded linked wallets: the same object while the user and the excluded list are unchanged. */
function personalUser<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  user: PrivyUserLike | null,
  excluded: ReadonlySet<string>,
): PrivyUserLike | null {
  if (excluded.size === 0) {
    session.personalUserMemo = null;
    return user;
  }
  const key = [...excluded].sort().join("\n");
  const memo = session.personalUserMemo;
  if (memo && memo.user === user && memo.key === key) return memo.value;
  const value = personalUserOf(user, excluded);
  session.personalUserMemo = { user, key, value };
  return value;
}

/**
 * The wallet's key and fingerprint, or null when it cannot sign: not a Privy `canton` embedded wallet, no public key,
 * or an address that is not exactly the key's fingerprint.
 */
export function keyOf<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  wallet: TWallet | null,
): WalletKey | null {
  // Eligibility is checked on every call, before the memo: the memo is keyed by address and key only, so a wallet
  // whose chain type or client changed must not get its earlier key back.
  if (!wallet || !isCantonEmbeddedWallet(wallet)) return null;
  const address = wallet.address;
  const publicKey: unknown = wallet.publicKey;
  if (
    session.keyMemo.address === address &&
    session.keyMemo.publicKey === publicKey
  ) {
    return session.keyMemo.value;
  }
  const value = walletKey(session, wallet);
  session.keyMemo = { address, publicKey, value };
  return value;
}

/** {@link keyOf} without the memo, for checking several wallets at once. */
export function walletKey<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  wallet: TWallet,
): WalletKey | null {
  if (!isCantonEmbeddedWallet(wallet)) return null;
  try {
    const publicKeyDer = privyCantonWalletPublicKeyDer(wallet);
    return {
      publicKeyDer,
      fingerprint: cantonPublicKeyFingerprint(publicKeyDer),
    };
  } catch {
    return null;
  }
}

export function currentFingerprint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): string | null {
  return keyOf(session, selectedWallet(session))?.fingerprint ?? null;
}

export function choices<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): readonly CantonPrivySessionPartyChoice[] | null {
  const fingerprint = currentFingerprint(session);
  const policy = session.context?.partyPolicy;
  if (
    session.choicesMemo &&
    session.choicesMemo.discovery === session.discovery &&
    session.choicesMemo.fingerprint === fingerprint &&
    session.choicesMemo.partyId === session.partyId &&
    session.choicesMemo.policy === policy &&
    session.choicesMemo.missing === session.missingPartyIds
  ) {
    return session.choicesMemo.value;
  }
  const value =
    session.discovery === null || fingerprint === null
      ? null
      : Object.freeze(
          cantonPrivyPartyChoices({
            parties: session.discovery.parties,
            publicKeyFingerprint: fingerprint,
            currentPartyId: session.partyId,
            ...(policy ? { partyPolicy: policy } : {}),
          }).map((choice) =>
            Object.freeze({
              ...choice,
              // Only a row the list left out can be missing: a listed party exists.
              missing:
                !choice.listed && session.missingPartyIds.has(choice.partyId),
            }),
          ),
        );
  session.choicesMemo = {
    discovery: session.discovery,
    fingerprint,
    partyId: session.partyId,
    policy,
    missing: session.missingPartyIds,
    value,
  };
  return value;
}

export function latchHeld<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  try {
    return session.latch.getSnapshot?.().holder != null;
  } catch {
    return false;
  }
}

export function walletStep<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): CantonPrivyWalletStep {
  if (!session.hook || !session.hook.walletsReady) return "loading";
  if (session.hook.wallets.length > 0) return "select";
  // A wallet just created and not listed yet: waiting for Privy, never another create.
  return createHeld(session) ? "unlisted" : "create";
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
export function createHeld<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  return (
    !session.hook?.walletsReady ||
    embeddedListed(session) ||
    embeddedSelected(session) ||
    session.createdWallet !== null ||
    session.createInFlight ||
    linksCantonWallet(session.hook?.user)
  );
}

/**
 * Whether Privy's current list has an embedded wallet: the user already has one, so a create would make a second
 * key, even when `linkedAccounts` is absent or stale. Another login's wallets (`excludedWallet`) do not count:
 * a list still lagging after a logout or switch never blocks the new user's create for good (Privy itself refuses a
 * real second wallet, answered `wallet-exists`).
 */
export function embeddedListed<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  return (
    session.hook?.wallets.some(
      (wallet) =>
        isCantonEmbeddedWallet(wallet) &&
        !excludedWallet(session, wallet.address),
    ) ?? false
  );
}

/** Whether the selected wallet, listed or held, is Privy's embedded wallet or one this session created. */
export function embeddedSelected<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  if (session.selectedAddress === null) return false;
  if (
    session.selectedAddress === session.createdWallet ||
    session.selectedAddress === session.pendingCreatedAddress
  )
    return true;
  return isCantonEmbeddedWallet(selectedWallet(session));
}

export function phase<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): CantonPrivySessionPhase {
  if (!authenticated(session)) return "login";
  if (selectedWallet(session) === null) return "wallet";
  if (session.context === null || session.discovery === null) {
    // A recovered party with the list still loading is not possible: recovery runs after the list.
    return "load";
  }
  if (session.partyId === null) return "choose-party";
  return session.provider === null ? "build-provider" : "ready";
}

export function buildSnapshot<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): CantonPrivySessionSnapshot<TWallet> {
  return {
    phase: phase(session),
    operation: session.operation,
    busy: session.operation !== null || latchHeld(session),
    walletStep: walletStep(session),
    wallets: session.hook?.wallets ?? EMPTY_WALLETS,
    wallet: selectedWallet(session),
    keyFingerprint: currentFingerprint(session),
    context: session.context,
    parties: choices(session),
    partiesComplete: session.discovery?.complete ?? false,
    suggestedHint: session.discovery?.suggestedHint ?? "",
    partyId: session.partyId,
    provider: session.provider,
    lastChoice: session.lastChoice,
    buildFailed: session.buildFailed,
    error: session.error ?? session.buildError,
  };
}

export function publish<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): void {
  const next = buildSnapshot(session);
  if (session.snapshot && shallowEqual(session.snapshot, next)) return;
  session.snapshot = Object.freeze(next);
  notifyListeners(session.listeners);
}
