import { useEffect, useMemo, useRef, useState } from "react";

import { usePrivy, type User } from "@privy-io/react-auth";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import {
  isCantonPrivyError,
  privyCantonWalletPublicKeyDer,
} from "@fairmint/canton-privy-sdk";
import {
  userWallet,
  type CantonPrivyUserWallet,
  type PrivyCantonSignRawHashInput,
} from "@fairmint/canton-privy-sdk/browser";

import { describeError } from "./errors";
import type { PagePrivyWallet, PrivyWalletOptions } from "./privyWallet";
import { useAppConfirm } from "./useAppConfirm";

/**
 * Privy's two `canton` calls. Their published types predate `canton` as a chain type, so they are typed here with a
 * string chain type, as the SDK types them (method syntax keeps Privy's own functions assignable).
 */
interface PrivyCantonCalls {
  createWallet(input: { readonly chainType: string }): Promise<unknown>;
  signRawHash(input: PrivyCantonSignRawHashInput): Promise<unknown>;
}

/**
 * The user's real Privy `canton` embedded wallet: Privy's login modal, the wallet created on first sign-in
 * (`useCreateWallet`), and `useSignRawHash` for every signature. The SDK's `userWallet` reads the wallet from
 * `usePrivy().user` and pairs it with the app's dialog, the only consent: Privy raw-signs a `canton` hash with no UI of
 * its own. Call it under Privy's `PrivyProvider`. It replaces only `useSimulatedPrivyWallet`: the page, the backend and
 * the ledger behind it are the same.
 */
export function useLivePrivyWallet(
  options: PrivyWalletOptions,
): PagePrivyWallet {
  const { ready, authenticated, user, login, logout } = usePrivy();
  const { createWallet } = useCreateWallet();
  const { signRawHash } = useSignRawHash();
  // The latest Privy calls, read when used: Privy may hand out new functions on any render.
  const privy = useRef<PrivyCantonCalls>({ createWallet, signRawHash });
  privy.current = { createWallet, signRawHash };
  const { confirm, cancelPending, ...dialog } = useAppConfirm();
  const onSilentSignRef = useRef(options.onSilentSign);
  onSilentSignRef.current = options.onSilentSign;
  // A failed creation, for the user it was for: never shown to another user who signs in later.
  const [createError, setCreateError] = useState<{
    readonly userId: string;
    readonly message: string;
  } | null>(null);
  // The Privy users whose canton wallet creation was sent and has not failed, kept after it succeeds: Privy may settle
  // createWallet before `user.linkedAccounts` shows the new wallet, and a second call would make a second key and
  // party. Keyed by user, so a sign-out mid-creation never blocks another user's.
  const createdFor = useRef(new Set<string>());
  const userId = authenticated ? (user?.id ?? null) : null;

  // The user's canton wallet, as the SDK reads it from the Privy user. None yet is not an error: it is created below.
  // Rebuilt only when the user's canton wallets change, not for each new `user` object Privy hands out (a token
  // refresh), which would rebuild the provider.
  const userRef = useRef(user);
  userRef.current = user;
  const walletsKey = cantonWalletsKey(user);
  const found = useMemo((): {
    readonly wallet: CantonPrivyUserWallet | null;
    readonly publicKeyDer: string | null;
    readonly problem: string | null;
  } => {
    const none = { wallet: null, publicKeyDer: null, problem: null };
    const current = userRef.current;
    if (!authenticated || !current) return none;
    try {
      const wallet = userWallet({
        user: current,
        confirm,
        async signRawHash(input) {
          const signature = await privy.current.signRawHash(input);
          onSilentSignRef.current?.();
          return signature;
        },
      });
      // Checks that Privy's address is its key's fingerprint.
      const publicKeyDer = privyCantonWalletPublicKeyDer(wallet.privyWallet);
      return { wallet, publicKeyDer, problem: null };
    } catch (error) {
      if (isCantonPrivyError(error) && error.code === "NO_CANTON_WALLET") {
        return none;
      }
      return { ...none, problem: describeError(error) };
    }
  }, [authenticated, walletsKey, confirm]);

  // First sign-in: create the user's canton wallet, once per user. Any linked canton account counts as the wallet,
  // even before Privy fills in its address (then the page waits for it): a second createWallet would make a second
  // wallet, and so would a second createWallet after the first settled but before Privy's user shows the wallet. A
  // failure is shown to that user; signing in again retries it.
  const needsWallet =
    ready &&
    userId !== null &&
    found.wallet === null &&
    !linksCantonAccount(user);
  useEffect(() => {
    if (!needsWallet || found.problem || userId === null) return;
    if (createdFor.current.has(userId)) return;
    setCreateError(null);
    createWalletOnce(
      createdFor.current,
      userId,
      () => privy.current.createWallet({ chainType: "canton" }),
      (error) => setCreateError({ userId, message: describeError(error) }),
    );
  }, [needsWallet, found.problem, userId]);

  return {
    wallet: found.wallet,
    address: found.wallet?.privyWallet.address ?? null,
    publicKeyDer: found.publicKeyDer,
    status: !ready
      ? "Loading Privy…"
      : !authenticated
        ? "Sign in with Privy"
        : (found.problem ??
          (found.wallet === null && createError?.userId === userId
            ? createError.message
            : null) ??
          (found.wallet ? null : "Creating your Privy canton wallet…")),
    account: {
      ready,
      signedIn: authenticated,
      label: user?.email?.address ?? user?.id ?? null,
      login: () => login(),
      logout: async () => {
        cancelPending();
        await logout();
      },
    },
    ...dialog,
    cancelPending,
    // The Privy wallet outlives Reset all: only the simulated ledger is cleared.
    rotate: async () => cancelPending(),
  };
}

/**
 * Calls `create` for `userId` unless a creation for that user was already sent and has not failed. The user stays in
 * `created` after the call succeeds, until the page is reloaded; a failure removes it (so signing in again retries) and
 * is passed to `onError`.
 */
export function createWalletOnce(
  created: Set<string>,
  userId: string,
  create: () => Promise<unknown>,
  onError: (error: unknown) => void,
): void {
  if (created.has(userId)) return;
  created.add(userId);
  // The executor runs `create` now; a synchronous throw becomes a rejection.
  new Promise<unknown>((resolve) => resolve(create())).catch(
    (error: unknown) => {
      created.delete(userId);
      onError(error);
    },
  );
}

/**
 * Whether the user has a linked Privy `canton` embedded wallet, with or without its address yet (as the SDK's own
 * session reads it).
 */
function linksCantonAccount(user: User | null): boolean {
  return (user?.linkedAccounts ?? []).some(
    (account) =>
      account.type === "wallet" &&
      account.walletClientType === "privy" &&
      // Widened: Privy's published chain types predate `canton`.
      (account.chainType as string) === "canton",
  );
}

/** The user's Privy `canton` wallets (address and key), as one string that changes only when they do. */
function cantonWalletsKey(user: User | null): string {
  return (user?.linkedAccounts ?? [])
    .flatMap((account) =>
      // Widened: Privy's published chain types predate `canton`.
      account.type === "wallet" && (account.chainType as string) === "canton"
        ? [`${account.address}:${account.publicKey ?? ""}`]
        : [],
    )
    .join(",");
}
