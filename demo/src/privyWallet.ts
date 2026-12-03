import type { CantonPrivyUserWallet } from "@fairmint/canton-privy-sdk/browser";

import type { AppConfirm } from "./useAppConfirm";

/**
 * The user's Privy `canton` wallet as the page uses it, live (`useLivePrivyWallet`) or simulated
 * (`useSimulatedPrivyWallet`). Everything after it (onboarding, the CIP-0103 provider, the token wallets, the backend) is
 * the same code in both modes.
 */
export interface PagePrivyWallet extends Omit<AppConfirm, "confirm"> {
  /** The `user` wallet the SDK's provider and onboarding take, once there is one. */
  readonly wallet: CantonPrivyUserWallet | null;
  readonly address: string | null;
  readonly publicKeyDer: string | null;
  /** What the page shows while there is no wallet (loading, signed out, a Privy failure), or null. */
  readonly status: string | null;
  /** Live Privy's sign-in, or null for the simulation, which has none. */
  readonly account: PrivyAccount | null;
  /** Reset all: a new simulated key, or (live) nothing but closing the open dialog: the Privy wallet stays. */
  readonly rotate: () => Promise<void>;
}

export interface PrivyAccount {
  /** Privy has loaded (`usePrivy().ready`): sign-in works only then. */
  readonly ready: boolean;
  readonly signedIn: boolean;
  /** The signed-in user's email (or Privy user ID). */
  readonly label: string | null;
  login(): void;
  logout(): Promise<void>;
}

export interface PrivyWalletOptions {
  /** Called after each Privy signature, so the page can show that nothing but its own dialog asked. */
  readonly onSilentSign?: () => void;
}

/** The hook that gives the page its wallet: `useLivePrivyWallet` or `useSimulatedPrivyWallet`. */
export type UsePrivyWallet = (options: PrivyWalletOptions) => PagePrivyWallet;
