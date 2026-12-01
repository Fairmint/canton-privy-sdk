/**
 * The one interface both SDK paths implement: what the playground's token-wallet panel needs, in demo types only.
 * There is no adapter layer: each path (`node-sdk/`, `wallet-sdk/`) calls its SDK directly, and those files are the
 * ones to compare.
 */
import type { OwnershipVerdict } from "../server/ownershipChallenges.js";

export type { OwnershipVerdict };

export type SdkId = "node-sdk" | "wallet-sdk";
export const SDK_IDS: readonly SdkId[] = ["node-sdk", "wallet-sdk"];
export const SDK_LABELS: Readonly<Record<SdkId, string>> = {
  "node-sdk": "canton-node-sdk",
  "wallet-sdk": "DA wallet-sdk",
};

export interface TokenWalletSnapshot {
  /** The unlocked DEMO amount, as the ledger prints Decimals. */
  readonly unlocked: string;
  readonly holdings: number;
  readonly mintOffers: readonly {
    readonly contractId: string;
    readonly amount: string;
  }[];
  readonly incoming: readonly {
    readonly contractId: string;
    readonly sender: string;
    readonly amount: string;
  }[];
  readonly outgoing: readonly {
    readonly contractId: string;
    readonly receiver: string;
    readonly amount: string;
    /** The sender's reason, or null without one. */
    readonly memo: string | null;
  }[];
}

/** How a path's page reaches its app server: the global `fetch` on the local server, an in-page stand-in in the static build. */
export type AppFetch = (url: string, init: RequestInit) => Promise<Response>;

export interface DemoTokenWallet {
  load(): Promise<TokenWalletSnapshot>;
  acceptMintOffer(contractId: string): Promise<{ readonly updateId: string }>;
  sendTransfer(input: {
    readonly receiver: string;
    readonly amount: string;
    readonly memo: string;
  }): Promise<{ readonly updateId: string; readonly detail: string }>;
  withdrawTransfer(contractId: string): Promise<{ readonly updateId: string }>;
  acceptTransfer(contractId: string): Promise<{ readonly updateId: string }>;
  rejectTransfer(contractId: string): Promise<{ readonly updateId: string }>;
  proveOwnership(): Promise<OwnershipVerdict>;
}
