/**
 * The structural seams with `@fairmint/canton-node-sdk/wallets` (wave-2 contract, section 3) and with
 * `@privy-io/react-auth/extended-chains`: privy-sdk depends on neither, so these are verbatim local copies of their
 * shapes. `asWalletOption()` must stay assignable to node-sdk's `LiveWalletOption`, node-sdk's `WriteLatch` to
 * `CantonPrivyWriteLatch`, and Privy's hooks and linked wallet to the session's hook state and the user-signed wallet.
 */
import { describe, expect, it } from "vitest";

import {
  createCantonPrivySession,
  privyCantonEmbeddedWallets,
  type CantonPrivyHookState,
  type CantonPrivyUserSignedWallet,
  type CantonPrivyWriteLatch,
  type PrivyCantonBrowserWallet,
  type StorageLike,
} from "../../src/browser.js";

// --- Privy copies (@privy-io/react-auth 3.52.1 dist/dts/extended-chains.d.ts, types-*.d.ts; @privy-io/api-types) ---

/** api-types 0.25.0, which react-auth 3.52.1 pins: `canton` is not listed yet. */
type CurveSigningChainType025 =
  | "cosmos"
  | "stellar"
  | "sui"
  | "aptos"
  | "movement"
  | "tron"
  | "bitcoin-segwit"
  | "bitcoin-taproot"
  | "pearl"
  | "near"
  | "ton"
  | "starknet"
  | "xrpl";
/** api-types 0.27.0 adds `canton`. */
type CurveSigningChainType027 = CurveSigningChainType025 | "canton";
interface SignRawHashInput<TChain> {
  address: string;
  chainType: TChain;
  hash: `0x${string}`;
}
interface SignRawHashOutput {
  signature: `0x${string}`;
}
type SignRawHash<TChain> = (
  input: SignRawHashInput<TChain>,
) => Promise<SignRawHashOutput>;
interface CreateWalletInput<TChain> {
  chainType: TChain | "spark";
}
type CreateWallet<TChain> = (
  input: CreateWalletInput<TChain>,
) => Promise<{ user: unknown; wallet: { address: string } }>;
/** Privy's `WalletWithMetadata` (the fields the SDK reads, as Privy types them). */
interface PrivyWalletWithMetadata {
  type: "wallet";
  address: string;
  chainType: string;
  walletClientType?: string;
  publicKey?: string;
  imported: boolean;
  delegated: boolean;
}

// --- node-sdk copies (src/wallets/cip103.ts, options.ts, latch.ts) ---

type DaNetwork = "devnet" | "mainnet";
type Cip103Request =
  | { method: "connect" }
  | { method: "disconnect" }
  | { method: "isConnected" }
  | { method: "getPrimaryAccount" }
  | { method: "ledgerApi"; params: unknown }
  | { method: "prepareExecuteAndWait"; params: unknown }
  | { method: "signMessage"; params: unknown };
type Cip103EventListener = (...args: unknown[]) => void;
interface Cip103Provider {
  request(
    args: Cip103Request,
    options?: { readonly signal?: AbortSignal | undefined },
  ): Promise<unknown>;
  on(event: string, listener: Cip103EventListener): unknown;
  removeListener(event: string, listener: Cip103EventListener): unknown;
}
type WalletAvailability =
  | { readonly available: true }
  | { readonly available: false; readonly reason: "unsupported-network" }
  | {
      readonly available: false;
      readonly reason: "reload-required";
      readonly setUpFor: DaNetwork;
    }
  | { readonly available: false; readonly reason: "not-configured" };
interface WalletOptionInfo {
  readonly key: string;
  readonly kind: string;
  readonly name: string;
  readonly icon?: string;
}
interface LiveWalletOption extends WalletOptionInfo {
  readonly mode: "live";
  availability(network: DaNetwork): WalletAvailability;
  readonly live: {
    subscribe(listener: () => void): () => void;
    getProvider(): Cip103Provider | null;
    getRetainKey(): string | null;
    restore(): void;
  };
}
interface WriteLatchHolder {
  readonly id: number;
  readonly label: string;
}
interface WriteRunContext {
  readonly signal: AbortSignal;
  isCurrent(): boolean;
  markSubmitted(): void;
}
type WriteRunOutcome<T> =
  | { readonly status: "done"; readonly value: T }
  | { readonly status: "failed"; readonly error: unknown }
  | {
      readonly status: "refused";
      readonly reason: "busy";
      readonly holder: WriteLatchHolder;
    }
  | { readonly status: "refused"; readonly reason: "disposed" }
  | { readonly status: "dropped" }
  | { readonly status: "unknown-outcome"; readonly error?: unknown };
interface WriteLatch {
  subscribe(listener: () => void): () => void;
  getSnapshot(): {
    readonly holder: WriteLatchHolder | null;
    readonly epoch: number;
  };
  run<T>(
    label: string,
    fn: (context: WriteRunContext) => Promise<T>,
  ): Promise<WriteRunOutcome<T>>;
  bump(): void;
  dispose(): void;
}
type NodeStorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

describe("the node-sdk seam", () => {
  it("asWalletOption() is a node-sdk live wallet option", () => {
    const session = createCantonPrivySession<PrivyCantonBrowserWallet>({
      backend: () => ({ call: async () => ({}) as never }),
      loadContext: async () => ({ audience: "a", networkId: "canton:devnet" }),
      confirm: async () => false,
      storage: null,
    });
    const option: LiveWalletOption = session.asWalletOption();
    expect(option).toMatchObject({ mode: "live", key: "privy", kind: "privy" });
    expect(option.availability("devnet")).toEqual({ available: true });
    expect(option.live.getProvider()).toBeNull();
    expect(option.live.getRetainKey()).toBeNull();
    session.dispose();
  });

  it("node-sdk's latch and storage satisfy privy-sdk's", () => {
    const accept = (latch: CantonPrivyWriteLatch, storage: StorageLike) => [
      latch,
      storage,
    ];
    const latch = null as unknown as WriteLatch;
    const storage = null as unknown as NodeStorageLike;
    const reverse: NodeStorageLike = null as unknown as StorageLike;
    expect(accept(latch, storage)).toHaveLength(2);
    expect(reverse).toBeNull();
  });

  it("Privy's extended-chains hooks and linked wallet fit the session and the user-signed wallet", () => {
    const linked = null as unknown as PrivyWalletWithMetadata;
    for (const signRawHash of [
      null as unknown as SignRawHash<CurveSigningChainType025>,
      null as unknown as SignRawHash<CurveSigningChainType027>,
    ]) {
      const wallet: CantonPrivyUserSignedWallet<PrivyWalletWithMetadata> = {
        kind: "user-signed",
        privyWallet: linked,
        signRawHash,
        appConfirm: async () => true,
      };
      expect(wallet.kind).toBe("user-signed");
    }
    const state: CantonPrivyHookState = {
      ready: true,
      authenticated: true,
      user: { id: "did:privy:1", linkedAccounts: [linked] },
      signRawHash: null as unknown as SignRawHash<CurveSigningChainType025>,
      createWallet: null as unknown as CreateWallet<CurveSigningChainType025>,
    };
    const withList: CantonPrivyHookState<PrivyWalletWithMetadata> = {
      ...state,
      wallets: [linked],
      walletsReady: true,
      createWallet: null as unknown as CreateWallet<CurveSigningChainType027>,
    };
    expect(withList.wallets).toHaveLength(1);
    expect(privyCantonEmbeddedWallets(state.user)).toEqual([]);
  });
});
