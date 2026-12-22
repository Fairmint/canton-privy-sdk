/**
 * The session's structural seams, checked against local copies of the shapes they must accept: Privy's hooks and linked
 * wallet, a wallet library's write latch, web storage and React Native's `AsyncStorage`.
 */
import { describe, expect, it } from "vitest";

import {
  createCantonPrivySession,
  userWallet,
  type CantonPrivyHookState,
  type CantonPrivySessionLike,
  type CantonPrivyUserWallet,
  type CantonPrivyWriteLatch,
  type PrivyCantonBrowserWallet,
  type CantonPrivyStorageLike,
} from "../../src/browser.js";

// Copied from @privy-io/react-auth 3.52.1 (dist/dts/extended-chains.d.ts, types-*.d.ts) and @privy-io/api-types.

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
type WebStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;
/** `@react-native-async-storage/async-storage`'s methods the session uses. */
interface AsyncStorageStatic {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
}

describe("the session's seams", () => {
  it("a session is a CantonPrivySessionLike with a live provider", () => {
    const session = createCantonPrivySession<PrivyCantonBrowserWallet>({
      transport: () => ({ call: async () => ({}) as never }),
      loadContext: async () => ({ audience: "a", networkId: "canton:devnet" }),
      confirm: async () => false,
      storage: null,
    });
    const like: CantonPrivySessionLike = session;
    expect(like.live.getProvider()).toBeNull();
    expect(like.live.getRetainKey()).toBeNull();
    expect(typeof like.live.subscribe(() => {})).toBe("function");
    session.dispose();
  });

  it("a wallet library's latch, web storage and AsyncStorage satisfy the session's", () => {
    const accept = (
      latch: CantonPrivyWriteLatch,
      storage: CantonPrivyStorageLike,
    ) => [latch, storage];
    const latch = null as unknown as WriteLatch;
    expect(accept(latch, null as unknown as WebStorage)).toHaveLength(2);
    expect(accept(latch, null as unknown as AsyncStorageStatic)).toHaveLength(
      2,
    );
  });

  it("Privy's extended-chains hooks and linked wallet fit the session and the user wallet", () => {
    const linked = null as unknown as PrivyWalletWithMetadata;
    for (const signRawHash of [
      null as unknown as SignRawHash<CurveSigningChainType025>,
      null as unknown as SignRawHash<CurveSigningChainType027>,
    ]) {
      const wallet: CantonPrivyUserWallet<PrivyWalletWithMetadata> = {
        kind: "user",
        privyWallet: linked,
        signRawHash,
        appConfirm: async () => true,
      };
      expect(wallet.kind).toBe("user");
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
    expect(() =>
      userWallet({
        user: state.user,
        signRawHash: state.signRawHash,
        confirm: async () => true,
      }),
    ).toThrow(/no canton embedded wallet/u);
  });
});
