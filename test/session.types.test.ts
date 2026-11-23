/**
 * The structural seam with `@fairmint/canton-node-sdk/wallets` (wave-2 contract, section 3): privy-sdk does not
 * depend on node-sdk, so these are verbatim local copies of node-sdk's shapes. `asWalletOption()` must stay assignable
 * to node-sdk's `LiveWalletOption`, and node-sdk's `WriteLatch` to `CantonPrivyWriteLatch`.
 */
import { describe, expect, it } from "vitest";

import {
  createCantonPrivySession,
  type CantonPrivyWriteLatch,
  type PrivySolanaBrowserWallet,
  type StorageLike,
} from "../src/browser.js";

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
    const session = createCantonPrivySession<PrivySolanaBrowserWallet>({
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
});
