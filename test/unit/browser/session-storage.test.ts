/** The session's remembered hint: the read-merge-write of the shared map across sessions, and bounded waits. */
import { afterEach, describe, expect, it, vi } from "vitest";

import type { CantonPrivyStorageLike } from "../../../src/browser.js";
import type { SessionContext } from "../../../src/browser/session/context.js";
import {
  rememberedHint,
  rememberHint,
} from "../../../src/browser/session/contexts.js";
import type { PrivyCantonBrowserWallet } from "../../../src/browser/user-wallet.js";

const KEY = "canton-privy.party-prefix";

/** The only fields the hint functions read: a session's storage and key. */
function sessionOver(
  storage: CantonPrivyStorageLike,
): SessionContext<PrivyCantonBrowserWallet> {
  return {
    storage,
    storageKey: KEY,
    // Ignored now; kept so the test runs against the per-session write queue it replaced and fails there.
    storageWrites: Promise.resolve(),
  } as unknown as SessionContext<PrivyCantonBrowserWallet>;
}

/** An asynchronous storage whose reads and writes each yield to the event loop before answering. */
function asyncStorage(): CantonPrivyStorageLike & {
  readonly data: Map<string, string>;
} {
  const data = new Map<string, string>();
  const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
  return {
    data,
    getItem: async (key) => {
      await tick();
      return data.get(key) ?? null;
    },
    setItem: async (key, value) => {
      await tick();
      data.set(key, value);
    },
    removeItem: async (key) => {
      await tick();
      data.delete(key);
    },
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the remembered hint", () => {
  it("keeps every session's hint when sessions sharing a storage and key write at once", async () => {
    const storage = asyncStorage();
    const a = sessionOver(storage);
    const b = sessionOver(storage);
    rememberHint(a, "wallet-a", "alice");
    rememberHint(b, "wallet-b", "bob");
    rememberHint(a, "wallet-c", "carol");
    // A read from either session waits for every pending write to this storage and key.
    await expect(rememberedHint(b, "wallet-a")).resolves.toBe("alice");
    await expect(rememberedHint(a, "wallet-b")).resolves.toBe("bob");
    expect(JSON.parse(storage.data.get(KEY)!)).toEqual({
      "wallet-a": "alice",
      "wallet-b": "bob",
      "wallet-c": "carol",
    });
  });

  it("goes on with no remembered hint when a pending write never settles", async () => {
    vi.useFakeTimers();
    const data = new Map<string, string>([
      [KEY, JSON.stringify({ "wallet-a": "alice" })],
    ]);
    const hanging: CantonPrivyStorageLike = {
      getItem: (key) => data.get(key) ?? null,
      setItem: () => new Promise<void>(() => {}),
      removeItem: () => {},
    };
    const session = sessionOver(hanging);
    rememberHint(session, "wallet-b", "bob");
    let answer: string | null | undefined;
    void rememberedHint(session, "wallet-a").then((hint) => {
      answer = hint;
    });
    await vi.advanceTimersByTimeAsync(1_999);
    expect(answer).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(answer).toBeNull();
  });
});
