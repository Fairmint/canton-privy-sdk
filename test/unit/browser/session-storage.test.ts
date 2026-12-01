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

  it("reads the storage when the wait for pending writes times out", async () => {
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
    // Two writes that never settle: the chain takes two write timeouts, longer than the read's wait.
    rememberHint(session, "wallet-b", "bob");
    rememberHint(session, "wallet-c", "carol");
    let answer: string | null | undefined;
    void rememberedHint(session, "wallet-a").then((hint) => {
      answer = hint;
    });
    await vi.advanceTimersByTimeAsync(1_999);
    expect(answer).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(answer).toBe("alice");
  });

  it("writes another session's hint after a write that never settles", async () => {
    vi.useFakeTimers();
    const data = new Map<string, string>([
      [KEY, JSON.stringify({ "wallet-x": "xavier" })],
    ]);
    let writes = 0;
    const storage: CantonPrivyStorageLike = {
      getItem: (key) => data.get(key) ?? null,
      setItem: (key, value) => {
        writes += 1;
        // The first write (session A's) never settles and never lands.
        if (writes === 1) return new Promise<void>(() => {});
        data.set(key, value);
      },
      removeItem: () => {},
    };
    const a = sessionOver(storage);
    const b = sessionOver(storage);
    rememberHint(a, "wallet-a", "alice");
    rememberHint(b, "wallet-b", "bob");
    await vi.advanceTimersByTimeAsync(1_999);
    expect(JSON.parse(data.get(KEY)!)).toEqual({ "wallet-x": "xavier" });
    await vi.advanceTimersByTimeAsync(1);
    expect(JSON.parse(data.get(KEY)!)).toEqual({
      "wallet-x": "xavier",
      "wallet-b": "bob",
    });
    // The chain was cleaned up: a read no longer waits on the hung write.
    let answer: string | null | undefined;
    void rememberedHint(a, "wallet-b").then((hint) => {
      answer = hint;
    });
    await vi.advanceTimersByTimeAsync(0);
    expect(answer).toBe("bob");
  });

  it("keeps the stored hints when the read before a write takes too long", async () => {
    vi.useFakeTimers();
    const data = new Map<string, string>([
      [KEY, JSON.stringify({ "wallet-a": "alice" })],
    ]);
    let reads = 0;
    const storage: CantonPrivyStorageLike = {
      getItem: (key) => {
        reads += 1;
        // The write's read never answers; later reads do.
        if (reads === 1) return new Promise<string | null>(() => {});
        return data.get(key) ?? null;
      },
      setItem: (key, value) => {
        data.set(key, value);
      },
      removeItem: () => {},
    };
    const session = sessionOver(storage);
    rememberHint(session, "wallet-b", "bob");
    await vi.advanceTimersByTimeAsync(2_000);
    expect(JSON.parse(data.get(KEY)!)).toEqual({ "wallet-a": "alice" });
    let answer: string | null | undefined;
    void rememberedHint(session, "wallet-a").then((hint) => {
      answer = hint;
    });
    await vi.advanceTimersByTimeAsync(0);
    expect(answer).toBe("alice");
  });

  it("keeps the stored hints when the read before a write fails", async () => {
    const data = new Map<string, string>([
      [KEY, JSON.stringify({ "wallet-a": "alice" })],
    ]);
    let reads = 0;
    const storage: CantonPrivyStorageLike = {
      getItem: (key) => {
        reads += 1;
        if (reads === 1) throw new Error("storage unavailable");
        if (reads === 2)
          return Promise.reject(new Error("storage unavailable"));
        return data.get(key) ?? null;
      },
      setItem: (key, value) => {
        data.set(key, value);
      },
      removeItem: () => {},
    };
    const session = sessionOver(storage);
    rememberHint(session, "wallet-b", "bob");
    rememberHint(session, "wallet-c", "carol");
    rememberHint(session, "wallet-d", "dave");
    await expect(rememberedHint(session, "wallet-d")).resolves.toBe("dave");
    expect(JSON.parse(data.get(KEY)!)).toEqual({
      "wallet-a": "alice",
      "wallet-d": "dave",
    });
  });

  it("writes a first hint when the key holds nothing", async () => {
    const storage = asyncStorage();
    const session = sessionOver(storage);
    rememberHint(session, "wallet-a", "alice");
    await expect(rememberedHint(session, "wallet-a")).resolves.toBe("alice");
    expect(JSON.parse(storage.data.get(KEY)!)).toEqual({ "wallet-a": "alice" });
  });

  it("keeps every session's hint when sessions interleave over a synchronous storage", async () => {
    const data = new Map<string, string>();
    const storage: CantonPrivyStorageLike = {
      getItem: (key) => data.get(key) ?? null,
      setItem: (key, value) => {
        data.set(key, value);
      },
      removeItem: (key) => {
        data.delete(key);
      },
    };
    const a = sessionOver(storage);
    const b = sessionOver(storage);
    rememberHint(a, "wallet-a", "alice");
    const readByB = rememberedHint(b, "wallet-a");
    rememberHint(b, "wallet-b", "bob");
    rememberHint(a, "wallet-a", "alice-2");
    const readByA = rememberedHint(a, "wallet-b");
    rememberHint(b, "wallet-c", "carol");
    await expect(readByB).resolves.toBe("alice");
    await expect(readByA).resolves.toBe("bob");
    await expect(rememberedHint(b, "wallet-a")).resolves.toBe("alice-2");
    expect(JSON.parse(data.get(KEY)!)).toEqual({
      "wallet-a": "alice-2",
      "wallet-b": "bob",
      "wallet-c": "carol",
    });
  });
});
