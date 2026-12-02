/** The session's remembered hint: one storage entry per wallet, late writes, and bounded reads. */
import { afterEach, describe, expect, it, vi } from "vitest";

import type { CantonPrivyStorageLike } from "../../../src/browser.js";
import type { SessionContext } from "../../../src/browser/session/context.js";
import {
  rememberedHint,
  rememberHint,
} from "../../../src/browser/session/contexts.js";
import type { PrivyCantonBrowserWallet } from "../../../src/browser/user-wallet.js";

const KEY = "canton-privy.party-prefix";

/** The only fields the hint functions use: a session's storage, key and own remembered hints. */
function sessionOver(
  storage: CantonPrivyStorageLike,
): SessionContext<PrivyCantonBrowserWallet> {
  return {
    storage,
    storageKey: KEY,
    rememberedHints: new Map(),
    hintWrites: 0,
  } as unknown as SessionContext<PrivyCantonBrowserWallet>;
}

interface Deferred {
  readonly promise: Promise<void>;
  readonly resolve: () => void;
}

function deferred(): Deferred {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

/**
 * An asynchronous storage whose writes land only when the test releases them (in any order), each write landing its
 * own value when released.
 */
function gatedStorage(
  initial: Record<string, string> = {},
): CantonPrivyStorageLike & {
  readonly data: Map<string, string>;
  readonly writes: { key: string; value: string; release: () => void }[];
} {
  const data = new Map(Object.entries(initial));
  const writes: { key: string; value: string; release: () => void }[] = [];
  return {
    data,
    writes,
    getItem: async (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      const gate = deferred();
      writes.push({ key, value, release: gate.resolve });
      return gate.promise.then(() => {
        data.set(key, value);
      });
    },
    removeItem: async (key) => {
      data.delete(key);
    },
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the remembered hint", () => {
  it("stores each wallet's hint in its own entry, as a plain string", async () => {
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
    rememberHint(b, "wallet-b", "bob");
    expect(Object.fromEntries(data)).toEqual({
      [`${KEY}:wallet-a`]: "alice",
      [`${KEY}:wallet-b`]: "bob",
    });
    // Another session (a later visit) reads each wallet's entry.
    const later = sessionOver(storage);
    await expect(rememberedHint(later, "wallet-a")).resolves.toBe("alice");
    await expect(rememberedHint(later, "wallet-b")).resolves.toBe("bob");
    await expect(rememberedHint(later, "wallet-c")).resolves.toBeNull();
  });

  it("keeps wallet B's hint when a slow write for wallet A lands after it", async () => {
    const storage = gatedStorage();
    const a = sessionOver(storage);
    const b = sessionOver(storage);
    rememberHint(a, "wallet-a", "alice");
    rememberHint(b, "wallet-b", "bob");
    const [writeA, writeB] = storage.writes;
    writeB!.release();
    await vi.waitFor(() => {
      expect(storage.data.get(`${KEY}:wallet-b`)).toBe("bob");
    });
    writeA!.release();
    await vi.waitFor(() => {
      expect(storage.data.get(`${KEY}:wallet-a`)).toBe("alice");
    });
    expect(storage.data.get(`${KEY}:wallet-b`)).toBe("bob");
    // Each write touched only its own wallet's entry; nothing else was written.
    expect(storage.writes.map((write) => write.key)).toEqual([
      `${KEY}:wallet-a`,
      `${KEY}:wallet-b`,
    ]);
    await expect(
      rememberedHint(sessionOver(storage), "wallet-b"),
    ).resolves.toBe("bob");
  });

  it("ends on the session's newest hint when its earlier write for the same wallet lands last", async () => {
    const storage = gatedStorage();
    const session = sessionOver(storage);
    rememberHint(session, "wallet-a", "alice");
    rememberHint(session, "wallet-a", "alice-2");
    const [first, second] = storage.writes;
    second!.release();
    await vi.waitFor(() => {
      expect(storage.data.get(`${KEY}:wallet-a`)).toBe("alice-2");
    });
    // The earlier write lands late and replaces the newer hint ...
    first!.release();
    await vi.waitFor(() => {
      expect(storage.writes).toHaveLength(3);
    });
    expect(storage.data.get(`${KEY}:wallet-a`)).toBe("alice");
    // ... so the session writes its newest hint again.
    expect(storage.writes[2]!.value).toBe("alice-2");
    storage.writes[2]!.release();
    await vi.waitFor(() => {
      expect(storage.data.get(`${KEY}:wallet-a`)).toBe("alice-2");
    });
    // Nothing more is written once the newest has landed.
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(storage.writes).toHaveLength(3);
    // This session reads back its own newest hint at once; a later visit reads it from the storage.
    await expect(rememberedHint(session, "wallet-a")).resolves.toBe("alice-2");
    await expect(
      rememberedHint(sessionOver(storage), "wallet-a"),
    ).resolves.toBe("alice-2");
  });

  it("writes nothing again for synchronous writes, which land in call order", () => {
    const data = new Map<string, string>();
    const setItem = vi.fn((key: string, value: string) => {
      data.set(key, value);
    });
    const session = sessionOver({
      getItem: (key) => data.get(key) ?? null,
      setItem,
      removeItem: () => {},
    });
    rememberHint(session, "wallet-a", "alice");
    rememberHint(session, "wallet-a", "alice-2");
    expect(setItem).toHaveBeenCalledTimes(2);
    expect(data.get(`${KEY}:wallet-a`)).toBe("alice-2");
  });

  it("blocks nothing when a write never settles", async () => {
    vi.useFakeTimers();
    const data = new Map<string, string>([[`${KEY}:wallet-a`, "alice"]]);
    let writes = 0;
    const storage: CantonPrivyStorageLike = {
      getItem: (key) => data.get(key) ?? null,
      setItem: (key, value) => {
        writes += 1;
        // The first write never settles and never lands.
        if (writes === 1) return new Promise<void>(() => {});
        data.set(key, value);
      },
      removeItem: () => {},
    };
    const a = sessionOver(storage);
    const b = sessionOver(storage);
    rememberHint(a, "wallet-x", "xavier");
    // Another session's write lands at once, and reads answer at once.
    rememberHint(b, "wallet-b", "bob");
    expect(data.get(`${KEY}:wallet-b`)).toBe("bob");
    let answer: string | null | undefined;
    void rememberedHint(sessionOver(storage), "wallet-a").then((hint) => {
      answer = hint;
    });
    await vi.advanceTimersByTimeAsync(0);
    expect(answer).toBe("alice");
    // The writing session itself goes on with its own hint.
    await expect(rememberedHint(a, "wallet-x")).resolves.toBe("xavier");
  });

  it("goes on without a hint when a read never answers", async () => {
    vi.useFakeTimers();
    const storage: CantonPrivyStorageLike = {
      getItem: () => new Promise<string | null>(() => {}),
      setItem: () => {},
      removeItem: () => {},
    };
    let answer: string | null | undefined;
    void rememberedHint(sessionOver(storage), "wallet-a").then((hint) => {
      answer = hint;
    });
    await vi.advanceTimersByTimeAsync(1_999);
    expect(answer).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(answer).toBeNull();
  });

  it("loses nothing when reads fail", async () => {
    const data = new Map<string, string>([
      [`${KEY}:wallet-a`, "alice"],
      [`${KEY}:wallet-b`, "bob"],
    ]);
    let failing = true;
    const removeItem = vi.fn();
    const storage: CantonPrivyStorageLike = {
      getItem: (key) => {
        if (failing) {
          return key.endsWith("wallet-a")
            ? Promise.reject(new Error("storage unavailable"))
            : (() => {
                throw new Error("storage unavailable");
              })();
        }
        return data.get(key) ?? null;
      },
      setItem: (key, value) => {
        data.set(key, value);
      },
      removeItem,
    };
    const session = sessionOver(storage);
    await expect(rememberedHint(session, "wallet-a")).resolves.toBeNull();
    await expect(rememberedHint(session, "wallet-b")).resolves.toBeNull();
    rememberHint(session, "wallet-c", "carol");
    expect(removeItem).not.toHaveBeenCalled();
    failing = false;
    const later = sessionOver(storage);
    await expect(rememberedHint(later, "wallet-a")).resolves.toBe("alice");
    await expect(rememberedHint(later, "wallet-b")).resolves.toBe("bob");
    await expect(rememberedHint(later, "wallet-c")).resolves.toBe("carol");
  });

  it("ignores a storage whose write throws or rejects", async () => {
    const storage: CantonPrivyStorageLike = {
      getItem: () => null,
      setItem: (key) => {
        if (key.endsWith("wallet-a")) throw new Error("quota");
        return Promise.reject(new Error("quota"));
      },
      removeItem: () => {},
    };
    const session = sessionOver(storage);
    rememberHint(session, "wallet-a", "alice");
    rememberHint(session, "wallet-b", "bob");
    await expect(rememberedHint(session, "wallet-b")).resolves.toBe("bob");
  });
});
