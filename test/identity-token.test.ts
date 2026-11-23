/** Privy's identity token reader (`createPrivyIdentityTokenReader`), ported from apiv2's `requireAuth`. */
import { describe, expect, it, vi } from "vitest";

import { createPrivyIdentityTokenReader } from "../src/browser.js";

describe("createPrivyIdentityTokenReader", () => {
  it("prefers the hook's cached token and never fetches then", async () => {
    const fetch = vi.fn(async () => "fetched");
    const read = createPrivyIdentityTokenReader({
      current: () => "cached",
      fetch,
      userId: () => "user-1",
    });
    await expect(read()).resolves.toBe("cached");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("shares one fetch among concurrent callers", async () => {
    let resolve!: (token: string | null) => void;
    const fetch = vi.fn(
      () =>
        new Promise<string | null>((res) => {
          resolve = res;
        }),
    );
    const read = createPrivyIdentityTokenReader({
      current: () => null,
      fetch,
      userId: () => "user-1",
    });
    const both = Promise.all([read(), read()]);
    resolve("token");
    await expect(both).resolves.toEqual(["token", "token"]);
    expect(fetch).toHaveBeenCalledTimes(1);
    // A later call fetches again (the hook state would normally hold it by now).
    const third = read();
    resolve("token-2");
    await expect(third).resolves.toBe("token-2");
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("does not ask again for a user it found none for, until the user changes", async () => {
    let user = "user-1";
    const fetch = vi
      .fn<() => Promise<string | null>>()
      .mockResolvedValueOnce(null)
      .mockRejectedValueOnce(new Error("429"))
      .mockResolvedValue("token");
    const read = createPrivyIdentityTokenReader({
      current: () => null,
      fetch,
      userId: () => user,
    });
    await expect(read()).resolves.toBeNull();
    await expect(read()).resolves.toBeNull();
    expect(fetch).toHaveBeenCalledTimes(1);
    user = "user-2";
    // A failed fetch counts as none.
    await expect(read()).resolves.toBeNull();
    await expect(read()).resolves.toBeNull();
    expect(fetch).toHaveBeenCalledTimes(2);
    user = "user-3";
    await expect(read()).resolves.toBe("token");
  });

  it("never answers one user's fetch to another, nor marks the new user missing", async () => {
    let user = "user-a";
    const answers: ((token: string | null) => void)[] = [];
    const fetch = vi.fn(
      () =>
        new Promise<string | null>((res) => {
          answers.push(res);
        }),
    );
    const read = createPrivyIdentityTokenReader({
      current: () => null,
      fetch,
      userId: () => user,
    });
    const forA = read();
    // The app switches to user B before A's fetch resolves: B gets a fetch of its own.
    user = "user-b";
    const forB = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    answers[0]!("token-a");
    answers[1]!("token-b");
    // A's answer is discarded (its user is gone); B gets B's token.
    await expect(forA).resolves.toBeNull();
    await expect(forB).resolves.toBe("token-b");

    // A's null result, arriving after the switch, does not mark B as missing.
    user = "user-c";
    const forC = read();
    user = "user-d";
    answers[2]!(null);
    await expect(forC).resolves.toBeNull();
    const forD = read();
    expect(fetch).toHaveBeenCalledTimes(4);
    answers[3]!("token-d");
    await expect(forD).resolves.toBe("token-d");
  });

  it("records no user as missing from a fetch that resolved after a switch (concurrent reads)", async () => {
    let user = "user-a";
    const answers: ((token: string | null) => void)[] = [];
    const fetch = vi.fn(
      () =>
        new Promise<string | null>((res) => {
          answers.push(res);
        }),
    );
    const read = createPrivyIdentityTokenReader({
      current: () => null,
      fetch,
      userId: () => user,
    });
    const a1 = read();
    const a2 = read();
    user = "user-b";
    const b1 = read();
    // A's shared fetch answers none after the switch; B's own fetch is still running.
    answers[0]!(null);
    await expect(Promise.all([a1, a2])).resolves.toEqual([null, null]);
    answers[1]!("token-b");
    await expect(b1).resolves.toBe("token-b");
    // Back on A: A was never marked missing, so it is asked again.
    user = "user-a";
    const a3 = read();
    expect(fetch).toHaveBeenCalledTimes(3);
    answers[2]!("token-a");
    await expect(a3).resolves.toBe("token-a");
  });
});
