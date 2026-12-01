/** Privy's identity token reader (`createPrivyIdentityTokenReader`), ported from apiv2's `requireAuth`. */
import { describe, expect, it, vi } from "vitest";

import { createPrivyIdentityTokenReader } from "../../../src/browser.js";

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
    // A failed fetch answers none but marks no one: the next read asks again.
    await expect(read()).resolves.toBeNull();
    await expect(read()).resolves.toBe("token");
    expect(fetch).toHaveBeenCalledTimes(3);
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

  it("starts a fresh fetch after an A -> B -> A switch and drops the fetch that straddled it", async () => {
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
    user = "user-b";
    const b1 = read();
    user = "user-a";
    const a2 = read();
    // A's first fetch ran across the switch (it may have run under B's session): the new A read does not share it.
    expect(fetch).toHaveBeenCalledTimes(3);
    // The straddling fetch answers none (or another session's token) while A is current again: discarded, and A is
    // not marked missing.
    answers[0]!(null);
    await expect(a1).resolves.toBeNull();
    answers[1]!("token-b");
    await expect(b1).resolves.toBeNull();
    answers[2]!("token-a");
    await expect(a2).resolves.toBe("token-a");
    // A later uncached read for A asks again.
    const a3 = read();
    expect(fetch).toHaveBeenCalledTimes(4);
    answers[3]!("token-a2");
    await expect(a3).resolves.toBe("token-a2");
  });

  it("never hands a straddling fetch's token to a read after a logout and login (A -> none -> A)", async () => {
    let user: string | null = "user-a";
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
    user = null;
    const none = read();
    user = "user-a";
    const a2 = read();
    expect(fetch).toHaveBeenCalledTimes(3);
    // The first fetch resolves with a token read under another session: it answers nobody.
    answers[0]!("token-other");
    await expect(a1).resolves.toBeNull();
    answers[1]!(null);
    await expect(none).resolves.toBeNull();
    answers[2]!("token-a");
    await expect(a2).resolves.toBe("token-a");
  });

  it("shares one fetch among the same user's reads while no switch is seen", async () => {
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
      userId: () => "user-a",
    });
    const reads = Promise.all([read(), read(), read()]);
    expect(fetch).toHaveBeenCalledTimes(1);
    answers[0]!(null);
    await expect(reads).resolves.toEqual([null, null, null]);
    // Answered none for A with no switch: A is marked missing and not asked again.
    await expect(read()).resolves.toBeNull();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("a fetch that never settles times out, marks no one, and the next read fetches again", async () => {
    vi.useFakeTimers();
    try {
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
        timeoutMs: 1_000,
      });
      const stalled = read();
      const joined = read();
      expect(fetch).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1_000);
      await expect(Promise.all([stalled, joined])).resolves.toEqual([
        null,
        null,
      ]);
      // Not marked missing, and the dead fetch is no longer shared.
      const next = read();
      expect(fetch).toHaveBeenCalledTimes(2);
      answers[1]!("token-a");
      await expect(next).resolves.toBe("token-a");
      // A stalled fetch is also dropped by a user change: A -> B -> A starts afresh.
      const stalledAgain = read();
      expect(fetch).toHaveBeenCalledTimes(3);
      user = "user-b";
      const b = read();
      user = "user-a";
      const back = read();
      expect(fetch).toHaveBeenCalledTimes(5);
      answers[4]!("token-a2");
      await expect(back).resolves.toBe("token-a2");
      answers[3]!("token-b");
      await expect(b).resolves.toBeNull();
      await vi.advanceTimersByTimeAsync(1_000);
      await expect(stalledAgain).resolves.toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("an older null answer never leaves the user missing after a newer success", async () => {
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
    user = "user-b";
    // A's older fetch answers none while B is current: discarded and A is not marked.
    answers[0]!(null);
    await expect(a1).resolves.toBeNull();
    user = "user-a";
    const a2 = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    answers[1]!("token-a");
    await expect(a2).resolves.toBe("token-a");
    // A later uncached read for A fetches again (it is not marked missing).
    const a3 = read();
    expect(fetch).toHaveBeenCalledTimes(3);
    answers[2]!("token-a2");
    await expect(a3).resolves.toBe("token-a2");
  });

  it("discards a fetch that ran across A -> B -> A with no read in between, once told of the changes", async () => {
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
    // The app's user-change effect: A -> B -> A, with no read for the reader to sample B.
    user = "user-b";
    read.userChanged();
    user = "user-a";
    read.userChanged();
    // The fetch ran (at least partly) under B's session: its answer goes to nobody.
    answers[0]!("token-b");
    await expect(a1).resolves.toBeNull();
    // Nor does its none mark A missing: a new read for A fetches again.
    const a2 = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    answers[1]!("token-a");
    await expect(a2).resolves.toBe("token-a");

    const a3 = read();
    read.userChanged();
    read.userChanged();
    answers[2]!(null);
    await expect(a3).resolves.toBeNull();
    const a4 = read();
    expect(fetch).toHaveBeenCalledTimes(4);
    answers[3]!("token-a2");
    await expect(a4).resolves.toBe("token-a2");
  });

  it("drops a read's fetch at every push, even one naming the user it sampled (child effect before parent)", async () => {
    for (const before of [undefined, "user-a", null] as const) {
      let user: string | null = before ?? null;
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
      // A read before the login (or none at all, when `before` is undefined).
      if (before !== undefined) {
        const early = read();
        answers[0]!(null);
        await early;
      }
      user = "user-b";
      // The child's mount effect reads first: it samples B and starts a fetch that may predate B's session.
      const b1 = read();
      const calls = fetch.mock.calls.length;
      // Then the parent's user-change effect pushes B: the fetch is dropped, and the next read fetches afresh.
      read.userChanged("user-b");
      answers[answers.length - 1]!("stale");
      await expect(b1).resolves.toBeNull();
      const b2 = read();
      expect(fetch).toHaveBeenCalledTimes(calls + 1);
      answers[answers.length - 1]!("token-b");
      await expect(b2).resolves.toBe("token-b");
    }
  });

  it("a dropped fetch settling while userId lags never counts as a switch", async () => {
    let user: string | null = "user-a";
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
    read.userChanged("user-b");
    user = "user-b";
    const b1 = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    // A's dropped fetch settles while `userId` still (or again) answers A.
    user = "user-a";
    answers[0]!("token-a");
    await expect(a1).resolves.toBeNull();
    user = "user-b";
    // B's fetch is still the one in flight: a read shares it, and it answers B.
    const b2 = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    answers[1]!("token-b");
    await expect(Promise.all([b1, b2])).resolves.toEqual([
      "token-b",
      "token-b",
    ]);
  });

  it("a fetch a lagging sample started after a logout does not survive a same-id login", async () => {
    let user: string | null = "user-a";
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
    // Logged out: the push says null, but the app's ref still answers A, so this read samples A and fetches while
    // Privy has no session.
    read.userChanged(null);
    const lagging = read();
    user = null;
    // A logs in again: the push names the user that read sampled, and still drops its fetch.
    user = "user-a";
    read.userChanged("user-a");
    const a1 = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    answers[0]!("logged-out");
    await expect(lagging).resolves.toBeNull();
    answers[1]!("token-a");
    await expect(a1).resolves.toBe("token-a");
  });

  it("drops a fetch across A -> B -> A pushed with ids, with no read in between", async () => {
    let user: string | null = "user-a";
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
    user = "user-b";
    read.userChanged("user-b");
    user = "user-a";
    read.userChanged("user-a");
    answers[0]!(null);
    await expect(a1).resolves.toBeNull();
    // Its none marked no one: A fetches again.
    const a2 = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    answers[1]!("token-a");
    await expect(a2).resolves.toBe("token-a");
    // A logout pushed as null drops a pending fetch too.
    const a3 = read();
    user = null;
    read.userChanged(null);
    answers[2]!("token-a");
    await expect(a3).resolves.toBeNull();
  });

  it("a push of another user clears the missing mark set while logged out", async () => {
    let user: string | null = "user-a";
    let loggedIn = true;
    const fetch = vi.fn(async () => (loggedIn ? "token-a" : null));
    const read = createPrivyIdentityTokenReader({
      current: () => null,
      fetch,
      userId: () => user,
    });
    await expect(read()).resolves.toBe("token-a");
    // Logged out: the push says null, but the app's ref still answers A for a tick (never sampled after a push).
    loggedIn = false;
    read.userChanged(null);
    await expect(read()).resolves.toBeNull();
    // Logged in again as A: a change from null, so the mark is cleared.
    loggedIn = true;
    read.userChanged("user-a");
    await expect(read()).resolves.toBe("token-a");
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it("a fetch pending at a push is dropped and marks no one missing", async () => {
    let user: string | null = null;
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
    user = "user-a";
    const first = read();
    read.userChanged("user-a");
    answers[0]!(null);
    await expect(first).resolves.toBeNull();
    // No mark: the next read fetches again.
    const second = read();
    expect(fetch).toHaveBeenCalledTimes(2);
    answers[1]!("token-a");
    await expect(second).resolves.toBe("token-a");
  });

  it("userChanged clears the missing mark", async () => {
    const fetch = vi
      .fn<() => Promise<string | null>>()
      .mockResolvedValueOnce(null)
      .mockResolvedValue("token");
    const read = createPrivyIdentityTokenReader({
      current: () => null,
      fetch,
      userId: () => "user-a",
    });
    await expect(read()).resolves.toBeNull();
    await expect(read()).resolves.toBeNull();
    expect(fetch).toHaveBeenCalledTimes(1);
    read.userChanged();
    await expect(read()).resolves.toBe("token");
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("a dropped fetch settling does not remove the newer fetch for the same user", async () => {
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
    user = "user-b";
    const b1 = read();
    user = "user-a";
    const a2 = read();
    expect(fetch).toHaveBeenCalledTimes(3);
    // fetch1 (dropped) settles while fetch3 for A is pending.
    answers[0]!("stale");
    await expect(a1).resolves.toBeNull();
    // A read for A between fetch1 settling and fetch3 settling shares fetch3: no fourth fetch.
    const a3 = read();
    expect(fetch).toHaveBeenCalledTimes(3);
    answers[2]!("token-a");
    await expect(Promise.all([a2, a3])).resolves.toEqual([
      "token-a",
      "token-a",
    ]);
    answers[1]!("token-b");
    await expect(b1).resolves.toBeNull();
  });

  describe("once the app pushes", () => {
    function pendingReader(userId: () => string | null) {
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
        userId,
      });
      return { read, fetch, answers };
    }

    it("a read after a push keeps its fetch and answers its token, even while userId lags", async () => {
      // The app's ref still answers A when B is pushed, and flips back and forth meanwhile.
      let user: string | null = "user-a";
      const { read, fetch, answers } = pendingReader(() => user);
      read.userChanged("user-b");
      const b1 = read();
      user = "user-b";
      const b2 = read();
      user = "user-a";
      const b3 = read();
      expect(fetch).toHaveBeenCalledTimes(1);
      answers[0]!("token-b");
      await expect(Promise.all([b1, b2, b3])).resolves.toEqual([
        "token-b",
        "token-b",
        "token-b",
      ]);
    });

    it("a repeated push of the same user keeps the pending fetch and the missing mark", async () => {
      const { read, fetch, answers } = pendingReader(() => "user-b");
      read.userChanged("user-b");
      const b1 = read();
      read.userChanged("user-b");
      read.userChanged("user-b");
      const b2 = read();
      expect(fetch).toHaveBeenCalledTimes(1);
      answers[0]!(null);
      await expect(Promise.all([b1, b2])).resolves.toEqual([null, null]);
      read.userChanged("user-b");
      await expect(read()).resolves.toBeNull();
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it("a logout then a login of the same user drops the pending fetch", async () => {
      const { read, fetch, answers } = pendingReader(() => "user-a");
      read.userChanged("user-a");
      const a1 = read();
      read.userChanged(null);
      read.userChanged("user-a");
      const a2 = read();
      expect(fetch).toHaveBeenCalledTimes(2);
      answers[0]!("logged-out");
      answers[1]!("token-a");
      await expect(Promise.all([a1, a2])).resolves.toEqual([null, "token-a"]);
    });

    it("a push without an id always drops the pending fetch", async () => {
      const { read, fetch, answers } = pendingReader(() => "user-a");
      read.userChanged();
      const first = read();
      read.userChanged();
      const second = read();
      expect(fetch).toHaveBeenCalledTimes(2);
      answers[0]!("stale");
      answers[1]!("token");
      await expect(Promise.all([first, second])).resolves.toEqual([
        null,
        "token",
      ]);
    });

    it("after a push with no id, reads sample userId, so an id that arrives later starts its own session", async () => {
      let user: string | null = null;
      const fetch = vi
        .fn<() => Promise<string | null>>()
        .mockResolvedValueOnce(null)
        .mockResolvedValue("tok-b");
      const read = createPrivyIdentityTokenReader({
        current: () => null,
        fetch,
        userId: () => user,
      });
      read.userChanged(null);
      read.userChanged(undefined);
      await expect(read()).resolves.toBeNull();
      await expect(read()).resolves.toBeNull();
      expect(fetch).toHaveBeenCalledTimes(1);
      user = "b";
      await expect(read()).resolves.toBe("tok-b");
      expect(fetch).toHaveBeenCalledTimes(2);
      // The session's later push of the same id keeps the user's state.
      read.userChanged("b");
      await expect(read()).resolves.toBe("tok-b");
    });

    it("a push with an id stops the sampling a push with no id started", async () => {
      let user: string | null = "user-b";
      const { read, fetch, answers } = pendingReader(() => user);
      read.userChanged();
      read.userChanged("user-b");
      const b1 = read();
      user = "user-a";
      const b2 = read();
      expect(fetch).toHaveBeenCalledTimes(1);
      answers[0]!("token-b");
      await expect(Promise.all([b1, b2])).resolves.toEqual([
        "token-b",
        "token-b",
      ]);
    });

    it("before any push, a read's sample of another user still drops the pending fetch", async () => {
      let user: string | null = "user-a";
      const { read, fetch, answers } = pendingReader(() => user);
      const a1 = read();
      user = "user-b";
      const b1 = read();
      expect(fetch).toHaveBeenCalledTimes(2);
      answers[0]!("token-a");
      answers[1]!("token-b");
      await expect(Promise.all([a1, b1])).resolves.toEqual([null, "token-b"]);
    });
  });

  it("refuses a timeoutMs that is not a whole number of milliseconds from 1 to 2147483647", () => {
    const base = {
      current: () => null,
      fetch: async () => null,
      userId: () => "user-a",
    };
    for (const timeoutMs of [0, -1, 1.5, Number.NaN, Infinity, 2_147_483_648]) {
      expect(() =>
        createPrivyIdentityTokenReader({ ...base, timeoutMs }),
      ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
    }
    expect(() =>
      createPrivyIdentityTokenReader({ ...base, timeoutMs: 1 }),
    ).not.toThrow();
    expect(() =>
      createPrivyIdentityTokenReader({ ...base, timeoutMs: 2_147_483_647 }),
    ).not.toThrow();
  });
});
