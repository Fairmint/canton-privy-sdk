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
});
