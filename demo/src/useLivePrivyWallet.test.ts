import { describe, expect, it } from "vitest";

import { createWalletOnce } from "./useLivePrivyWallet";

function settle(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

describe("createWalletOnce", () => {
  it("never creates a second wallet for a user after the first creation succeeds", async () => {
    const created = new Set<string>();
    const calls: string[] = [];
    const errors: unknown[] = [];
    const create = (): Promise<unknown> => {
      calls.push("create");
      return Promise.resolve({ id: "wallet" });
    };
    createWalletOnce(created, "user-a", create, (e) => errors.push(e));
    // A repeated effect run while the call is in flight.
    createWalletOnce(created, "user-a", create, (e) => errors.push(e));
    await settle();
    // Settled, but Privy's user does not list the wallet yet: an effect re-run must not create again.
    createWalletOnce(created, "user-a", create, (e) => errors.push(e));
    await settle();
    expect(calls).toEqual(["create"]);
    expect(errors).toEqual([]);
  });

  it("retries a user's creation after it failed, and reports the failure", async () => {
    const created = new Set<string>();
    const errors: unknown[] = [];
    let attempts = 0;
    const failing = (): Promise<unknown> => {
      attempts += 1;
      return Promise.reject(new Error("privy down"));
    };
    createWalletOnce(created, "user-a", failing, (e) => errors.push(e));
    await settle();
    expect(errors).toHaveLength(1);
    expect(created.has("user-a")).toBe(false);
    createWalletOnce(created, "user-a", failing, (e) => errors.push(e));
    await settle();
    expect(attempts).toBe(2);
  });

  it("treats a synchronous throw as a failure", async () => {
    const created = new Set<string>();
    const errors: unknown[] = [];
    createWalletOnce(
      created,
      "user-a",
      () => {
        throw new Error("sync");
      },
      (e) => errors.push(e),
    );
    await settle();
    expect(errors).toHaveLength(1);
    expect(created.has("user-a")).toBe(false);
  });

  it("keeps each user's creation separate", async () => {
    const created = new Set<string>();
    const calls: string[] = [];
    const create = (user: string) => (): Promise<unknown> => {
      calls.push(user);
      return Promise.resolve(undefined);
    };
    createWalletOnce(created, "user-a", create("user-a"), () => undefined);
    createWalletOnce(created, "user-b", create("user-b"), () => undefined);
    // User A signs in again after user B: A's wallet was already created.
    createWalletOnce(created, "user-a", create("user-a"), () => undefined);
    await settle();
    expect(calls).toEqual(["user-a", "user-b"]);
  });
});
