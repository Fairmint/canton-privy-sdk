/** The replay-store conformance kit, run against the in-memory store, and shown to catch broken stores. */
import { describe, expect, it } from "vitest";

import {
  cantonPrivyReplayStoreContract,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyReplayStore,
  type CantonPrivyReplayStoreContractTest,
} from "../../../../src/server.js";

describe("createInMemoryCantonPrivyReplayStore", () => {
  // One process's store: every instance of this "deployment" is the same store.
  const store = createInMemoryCantonPrivyReplayStore();
  cantonPrivyReplayStoreContract(() => store, { describe, it, expect });
});

describe("cantonPrivyReplayStoreContract catches", () => {
  /** Runs the contract against `store` and answers the names of the cases that failed. */
  async function failures(
    makeStore: () => CantonPrivyReplayStore,
  ): Promise<string[]> {
    const cases: { name: string; body: () => Promise<void> }[] = [];
    const harness: CantonPrivyReplayStoreContractTest = {
      describe: (_name, body) => body(),
      it: (name, body) => cases.push({ name, body }),
      expect: (actual) => ({
        toBe: (expected) => {
          if (!Object.is(actual, expected)) throw new Error("toBe");
        },
        toEqual: (expected) => expect(actual).toEqual(expected),
      }),
    };
    cantonPrivyReplayStoreContract(makeStore, harness);
    const failed: string[] = [];
    for (const { name, body } of cases) {
      try {
        await body();
      } catch {
        failed.push(name);
      }
    }
    return failed;
  }

  it("uses only the functions it is given, and passes a correct store", async () => {
    const store = createInMemoryCantonPrivyReplayStore();
    await expect(failures(() => store)).resolves.toEqual([]);
  });

  it("a store that checks, then sets (no atomic claim)", async () => {
    const claimed = new Set<string>();
    const racy: CantonPrivyReplayStore = {
      claim: async ({ operationId }) => {
        const seen = claimed.has(operationId);
        await new Promise((resolve) => setTimeout(resolve, 1));
        claimed.add(operationId);
        return !seen;
      },
    };
    const failed = await failures(() => racy);
    expect(failed).toContain(
      "lets exactly one of many concurrent claims of one operation win",
    );
  });

  it("a store whose answers are not booleans (Redis's OK and null)", async () => {
    const claimed = new Set<string>();
    const redisLike = {
      claim: async ({ operationId }: { operationId: string }) => {
        if (claimed.has(operationId)) return null;
        claimed.add(operationId);
        return "OK";
      },
    } as unknown as CantonPrivyReplayStore;
    const failed = await failures(() => redisLike);
    expect(failed).toContain(
      "claims an operation once: true, then false every time after",
    );
  });

  it("instances that do not share claims", async () => {
    const failed = await failures(() => createInMemoryCantonPrivyReplayStore());
    expect(failed).toEqual([
      "lets exactly one claim win across store instances",
    ]);
  });

  it("an isClaimed that claims", async () => {
    const inner = createInMemoryCantonPrivyReplayStore();
    const store: CantonPrivyReplayStore = {
      claim: inner.claim,
      isClaimed: async (input) => !(await inner.claim(input)),
    };
    const failed = await failures(() => store);
    expect(failed).toEqual([
      "isClaimed (when present) reads a claim without making one",
    ]);
  });

  it("a store that forgets claims", async () => {
    const forgetful: CantonPrivyReplayStore = { claim: async () => true };
    const failed = await failures(() => forgetful);
    expect(failed).toContain(
      "through the backend: accepts a signed submission once, then -32002 (outcome unknown)",
    );
  });
});
