/** The replay-store conformance kit: the semantics every `CantonPrivyReplayStore` must have, as test cases. */

import { bytesToBase64, hexToBytes } from "../../core/encoding.js";
import { CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import type { CantonPrivySignedSubmission } from "../../core/wire.js";
import { cantonPublicKeyFingerprint } from "../../internal/keys.js";
import { createCantonPrivyServer, serverContextOf } from "./create.js";
import { verificationFailure } from "./errors.js";
import type { CantonLedgerPort } from "./ports.js";
import type { CantonPrivyReplayStore } from "./replay-store.js";

/**
 * The test functions {@link cantonPrivyReplayStoreContract} registers its cases with: Vitest's and Jest's `describe`,
 * `it` and `expect` fit as they are. Only `toBe` and `toEqual` are used.
 */
export interface CantonPrivyReplayStoreContractTest {
  readonly describe: (name: string, body: () => void) => unknown;
  readonly it: (name: string, body: () => Promise<void>) => unknown;
  readonly expect: (actual: unknown) => {
    toBe(expected: unknown): unknown;
    toEqual(expected: unknown): unknown;
  };
}

/** How many claims race for one operation in the concurrency cases. */
const RACERS = 24;

/** The backend's answer to a submission that may have executed: -32002, without `submitted: false`. */
const OUTCOME_UNKNOWN = {
  accepted: false,
  code: CODES.resourceUnavailable,
} as const;

/**
 * Registers the replay-store contract as test cases, with the test framework's own functions (here Vitest's
 * `describe`, `it` and `expect`):
 *
 * ```ts
 * cantonPrivyReplayStoreContract(() => createPostgresReplayStore(pool), { describe, it, expect });
 * ```
 *
 * The cases:
 *
 * - claim-once: `claim` answers exactly `true` the first time an operation ID is claimed and exactly `false` every time
 *   after (never another value: a Redis `"OK"` or a row count is not an answer), per operation ID.
 * - concurrent claims: of many simultaneous claims of one operation ID exactly one answers `true`, through one store and
 *   through several stores `makeStore` returns (the instances of one deployment share their claims).
 * - `isClaimed`, when the store has it: `false` before the claim and `true` after, and never claims.
 * - through the backend: a signed submission is accepted once; a second is -32002 (outcome unknown, without
 *   `submitted: false`); and a claim the store fails to answer (it rejects) is -32002 too, never "not submitted", since
 *   the claim may have been recorded before the failure. A store must reject when it cannot answer, never answer
 *   `false` or `true` it did not record.
 *
 * `makeStore` is called once or more per case (it may be async, for example to open a connection). Every store it
 * returns must share one backing state, as a deployment's instances do: a new client of the same database, or the same
 * in-memory store (which serves one process only). Every case uses fresh random operation IDs, so the stores may share
 * one table or keyspace with each other and with earlier runs.
 */
export function cantonPrivyReplayStoreContract(
  makeStore: () => CantonPrivyReplayStore | Promise<CantonPrivyReplayStore>,
  test: CantonPrivyReplayStoreContractTest,
): void {
  const { describe, it, expect } = test;
  describe("CantonPrivyReplayStore contract", () => {
    it("claims an operation once: true, then false every time after", async () => {
      const store = await makeStore();
      const operationId = randomOperationId();
      expect(await store.claim({ operationId })).toBe(true);
      expect(await store.claim({ operationId })).toBe(false);
      expect(await store.claim({ operationId })).toBe(false);
    });

    it("keeps each operation ID's claim apart", async () => {
      const store = await makeStore();
      const first = randomOperationId();
      const second = randomOperationId();
      expect(await store.claim({ operationId: first })).toBe(true);
      expect(await store.claim({ operationId: second })).toBe(true);
      expect(await store.claim({ operationId: first })).toBe(false);
      expect(await store.claim({ operationId: second })).toBe(false);
    });

    it("lets exactly one of many concurrent claims of one operation win", async () => {
      const store = await makeStore();
      const operationId = randomOperationId();
      const answers = await Promise.all(
        Array.from({ length: RACERS }, () => store.claim({ operationId })),
      );
      expect(answers.filter((answer) => answer === true).length).toBe(1);
      expect(answers.filter((answer) => answer === false).length).toBe(
        RACERS - 1,
      );
    });

    it("lets exactly one claim win across store instances", async () => {
      const stores = await Promise.all([makeStore(), makeStore()]);
      const operationId = randomOperationId();
      const answers = await Promise.all(
        Array.from({ length: RACERS }, (_, index) =>
          (stores[index % stores.length] as CantonPrivyReplayStore).claim({
            operationId,
          }),
        ),
      );
      expect(answers.filter((answer) => answer === true).length).toBe(1);
      expect(answers.filter((answer) => answer === false).length).toBe(
        RACERS - 1,
      );
    });

    it("answers different operations' concurrent claims each once", async () => {
      const store = await makeStore();
      const operationIds = Array.from({ length: 8 }, () => randomOperationId());
      const answers = await Promise.all(
        operationIds.flatMap((operationId) => [
          store.claim({ operationId }),
          store.claim({ operationId }),
        ]),
      );
      for (let index = 0; index < operationIds.length; index += 1) {
        expect(
          [answers[2 * index], answers[2 * index + 1]]
            .map(String)
            .sort()
            .join(","),
        ).toBe("false,true");
      }
    });

    it("isClaimed (when present) reads a claim without making one", async () => {
      const store = await makeStore();
      const { isClaimed } = store;
      if (isClaimed === undefined) return;
      const operationId = randomOperationId();
      expect(await isClaimed({ operationId })).toBe(false);
      expect(await isClaimed({ operationId })).toBe(false);
      // Still unclaimed: the reads made no claim.
      expect(await store.claim({ operationId })).toBe(true);
      expect(await isClaimed({ operationId })).toBe(true);
      expect(await isClaimed({ operationId: randomOperationId() })).toBe(false);
    });

    it("through the backend: accepts a signed submission once, then -32002 (outcome unknown)", async () => {
      const store = await makeStore();
      const submit = await backendSubmitter(store);
      const submission = await submit.sign();
      expect(await submit.verify(submission)).toEqual({ accepted: true });
      expect(await submit.verify(submission)).toEqual(OUTCOME_UNKNOWN);
    });

    it("through the backend: a claim the store fails to answer is -32002, and so is every retry", async () => {
      const store = await makeStore();
      // The claim is recorded, then the store fails to answer: the backend cannot tell it from a lost success.
      const failing: CantonPrivyReplayStore = {
        claim: async (input) => {
          await store.claim(input);
          throw new Error("The replay store did not answer.");
        },
      };
      const submit = await backendSubmitter(failing);
      const submission = await submit.sign();
      expect(await submit.verify(submission)).toEqual(OUTCOME_UNKNOWN);
      // The retry, on an instance whose store answers: the claim it recorded holds.
      const retry = await backendSubmitter(store);
      expect(await retry.verify(submission)).toEqual(OUTCOME_UNKNOWN);
    });
  });
}

/** A random operation ID, shaped like the backend's (64 hex characters). */
function randomOperationId(): string {
  return toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

/** A ledger the contract's server never reaches: verification ends before the ledger. */
const UNREACHABLE_LEDGER: CantonLedgerPort = {
  prepareSubmission: () => Promise.reject(new Error("Not reached.")),
  executeSubmissionAndWait: () => Promise.reject(new Error("Not reached.")),
  read: () => Promise.reject(new Error("Not reached.")),
};

/** One binding secret per process: servers made for the same submission must verify each other's tokens. */
let contractSecret: Uint8Array | undefined;

/** One signing key per process, for the same reason. */
let contractKey:
  | Promise<{
      readonly publicKeyDer: string;
      readonly partyId: string;
      readonly sign: (payloadHex: string) => Promise<string>;
    }>
  | undefined;

function signingKey() {
  contractKey ??= (async () => {
    const pair = (await globalThis.crypto.subtle.generateKey(
      { name: "Ed25519" },
      false,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const publicKeyDer = bytesToBase64(
      new Uint8Array(
        await globalThis.crypto.subtle.exportKey("raw", pair.publicKey),
      ),
    );
    return {
      publicKeyDer,
      partyId: `replay-contract::${cantonPublicKeyFingerprint(publicKeyDer)}`,
      sign: async (payloadHex: string) =>
        bytesToBase64(
          new Uint8Array(
            await globalThis.crypto.subtle.sign(
              { name: "Ed25519" },
              pair.privateKey,
              Uint8Array.from(hexToBytes(payloadHex)),
            ),
          ),
        ),
    };
  })();
  return contractKey;
}

/**
 * The backend's own verification of a signed transaction submission, over `store`: the binding issuer of a server made
 * with it, and the backend's answer when the issuer refuses. Nothing reaches a ledger.
 */
async function backendSubmitter(store: CantonPrivyReplayStore) {
  contractSecret ??= globalThis.crypto.getRandomValues(new Uint8Array(32));
  const key = await signingKey();
  const server = await createCantonPrivyServer<never>({
    audience: "replay-store-contract",
    networkId: "canton:contract",
    secret: contractSecret,
    synchronizerId: "replay-contract::sync",
    ledger: UNREACHABLE_LEDGER,
    replayStore: store,
    policy: { writes: () => false, account: async () => null },
  });
  const ctx = serverContextOf(server);
  const expected = {
    purpose: "interactive-submission",
    partyId: key.partyId,
    publicKeyDer: key.publicKeyDer,
  } as const;
  return {
    /** A fresh operation, signed. */
    async sign(): Promise<CantonPrivySignedSubmission> {
      const operation = await ctx.issuer.issue({
        requestId: randomOperationId(),
        purpose: "interactive-submission",
        partyId: key.partyId,
        publicKeyDer: key.publicKeyDer,
        synchronizerId: "replay-contract::sync",
        payloadHex: randomOperationId(),
      });
      return {
        operationId: operation.operationId,
        requestId: operation.requestId,
        bindingToken: operation.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: await key.sign(operation.payloadHex),
      };
    },
    /** Accepted, or the backend's answer: its code and `submitted` flag when it set one. */
    async verify(submission: CantonPrivySignedSubmission) {
      try {
        await ctx.issuer.verifySubmission(submission, expected);
        return { accepted: true };
      } catch (error) {
        const failure = verificationFailure(ctx, error);
        const submitted = failure.data?.["submitted"];
        return {
          accepted: false,
          code: failure.code,
          ...(submitted !== undefined ? { submitted } : {}),
        };
      }
    },
  };
}
