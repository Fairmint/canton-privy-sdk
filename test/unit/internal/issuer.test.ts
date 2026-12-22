import { describe, expect, it } from "vitest";
import { type CantonPrivyPreparedOperation } from "../../../src/index.js";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import { DEFAULT_PREPARED_TTL_MS } from "../../../src/index.js";
import { createInMemoryCantonPrivyReplayStore } from "../../../src/server.js";
import {
  createCantonPrivyOperationIssuer,
  type CantonPrivyOperationIssuer,
} from "../../../src/internal/issuer.js";
import { bytesToBase64 } from "../../../src/core/encoding.js";
import { MAX_PREPARED_TTL_MS } from "../../../src/internal/lifetime.js";

const SECRET = "test-binding-secret-with-32-bytes!!";
const START = Date.parse("2026-11-13T12:00:00.000Z");
const HASH_HEX = "ab".repeat(32);

async function createKey() {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKeyDer = bytesToBase64(
    new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
  );
  const sign = async (payload: Uint8Array) =>
    new Uint8Array(
      await crypto.subtle.sign(
        { name: "Ed25519" },
        pair.privateKey,
        Uint8Array.from(payload),
      ),
    );
  return {
    publicKeyDer,
    address: fingerprintEd25519PublicKey(publicKeyDer),
    partyId: `alice::${fingerprintEd25519PublicKey(publicKeyDer)}`,
    sign,
    signHex: async (hex: string) =>
      bytesToBase64(
        await sign(
          Uint8Array.from({ length: hex.length / 2 }, (_, i) =>
            Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16),
          ),
        ),
      ),
  };
}

type Key = Awaited<ReturnType<typeof createKey>>;

async function issuerAt(clock: { now: number }, audience = "explorer") {
  return createCantonPrivyOperationIssuer({
    audience,
    secret: SECRET,
    replayStore: createInMemoryCantonPrivyReplayStore(),
    now: () => clock.now,
  });
}

function issueFor(issuer: CantonPrivyOperationIssuer, key: Key) {
  return issuer.issue({
    requestId: "request-1",
    purpose: "interactive-submission",
    partyId: key.partyId,
    publicKeyDer: key.publicKeyDer,
    synchronizerId: "global-domain::1220abcd",
    payloadHex: HASH_HEX,
    context: { action: "accept-mint-offer", amount: "10" },
    state: { preparedTransaction: "AAEC", hashingSchemeVersion: "V2" },
  });
}

async function submissionFor(key: Key, prepared: CantonPrivyPreparedOperation) {
  return {
    operationId: prepared.operationId,
    requestId: prepared.requestId,
    bindingToken: prepared.bindingToken,
    publicKeyDer: key.publicKeyDer,
    signatureBase64: await key.signHex(prepared.payloadHex),
  };
}

describe("operation issuer", () => {
  it("round-trips the operation and its state, then rejects a replay", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const prepared = await issueFor(issuer, key);
    expect(prepared).toMatchObject({
      protocol: "canton-privy-rpc",
      audience: "explorer",
      purpose: "interactive-submission",
      partyId: key.partyId,
      payloadHex: HASH_HEX,
      expiresAt: "2026-11-13T12:05:00.000Z",
    });
    const submission = await submissionFor(key, prepared);
    const verified = await issuer.verifySubmission<{
      preparedTransaction: string;
    }>(submission);
    expect(verified.state).toEqual({
      preparedTransaction: "AAEC",
      hashingSchemeVersion: "V2",
    });
    expect(verified.operation.context).toEqual({
      action: "accept-mint-offer",
      amount: "10",
    });
    await expect(issuer.verifySubmission(submission)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
  });

  it("refuses an old signature on a token reissued after the first one expired", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const first = await issueFor(issuer, key);
    const signatureBase64 = await key.signHex(first.payloadHex);
    await issuer.verifySubmission({
      ...(await submissionFor(key, first)),
      signatureBase64,
    });
    clock.now = Date.parse(first.expiresAt) + 60_000;
    const reissued = await issueFor(issuer, key);
    expect(reissued.operationId).toBe(first.operationId);
    expect(Date.parse(reissued.expiresAt)).toBeGreaterThan(clock.now);
    await expect(
      issuer.verifySubmission({
        operationId: reissued.operationId,
        requestId: reissued.requestId,
        bindingToken: reissued.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
  });

  it("gives one operation ID to a party ID with surrounding whitespace", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const plain = await issueFor(issuer, key);
    const padded = await issuer.issue({
      requestId: "request-1",
      purpose: "interactive-submission",
      partyId: `  ${key.partyId}\t`,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: "global-domain::1220abcd",
      payloadHex: HASH_HEX,
    });
    expect(padded.operationId).toBe(plain.operationId);
    expect(padded.partyId).toBe(key.partyId);
    const signatureBase64 = await key.signHex(HASH_HEX);
    await issuer.verifySubmission({
      ...(await submissionFor(key, plain)),
      signatureBase64,
    });
    await expect(
      issuer.verifySubmission({
        ...(await submissionFor(key, padded)),
        signatureBase64,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
  });

  it("reports a replay store failure as a conflict, never as unsubmitted", async () => {
    const clock = { now: START };
    const key = await createKey();
    const issuer = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: {
        claim: () => Promise.reject(new Error("connection reset")),
      },
      now: () => clock.now,
    });
    const prepared = await issueFor(issuer, key);
    await expect(
      issuer.verifySubmission(await submissionFor(key, prepared)),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT", retryable: false });
  });

  it("refuses a submission that expires while the replay store answers", async () => {
    const clock = { now: START };
    const key = await createKey();
    let prepared: CantonPrivyPreparedOperation | undefined;
    const issuer = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: {
        async claim() {
          clock.now = Date.parse(prepared?.expiresAt ?? "") + 1;
          return true;
        },
      },
      now: () => clock.now,
    });
    prepared = await issueFor(issuer, key);
    await expect(
      issuer.verifySubmission(await submissionFor(key, prepared)),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
  });

  it("returns explicit null state and omitted state as given", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const base = {
      purpose: "interactive-submission" as const,
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: "global-domain::1220abcd",
      payloadHex: HASH_HEX,
    };
    const withNull = await issuer.issue({
      ...base,
      requestId: "null-state",
      state: null,
    });
    const verifiedNull = await issuer.verifySubmission<null>(
      await submissionFor(key, withNull),
    );
    expect(verifiedNull.state).toBeNull();
    // Another payload: the same payload would be the same, already claimed, operation.
    const withoutState = await issuer.issue({
      ...base,
      requestId: "no-state",
      payloadHex: "cd".repeat(32),
    });
    const verifiedWithout = await issuer.verifySubmission(
      await submissionFor(key, withoutState),
    );
    expect(verifiedWithout.state).toBeUndefined();
  });

  it("derives the same operation ID for the same payload", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const first = await issueFor(issuer, key);
    clock.now += 1_000;
    expect((await issueFor(issuer, key)).operationId).toBe(first.operationId);
  });

  it("accepts one payload signature once, whatever request ID it is issued under", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const first = await issueFor(issuer, key);
    const second = await issuer.issue({
      requestId: "request-2",
      purpose: "interactive-submission",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: "global-domain::1220abcd",
      payloadHex: HASH_HEX,
    });
    expect(second.requestId).toBe("request-2");
    expect(second.operationId).toBe(first.operationId);
    const signatureBase64 = await key.signHex(HASH_HEX);
    await issuer.verifySubmission({
      ...(await submissionFor(key, first)),
      signatureBase64,
    });
    await expect(
      issuer.verifySubmission({
        ...(await submissionFor(key, second)),
        signatureBase64,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    // The request ID is still bound: the second token does not accept the first request's ID.
    await expect(
      issuer.verifySubmission({
        ...(await submissionFor(key, second)),
        requestId: "request-1",
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("rejects an altered binding token", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const prepared = await issueFor(issuer, key);
    const [prefix, body, mac] = prepared.bindingToken.split(".");
    const decoded = JSON.parse(
      Buffer.from(body ?? "", "base64url").toString("utf8"),
    ) as { state: { preparedTransaction: string } };
    decoded.state.preparedTransaction = "SWAPPED";
    const forged = `${prefix}.${Buffer.from(JSON.stringify(decoded)).toString("base64url")}.${mac}`;
    await expect(
      issuer.verifySubmission({
        ...(await submissionFor(key, prepared)),
        bindingToken: forged,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("rejects a token from another secret or audience", async () => {
    const clock = { now: START };
    const key = await createKey();
    const other = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: "another-binding-secret-with-32-bytes",
      replayStore: createInMemoryCantonPrivyReplayStore(),
      now: () => clock.now,
    });
    const prepared = await issueFor(other, key);
    const issuer = await issuerAt(clock);
    await expect(
      issuer.verifySubmission(await submissionFor(key, prepared)),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    const otherAudience = await issuerAt(clock, "another-app");
    await expect(
      issuer.verifySubmission(
        await submissionFor(key, await issueFor(otherAudience, key)),
      ),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("rejects a signature over another payload or by another key", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const prepared = await issueFor(issuer, key);
    await expect(
      issuer.verifySubmission({
        ...(await submissionFor(key, prepared)),
        signatureBase64: await key.signHex("cd".repeat(32)),
      }),
    ).rejects.toMatchObject({ code: "PRIVY_SIGNATURE_INVALID" });
    const intruder = await createKey();
    await expect(
      issuer.verifySubmission({
        ...(await submissionFor(intruder, prepared)),
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
  });

  it("rejects a submission after expiry or for another operation", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const prepared = await issueFor(issuer, key);
    const submission = await submissionFor(key, prepared);
    await expect(
      issuer.verifySubmission({ ...submission, requestId: "request-2" }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    clock.now = Date.parse(prepared.expiresAt);
    await expect(issuer.verifySubmission(submission)).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
  });

  it("refuses a short secret and an out-of-range lifetime", async () => {
    const replayStore = createInMemoryCantonPrivyReplayStore();
    await expect(
      createCantonPrivyOperationIssuer({
        audience: "explorer",
        secret: "short",
        replayStore,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      createCantonPrivyOperationIssuer({
        audience: "explorer",
        secret: SECRET,
        replayStore,
        ttlMs: MAX_PREPARED_TTL_MS + 1,
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message:
        "ttlMs must be a whole number of milliseconds from 1 second to 24 hours.",
    });
    for (const ttlMs of [0, -1, 999, 1.5, Number.NaN, Infinity]) {
      await expect(
        createCantonPrivyOperationIssuer({
          audience: "explorer",
          secret: SECRET,
          replayStore,
          ttlMs,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
  });
});

describe("binding secret", () => {
  const PREVIOUS = "previous-binding-secret-of-32-bytes!";
  const MISSING =
    "secret is required: at least 32 random bytes (a string or Uint8Array), the same on every instance.";

  function issuerOf(options: {
    readonly secret?: unknown;
    readonly previousSecrets?: unknown;
  }) {
    return createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      now: () => START,
      ...options,
    } as Parameters<typeof createCantonPrivyOperationIssuer>[0]);
  }

  it("names a missing secret, and one that is not a string or bytes", async () => {
    for (const secret of [
      undefined,
      null,
      42,
      {},
      Array.from({ length: 32 }, () => 1),
      new ArrayBuffer(32),
    ]) {
      await expect(issuerOf({ secret })).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: MISSING,
      });
    }
    for (const secret of ["", "short", new Uint8Array(31)]) {
      await expect(issuerOf({ secret })).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: "The binding secret must hold at least 32 bytes.",
      });
    }
    await expect(issuerOf({ secret: Buffer.alloc(32, 7) })).resolves.toBeTypeOf(
      "object",
    );
  });

  it("verifies a token issued under a previous secret, and issues only under secret", async () => {
    const key = await createKey();
    const before = await issuerOf({ secret: PREVIOUS });
    const rotated = await issuerOf({
      previousSecrets: ["another-replaced-secret-of-32-bytes", PREVIOUS],
    });
    const old = await submissionFor(key, await issueFor(before, key));
    await expect(rotated.verifySubmission(old)).resolves.toMatchObject({
      operation: { partyId: key.partyId },
    });
    const fresh = await submissionFor(key, await issueFor(rotated, key));
    await expect(before.verifySubmission(fresh)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    const current = await issuerOf({});
    await expect(current.verifySubmission(fresh)).resolves.toMatchObject({
      operation: { partyId: key.partyId },
    });
    // Once the previous secret is dropped, its tokens are refused.
    await expect(current.verifySubmission(old)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
  });

  it("refuses an altered token and one under an unlisted secret, whatever previous secrets it tries", async () => {
    const key = await createKey();
    const rotated = await issuerOf({ previousSecrets: [PREVIOUS] });
    const before = await issuerOf({ secret: PREVIOUS });
    const submission = await submissionFor(key, await issueFor(before, key));
    const [prefix, body, mac] = submission.bindingToken.split(".");
    const flipped = `${mac?.startsWith("A") ? "B" : "A"}${mac?.slice(1) ?? ""}`;
    await expect(
      rotated.verifySubmission({
        ...submission,
        bindingToken: [prefix, body, flipped].join("."),
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    const unlisted = await issuerOf({
      secret: "unlisted-binding-secret-of-32-bytes!",
    });
    await expect(
      rotated.verifySubmission(
        await submissionFor(key, await issueFor(unlisted, key)),
      ),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("claims an operation once, whichever secret its token was issued under", async () => {
    const key = await createKey();
    const replayStore = createInMemoryCantonPrivyReplayStore();
    const options = { audience: "explorer", replayStore, now: () => START };
    const before = await createCantonPrivyOperationIssuer({
      ...options,
      secret: PREVIOUS,
    });
    const rotated = await createCantonPrivyOperationIssuer({
      ...options,
      secret: SECRET,
      previousSecrets: [PREVIOUS],
    });
    const submission = await submissionFor(key, await issueFor(before, key));
    await before.verifySubmission(submission);
    await expect(rotated.verifySubmission(submission)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
  });

  it("copies the previous secrets at construction", async () => {
    const key = await createKey();
    const bytes = new TextEncoder().encode(PREVIOUS);
    const previousSecrets = [bytes];
    const rotated = await issuerOf({ previousSecrets });
    bytes.fill(0);
    previousSecrets.length = 0;
    const before = await issuerOf({ secret: PREVIOUS });
    await expect(
      rotated.verifySubmission(
        await submissionFor(key, await issueFor(before, key)),
      ),
    ).resolves.toMatchObject({ operation: { partyId: key.partyId } });
  });

  it("refuses previous secrets that are not a short list of distinct full secrets, never quoting one", async () => {
    const other = (index: number) => `${String(index)}${"x".repeat(31)}`;
    const list = "previousSecrets must be a list of at most 3 secrets.";
    const each =
      "Each previous secret must hold at least 32 bytes (a string or Uint8Array).";
    const repeated =
      "previousSecrets must not repeat secret or list a secret twice.";
    for (const [previousSecrets, message] of [
      [null, list],
      [PREVIOUS, list],
      [new Uint8Array(32), list],
      [[1, 2, 3, 4].map(other), list],
      [["short"], each],
      [[undefined], each],
      // eslint-disable-next-line no-sparse-arrays
      [[, PREVIOUS], each],
      [[42], each],
      [[SECRET], repeated],
      [[new TextEncoder().encode(SECRET)], repeated],
      [[PREVIOUS, new TextEncoder().encode(PREVIOUS)], repeated],
    ] as const) {
      await expect(issuerOf({ previousSecrets })).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message,
      });
    }
    await expect(issuerOf({ previousSecrets: [] })).resolves.toBeTypeOf(
      "object",
    );
    await expect(
      issuerOf({ previousSecrets: [1, 2, 3].map(other) }),
    ).resolves.toBeTypeOf("object");
  });
});

describe("prepared-operation lifetime", () => {
  async function issuerWith(clock: { now: number }, ttlMs?: number) {
    return createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      now: () => clock.now,
      ...(ttlMs !== undefined ? { ttlMs } : {}),
    });
  }

  function issueUntil(
    issuer: CantonPrivyOperationIssuer,
    key: Key,
    notAfterMs: number,
  ) {
    return issuer.issue({
      requestId: "request-1",
      purpose: "interactive-submission",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: "global-domain::1220abcd",
      payloadHex: HASH_HEX,
      notAfterMs,
    });
  }

  it("defaults to 5 minutes and caps at 24 hours", () => {
    expect(DEFAULT_PREPARED_TTL_MS).toBe(5 * 60_000);
    expect(MAX_PREPARED_TTL_MS).toBe(24 * 60 * 60_000);
  });

  it("issues for the default lifetime when ttlMs is not given", async () => {
    const issuer = await issuerWith({ now: START });
    const prepared = await issueFor(issuer, await createKey());
    expect(prepared.issuedAt).toBe(new Date(START).toISOString());
    expect(Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt)).toBe(
      DEFAULT_PREPARED_TTL_MS,
    );
  });

  it("accepts a 24-hour lifetime, signable until it expires", async () => {
    const clock = { now: START };
    const issuer = await issuerWith(clock, MAX_PREPARED_TTL_MS);
    const key = await createKey();
    const prepared = await issueFor(issuer, key);
    expect(prepared.expiresAt).toBe(
      new Date(START + MAX_PREPARED_TTL_MS).toISOString(),
    );
    const submission = await submissionFor(key, prepared);
    clock.now = Date.parse(prepared.expiresAt);
    await expect(issuer.verifySubmission(submission)).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
    clock.now = START + MAX_PREPARED_TTL_MS - 60_000;
    await expect(issuer.verifySubmission(submission)).resolves.toMatchObject({
      operation: { operationId: prepared.operationId },
    });
  });

  it("verifies a 24-hour operation on an instance whose own ttlMs is 1 minute", async () => {
    const clock = { now: START };
    const long = await issuerWith(clock, MAX_PREPARED_TTL_MS);
    const short = await issuerWith(clock, 60_000);
    const key = await createKey();
    const prepared = await issueFor(long, key);
    clock.now = START + 23 * 60 * 60_000;
    await expect(
      short.verifySubmission(await submissionFor(key, prepared)),
    ).resolves.toMatchObject({
      operation: { operationId: prepared.operationId },
    });
  });

  it("clamps the expiry to notAfterMs", async () => {
    const issuer = await issuerWith({ now: START }, 60 * 60_000);
    const key = await createKey();
    const clamped = await issueUntil(issuer, key, START + 2 * 60_000);
    expect(clamped.expiresAt).toBe(new Date(START + 2 * 60_000).toISOString());
    // A later bound leaves ttlMs in charge.
    const unclamped = await issueUntil(issuer, key, START + 2 * 60 * 60_000);
    expect(unclamped.expiresAt).toBe(
      new Date(START + 60 * 60_000).toISOString(),
    );
  });

  it("refuses a notAfterMs at or before the issue time, or not finite", async () => {
    const issuer = await issuerWith({ now: START });
    const key = await createKey();
    // At, before, or less than a second after the issue time: no time left to sign (the deadline semantics of the
    // organization wallets' issuer, merged from 0.1.0-rc.14), and nothing issued.
    for (const notAfterMs of [START, START - 1, START + 999]) {
      await expect(issueUntil(issuer, key, notAfterMs)).rejects.toMatchObject({
        code: "SIGNING_REQUEST_EXPIRED",
      });
    }
    for (const notAfterMs of [Number.NaN, Infinity, -Infinity]) {
      await expect(issueUntil(issuer, key, notAfterMs)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
    // A second left is enough.
    await expect(issueUntil(issuer, key, START + 1_000)).resolves.toMatchObject(
      {
        expiresAt: new Date(START + 1_000).toISOString(),
      },
    );
  });

  it("bounds a per-operation ttlMs by maxTtlMs, which defaults to ttlMs and lies between ttlMs and 7 days, a transaction never past 24 hours", async () => {
    const key = await createKey();
    const issue = (issuer: CantonPrivyOperationIssuer, ttlMs: number) =>
      issuer.issue({
        requestId: "request-1",
        purpose: "interactive-submission",
        partyId: key.partyId,
        publicKeyDer: key.publicKeyDer,
        synchronizerId: "global-domain::1220abcd",
        payloadHex: HASH_HEX,
        ttlMs,
      });
    const plain = await issuerWith({ now: START });
    // Without maxTtlMs, no operation may outlive the issuer's own ttlMs.
    await expect(issue(plain, 5 * 60_000 + 1)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    await expect(issue(plain, 999)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    const long = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      now: () => START,
      maxTtlMs: 24 * 60 * 60_000,
    });
    const prepared = await issue(long, 24 * 60 * 60_000);
    expect(prepared.expiresAt).toBe(
      new Date(START + 24 * 60 * 60_000).toISOString(),
    );
    await expect(issue(long, 24 * 60 * 60_000 + 1)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    // Whatever maxTtlMs allows a party topology, a transaction is never issued past 24 hours.
    const longest = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      now: () => START,
      maxTtlMs: 7 * 24 * 60 * 60_000,
    });
    await expect(issue(longest, 24 * 60 * 60_000 + 1)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    for (const maxTtlMs of [60_000, 7 * 24 * 60 * 60_000 + 1, 1.5e6 + 0.5]) {
      await expect(
        createCantonPrivyOperationIssuer({
          audience: "explorer",
          secret: SECRET,
          replayStore: createInMemoryCantonPrivyReplayStore(),
          ttlMs: 2 * 60_000,
          maxTtlMs,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
  });

  it("issues whole-millisecond lifetimes on a fractional clock, never past notAfterMs", async () => {
    const issuer = await issuerWith({ now: START + 0.7 }, 60 * 60_000);
    const key = await createKey();
    const prepared = await issueUntil(issuer, key, START + 2 * 60_000 + 0.2);
    expect(Date.parse(prepared.expiresAt)).toBeLessThanOrEqual(
      START + 2 * 60_000,
    );
    expect(
      Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt),
    ).toBeLessThanOrEqual(2 * 60_000);
  });
});

describe("long-lived topology operations", () => {
  const DAY = 24 * 60 * 60_000;

  it("lets a party topology live up to maxTtlMs (7 days at most), but never a transaction past 24 hours", async () => {
    const clock = { now: START };
    const key = await createKey();
    const issuer = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      maxTtlMs: 7 * DAY,
      now: () => clock.now,
    });
    const topology = await issuer.issue({
      requestId: "party-1",
      purpose: "external-party-topology",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: "global-domain::1220abcd",
      payloadHex: HASH_HEX,
      ttlMs: 7 * DAY,
    });
    expect(Date.parse(topology.expiresAt) - START).toBe(7 * DAY);
    clock.now = START + 6 * DAY;
    await expect(
      issuer.verifySubmission(await submissionFor(key, topology)),
    ).resolves.toBeDefined();
    await expect(
      issuer.issue({
        requestId: "tx-1",
        purpose: "interactive-submission",
        partyId: key.partyId,
        publicKeyDer: key.publicKeyDer,
        synchronizerId: "global-domain::1220abcd",
        payloadHex: HASH_HEX,
        ttlMs: DAY + 1,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      createCantonPrivyOperationIssuer({
        audience: "explorer",
        secret: SECRET,
        replayStore: createInMemoryCantonPrivyReplayStore(),
        maxTtlMs: 7 * DAY + 1,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("verifies a party topology of up to 7 days issued by another instance holding the secret, whatever its own maxTtlMs", async () => {
    const clock = { now: START };
    const key = await createKey();
    const long = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      maxTtlMs: 7 * DAY,
      now: () => clock.now,
    });
    const short = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      now: () => clock.now,
    });
    const topology = await long.issue({
      requestId: "party-1",
      purpose: "external-party-topology",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: "global-domain::1220abcd",
      payloadHex: HASH_HEX,
      ttlMs: 7 * DAY,
    });
    clock.now = START + 6 * DAY;
    await expect(
      short.verifySubmission(await submissionFor(key, topology)),
    ).resolves.toBeDefined();
    // Past its own expiry it is refused, as any operation.
    clock.now = START + 7 * DAY;
    await expect(
      long.verifySubmission(await submissionFor(key, topology)),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
  });

  it("claims the key claimKey gives, so two operations with one operation ID are claimed apart", async () => {
    const clock = { now: START };
    const key = await createKey();
    const claimed: string[] = [];
    const store = createInMemoryCantonPrivyReplayStore();
    const issuer = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: {
        claim: async (input) => {
          claimed.push(input.operationId);
          return store.claim(input);
        },
      },
      claimKey: (operation) =>
        `${operation.operationId}/${operation.requestId}`,
      now: () => clock.now,
    });
    const issue = (requestId: string) =>
      issuer.issue({
        requestId,
        purpose: "external-party-topology",
        partyId: key.partyId,
        publicKeyDer: key.publicKeyDer,
        synchronizerId: "global-domain::1220abcd",
        payloadHex: HASH_HEX,
      });
    const first = await issue("party-1");
    const second = await issue("party-2");
    expect(second.operationId).toBe(first.operationId);
    expect(issuer.claimKeyOf(first)).toBe(`${first.operationId}/party-1`);
    await issuer.close(first, { purpose: "external-party-topology" }, () => {
      // nothing to check
    });
    await expect(
      issuer.verifySubmission(await submissionFor(key, first)),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    await expect(
      issuer.verifySubmission(await submissionFor(key, second)),
    ).resolves.toBeDefined();
    expect(claimed).toEqual([
      `${first.operationId}/party-1`,
      `${first.operationId}/party-1`,
      `${first.operationId}/party-2`,
    ]);
  });

  it("verifies without claiming until claim() is called, then claims once", async () => {
    const clock = { now: START };
    const key = await createKey();
    const store = createInMemoryCantonPrivyReplayStore();
    const issuer = await createCantonPrivyOperationIssuer({
      audience: "explorer",
      secret: SECRET,
      replayStore: store,
      now: () => clock.now,
    });
    const prepared = await issueFor(issuer, key);
    const submission = await submissionFor(key, prepared);
    const first = await issuer.verifyDeferringClaim(submission);
    const second = await issuer.verifyDeferringClaim(submission);
    await expect(
      store.isClaimed!({ operationId: prepared.operationId }),
    ).resolves.toBe(false);
    await first.claim();
    await expect(second.claim()).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
    await expect(issuer.verifySubmission(submission)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
  });
});
