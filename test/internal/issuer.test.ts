import { describe, expect, it } from "vitest";
import {
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  type CantonPrivyPreparedOperation,
} from "../../src/index.js";
import { createInMemoryCantonPrivyReplayStore } from "../../src/server.js";
import {
  createCantonPrivyOperationIssuer,
  type CantonPrivyOperationIssuer,
} from "../../src/internal/issuer.js";

const SECRET = "test-binding-secret-with-32-bytes!!";
const START = Date.parse("2026-11-13T12:00:00.000Z");
const HASH_HEX = "ab".repeat(32);

async function createKey() {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKeyBase64 = bytesToBase64(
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
    publicKeyBase64,
    address: deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    partyId: `alice::${deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)}`,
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
    publicKeyBase64: key.publicKeyBase64,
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
    publicKeyBase64: key.publicKeyBase64,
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
      protocol: "canton-privy",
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
        publicKeyBase64: key.publicKeyBase64,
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
      publicKeyBase64: key.publicKeyBase64,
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
      publicKeyBase64: key.publicKeyBase64,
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
      publicKeyBase64: key.publicKeyBase64,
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
        ttlMs: 16 * 60_000,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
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
      publicKeyBase64: key.publicKeyBase64,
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
        publicKeyBase64: key.publicKeyBase64,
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
        publicKeyBase64: key.publicKeyBase64,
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
