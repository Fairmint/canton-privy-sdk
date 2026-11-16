import { describe, expect, it } from "vitest";
import {
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  ed25519PublicKeyBase64ToSolanaAddress,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
} from "../src/index.js";
import {
  createCantonPrivyBrowserClient,
  createCantonPrivyFetchTransport,
  createPrivyBrowserCantonSigner,
  type CantonPrivyBrowserTransport,
} from "../src/browser.js";
import {
  createCantonPrivyOperationIssuer,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyOperationIssuer,
} from "../src/server.js";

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
    address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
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
    const withoutState = await issuer.issue({
      ...base,
      requestId: "no-state",
    });
    const verifiedWithout = await issuer.verifySubmission(
      await submissionFor(key, withoutState),
    );
    expect(verifiedWithout.state).toBeUndefined();
  });

  it("derives the same operation ID for the same request and payload", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const first = await issueFor(issuer, key);
    clock.now += 1_000;
    expect((await issueFor(issuer, key)).operationId).toBe(first.operationId);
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

describe("browser transaction client", () => {
  async function setup(
    overrides: {
      readonly prepare?: (
        prepared: CantonPrivyPreparedOperation,
      ) => CantonPrivyPreparedOperation;
      readonly receipt?: Partial<CantonPrivyOperationReceipt>;
    } = {},
  ) {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    const prompts: string[] = [];
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address },
      signMessage: async ({ message, options }) => {
        prompts.push(options.uiOptions.title);
        return { signature: await key.sign(message) };
      },
      prompt: (request) => ({
        title: `Approve ${String(request.context?.action)}`,
        description: "Sign the prepared Canton transaction.",
        buttonText: "Approve",
      }),
      now: () => clock.now,
    });
    const transport: CantonPrivyBrowserTransport = {
      prepareParty: () => Promise.reject(new Error("unused")),
      async prepareTransaction(input) {
        const prepared = await issuer.issue({
          requestId: input.requestId,
          purpose: "interactive-submission",
          partyId: input.partyId,
          publicKeyBase64: input.publicKeyBase64,
          synchronizerId: "global-domain::1220abcd",
          payloadHex: HASH_HEX,
          context: { action: String(input.intent.action) },
        });
        return overrides.prepare ? overrides.prepare(prepared) : prepared;
      },
      async submitOperation(input) {
        const { operation } = await issuer.verifySubmission(input);
        return {
          operationId: operation.operationId,
          requestId: operation.requestId,
          partyId: operation.partyId,
          outcome: "submitted",
          completedAt: new Date(clock.now).toISOString(),
          result: { updateId: "update-1" },
          ...overrides.receipt,
        };
      },
    };
    const client = createCantonPrivyBrowserClient({
      audience: "explorer",
      signer,
      transport,
      now: () => clock.now,
    });
    return { client, key, prompts };
  }

  it("prepares, approves in Privy, and submits a transaction", async () => {
    const { client, key, prompts } = await setup();
    const receipt = await client.submitTransaction({
      requestId: "request-1",
      partyId: key.partyId,
      intent: { action: "accept-mint-offer", contractId: "00abc" },
    });
    expect(receipt).toMatchObject({
      outcome: "submitted",
      partyId: key.partyId,
      result: { updateId: "update-1" },
    });
    expect(prompts).toEqual(["Approve accept-mint-offer"]);
  });

  it("rejects a prepared transaction for another party or purpose", async () => {
    const other = await createKey();
    const { client, key } = await setup({
      prepare: (prepared) => ({ ...prepared, partyId: other.partyId }),
    });
    await expect(
      client.prepareTransaction({
        requestId: "request-1",
        partyId: key.partyId,
        intent: { action: "x" },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });

    const topology = await setup({
      prepare: (prepared) => ({
        ...prepared,
        purpose: "external-party-topology",
      }),
    });
    await expect(
      topology.client.prepareTransaction({
        requestId: "request-1",
        partyId: topology.key.partyId,
        intent: { action: "x" },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("rejects a party receipt for a transaction", async () => {
    const { client, key } = await setup({ receipt: { outcome: "created" } });
    await expect(
      client.submitTransaction({
        requestId: "request-1",
        partyId: key.partyId,
        intent: { action: "x" },
      }),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("calls prepareTransaction as a method of the transport", async () => {
    const clock = { now: START };
    const issuer = await issuerAt(clock);
    const key = await createKey();
    class ClassTransport implements CantonPrivyBrowserTransport {
      private readonly synchronizerId = "global-domain::1220abcd";
      prepareParty(): Promise<CantonPrivyPreparedOperation> {
        return Promise.reject(new Error("unused"));
      }
      prepareTransaction(input: {
        readonly requestId: string;
        readonly partyId: string;
        readonly publicKeyBase64: string;
      }): Promise<CantonPrivyPreparedOperation> {
        return issuer.issue({
          requestId: input.requestId,
          purpose: "interactive-submission",
          partyId: input.partyId,
          publicKeyBase64: input.publicKeyBase64,
          synchronizerId: this.synchronizerId,
          payloadHex: HASH_HEX,
        });
      }
      submitOperation(): Promise<CantonPrivyOperationReceipt> {
        return Promise.reject(new Error("unused"));
      }
    }
    const client = createCantonPrivyBrowserClient({
      audience: "explorer",
      signer: createPrivyBrowserCantonSigner({
        wallet: { address: key.address },
        signMessage: async () => ({}),
        prompt: () => ({ title: "t", description: "d", buttonText: "b" }),
        now: () => clock.now,
      }),
      transport: new ClassTransport(),
      now: () => clock.now,
    });
    await expect(
      client.prepareTransaction({
        requestId: "r",
        partyId: key.partyId,
        intent: {},
      }),
    ).resolves.toMatchObject({ synchronizerId: "global-domain::1220abcd" });
  });

  it("fails clearly when the transport cannot prepare transactions", async () => {
    const key = await createKey();
    const client = createCantonPrivyBrowserClient({
      audience: "explorer",
      signer: createPrivyBrowserCantonSigner({
        wallet: { address: key.address },
        signMessage: async () => ({}),
        prompt: () => ({ title: "t", description: "d", buttonText: "b" }),
      }),
      transport: createCantonPrivyFetchTransport({
        preparePartyUrl: "/party",
        submitOperationUrl: "/submit",
        fetch: () => Promise.reject(new Error("unused")),
      }),
    });
    await expect(
      client.prepareTransaction({
        requestId: "r",
        partyId: key.partyId,
        intent: {},
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("posts the intent and surfaces the backend's error message", async () => {
    const key = await createKey();
    const calls: { url: string; body: unknown }[] = [];
    const transport = createCantonPrivyFetchTransport({
      preparePartyUrl: "/party",
      prepareTransactionUrl: "/transaction",
      submitOperationUrl: "/submit",
      fetch: async (url, init) => {
        calls.push({
          url: String(url),
          body: JSON.parse(String(init?.body)) as unknown,
        });
        return new Response(
          JSON.stringify({ error: "The mint offer has expired." }),
          { status: 409 },
        );
      },
    });
    await expect(
      transport.prepareTransaction?.({
        audience: "explorer",
        requestId: "r",
        partyId: key.partyId,
        publicKeyBase64: key.publicKeyBase64,
        intent: { action: "accept-mint-offer" },
      }),
    ).rejects.toThrow(
      "The Canton application API rejected the request (409): The mint offer has expired.",
    );
    expect(calls).toEqual([
      {
        url: "/transaction",
        body: {
          audience: "explorer",
          requestId: "r",
          partyId: key.partyId,
          publicKeyBase64: key.publicKeyBase64,
          intent: { action: "accept-mint-offer" },
        },
      },
    ]);
  });
});
