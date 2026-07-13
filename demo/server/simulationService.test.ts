import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  InMemoryAuthorizationKeyStore,
  InMemoryPrivyAdapter,
} from "./inMemoryPrivy.js";
import { SimulationRuntime } from "./runtime.js";
import {
  CantonSimulationService,
  SIMULATION_AUDIENCE,
  decodeSimulationPathname,
} from "./simulationService.js";

function createUserKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKey,
    publicKeyBase64: publicKey
      .export({ type: "spki", format: "der" })
      .toString("base64"),
  };
}

function signPrepared(
  privateKey: ReturnType<typeof createUserKey>["privateKey"],
  payloadHex: string,
): string {
  return sign(null, Buffer.from(payloadHex, "hex"), privateKey).toString(
    "base64",
  );
}

describe("CantonSimulationService", () => {
  it("verifies a browser signature and replays the same receipt", async () => {
    const service = new CantonSimulationService();
    const key = createUserKey();
    const prepared = service.prepareParty({
      audience: SIMULATION_AUDIENCE,
      requestId: "browser-party-1",
      partyHint: "browser-party",
      publicKeyBase64: key.publicKeyBase64,
      controlMode: "browser",
    });
    const signatureBase64 = signPrepared(key.privateKey, prepared.payloadHex);
    const submission = {
      operationId: prepared.operationId,
      requestId: prepared.requestId,
      bindingToken: prepared.bindingToken,
      publicKeyBase64: key.publicKeyBase64,
      signatureBase64,
    };

    const first = await service.submit(submission);
    const replay = await service.submit(submission);

    expect(first.outcome).toBe("created");
    expect(replay).toStrictEqual(first);
    expect(service.getState().parties).toHaveLength(1);
  });

  it("rejects an invalid browser signature", async () => {
    const service = new CantonSimulationService();
    const key = createUserKey();
    const prepared = service.prepareParty({
      audience: SIMULATION_AUDIENCE,
      requestId: "browser-party-2",
      partyHint: "browser-party",
      publicKeyBase64: key.publicKeyBase64,
      controlMode: "browser",
    });

    await expect(
      service.submit({
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyBase64: key.publicKeyBase64,
        signatureBase64: Buffer.alloc(64).toString("base64"),
      }),
    ).rejects.toThrow("rejected the Ed25519 signature");
    expect(service.getState().parties).toHaveLength(0);
  });

  it("rejects reuse of a request ID with different inputs", () => {
    const service = new CantonSimulationService();
    const key = createUserKey();
    const input = {
      audience: SIMULATION_AUDIENCE,
      requestId: "shared-request",
      partyHint: "first-party",
      publicKeyBase64: key.publicKeyBase64,
      controlMode: "browser" as const,
    };
    service.prepareParty(input);

    expect(() =>
      service.prepareParty({ ...input, partyHint: "second-party" }),
    ).toThrow("already used with different inputs");
  });

  it("rechecks expiry after async signature verification", async () => {
    const preparedAt = Date.parse("2031-04-05T06:07:08.000Z");
    let now = preparedAt;
    const service = new CantonSimulationService({
      now: () => now,
      verifySignature: async () => {
        now = preparedAt + 5 * 60_000 + 1;
        return true;
      },
    });
    const key = createUserKey();
    const prepared = service.prepareParty({
      audience: SIMULATION_AUDIENCE,
      requestId: "expires-during-verification",
      partyHint: "browser-party",
      publicKeyBase64: key.publicKeyBase64,
      controlMode: "browser",
    });

    await expect(
      service.submit({
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyBase64: key.publicKeyBase64,
        signatureBase64: "unused-by-injected-verifier",
      }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    expect(service.getState().parties).toHaveLength(0);
  });

  it("maps malformed request URL encoding to a client error", () => {
    expect(() => decodeSimulationPathname("/%zz")).toThrow(
      "request URL is malformed",
    );
    try {
      decodeSimulationPathname("/%zz");
    } catch (error) {
      expect(error).toMatchObject({ status: 400 });
    }
  });
});

describe("InMemoryPrivyAdapter", () => {
  it("fails closed when an existing external ID has different metadata", async () => {
    const authorizationKeys = new InMemoryAuthorizationKeyStore();
    const adapter = new InMemoryPrivyAdapter(authorizationKeys);
    const authorizationKey = authorizationKeys.get();
    const input = {
      externalId: "managed-wallet-1",
      chainType: "solana" as const,
      displayName: "Managed wallet",
      ownerAuthorizationPublicKeyDerBase64: authorizationKey.publicKeyDerBase64,
      policyIds: ["policy-1"] as const,
      idempotencyKey: "create-wallet-1",
    };
    await adapter.createWallet(input);

    await expect(
      adapter.createWallet({
        ...input,
        chainType: "stellar",
        idempotencyKey: "create-wallet-2",
      }),
    ).rejects.toThrow("metadata conflict");
    await expect(
      adapter.createWallet({
        ...input,
        ownerAuthorizationPublicKeyDerBase64: "different-owner",
        idempotencyKey: "create-wallet-3",
      }),
    ).rejects.toThrow("metadata conflict");
  });
});

describe("SimulationRuntime", () => {
  it("uses the injected clock for both managed preparation and signing", async () => {
    const now = Date.parse("2031-04-05T06:07:08.000Z");
    const runtime = new SimulationRuntime({ now: () => now });

    const created = await runtime.createManagedParty({
      requestId: "managed-fixed-clock",
      partyHint: "managed-party",
    });

    expect(created.prepared.issuedAt).toBe("2031-04-05T06:07:08.000Z");
    expect(created.receipt.completedAt).toBe("2031-04-05T06:07:08.000Z");
  });

  it("runs managed party and note signing through policy and rawSign", async () => {
    const runtime = new SimulationRuntime();
    const created = await runtime.createManagedParty({
      requestId: "managed-party-1",
      partyHint: "managed-party",
    });
    const replay = await runtime.createManagedParty({
      requestId: "managed-party-1",
      partyHint: "managed-party",
    });
    const noted = await runtime.recordManagedNote({
      requestId: "managed-note-1",
      partyId: created.receipt.partyId,
      note: "Approved by the local managed policy.",
    });

    expect(created.receipt.outcome).toBe("created");
    expect(replay.receipt).toStrictEqual(created.receipt);
    expect(noted.receipt.outcome).toBe("submitted");
    expect(runtime.getState().parties).toHaveLength(1);
    expect(runtime.getState().notes).toHaveLength(1);
  });

  it("resets simulated Canton state and managed Privy state", async () => {
    const runtime = new SimulationRuntime();
    const first = await runtime.createManagedParty({
      requestId: "managed-before-reset",
      partyHint: "managed-party",
    });
    expect(runtime.reset()).toMatchObject({
      parties: [],
      notes: [],
      operationCount: 0,
    });

    const second = await runtime.createManagedParty({
      requestId: "managed-after-reset",
      partyHint: "managed-party",
    });
    expect(second.signer.walletId).not.toBe(first.signer.walletId);
  });
});
