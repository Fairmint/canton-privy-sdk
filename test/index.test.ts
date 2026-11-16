import { describe, expect, it, vi } from "vitest";
import {
  CantonPrivyError,
  base64ToBytes,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  deriveCantonPrivyStableId,
  ed25519PublicKeyBase64ToSolanaAddress,
  ed25519PublicKeyBase64ToStellarAddress,
  normalizeEd25519PublicKeyForCanton,
  normalizePrivySignatureBytes,
  parseCantonPrivyPreparedOperation,
  validateCantonSigningRequest,
  verifyCantonEd25519Signature,
  type CantonEd25519SigningRequest,
  type CantonPrivyPreparedOperation,
} from "../src/index.js";
import {
  createCantonPrivyBrowserClient,
  createCantonPrivyFetchTransport,
  createPrivyBrowserCantonSigner,
} from "../src/browser.js";
import {
  assertPrivyIdentityLinkedSolanaKey,
  ensurePrivyManagedCantonSigner,
  findPrivyIdentityLinkedSolanaKey,
  type PrivyManagedCantonWallet,
} from "../src/server.js";

interface TestEd25519Key {
  readonly publicKeyBase64: string;
  readonly address: string;
  readonly sign: (payloadHex: string) => Promise<Uint8Array>;
}

async function createKey(): Promise<TestEd25519Key> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  const publicKeyBase64 = bytesToBase64(raw);
  return {
    publicKeyBase64,
    address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
    async sign(payloadHex) {
      const payload = Uint8Array.from(
        { length: payloadHex.length / 2 },
        (_, index) =>
          Number.parseInt(payloadHex.slice(index * 2, index * 2 + 2), 16),
      );
      return new Uint8Array(
        await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, payload),
      );
    },
  };
}

async function createAuthorizationKey() {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  return {
    keyRef: "ssm://stage/canton-key",
    publicKeyDerBase64: bytesToBase64(
      new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)),
    ),
  };
}

function requestFor(
  key: TestEd25519Key,
  overrides: Partial<CantonEd25519SigningRequest> = {},
): CantonEd25519SigningRequest {
  const fingerprint = deriveCantonEd25519PublicKeyFingerprint(
    key.publicKeyBase64,
  );
  const payloadHex = "1220" + "ab".repeat(32);
  return {
    operationId: "operation-1",
    purpose: "external-party-topology",
    partyId: `alice::${fingerprint}`,
    publicKeyBase64: normalizeEd25519PublicKeyForCanton(key.publicKeyBase64),
    publicKeyFingerprint: fingerprint,
    synchronizerId: "global-domain::1220synchronizer",
    payloadHex,
    payloadBase64: bytesToBase64(
      Uint8Array.from({ length: payloadHex.length / 2 }, (_, index) =>
        Number.parseInt(payloadHex.slice(index * 2, index * 2 + 2), 16),
      ),
    ),
    issuedAt: "2026-07-09T12:00:00.000Z",
    expiresAt: "2026-07-09T12:05:00.000Z",
    ...overrides,
  };
}

function preparedFor(
  key: TestEd25519Key,
  overrides: Partial<CantonPrivyPreparedOperation> = {},
): CantonPrivyPreparedOperation {
  return {
    protocol: "canton-privy",
    version: 1,
    audience: "fairmint-apiv2",
    requestId: "request-1",
    bindingToken: "opaque-binding-token",
    ...requestFor(key),
    ...overrides,
  };
}

describe("root protocol", () => {
  it("derives stable fingerprints and collision-resistant IDs", async () => {
    const key = await createKey();
    expect(
      deriveCantonEd25519PublicKeyFingerprint(key.publicKeyBase64),
    ).toMatch(/^1220[0-9a-f]{64}$/u);
    expect(deriveCantonPrivyStableId("test", ["ab", "c"])).not.toBe(
      deriveCantonPrivyStableId("test", ["a", "bc"]),
    );
    expect(deriveCantonPrivyStableId("test", ["é"])).toBe(
      deriveCantonPrivyStableId("test", ["é"]),
    );
  });

  it("rejects expired and mismatched signing requests", async () => {
    const key = await createKey();
    expect(() =>
      validateCantonSigningRequest(requestFor(key), {
        publicKeyBase64: key.publicKeyBase64,
        now: () => Date.parse("2026-07-09T12:05:00.000Z"),
      }),
    ).toThrowError(CantonPrivyError);
    expect(() =>
      validateCantonSigningRequest(
        requestFor(key, { partyId: `mallory::${"1220" + "00".repeat(32)}` }),
        {
          publicKeyBase64: key.publicKeyBase64,
          now: () => Date.parse("2026-07-09T12:01:00.000Z"),
        },
      ),
    ).toThrowError(/do not match/u);
    expect(() =>
      validateCantonSigningRequest(
        requestFor(key, {
          issuedAt: "2026-07-10T12:00:00.000Z",
          expiresAt: "2026-07-10T12:05:00.000Z",
        }),
        {
          publicKeyBase64: key.publicKeyBase64,
          now: () => Date.parse("2026-07-09T12:01:00.000Z"),
        },
      ),
    ).toThrowError(/future/u);
    expect(() =>
      validateCantonSigningRequest(requestFor(key, { payloadBase64: "AQ==" }), {
        publicKeyBase64: key.publicKeyBase64,
        now: () => Date.parse("2026-07-09T12:01:00.000Z"),
      }),
    ).toThrowError(/encodings do not match/u);
  });

  it("rejects small-order Ed25519 keys before fingerprinting or verification", async () => {
    const identityKey = new Uint8Array(32);
    identityKey[0] = 1;
    const trivialSignature = new Uint8Array(64);
    trivialSignature[0] = 1;
    const publicKeyBase64 = bytesToBase64(identityKey);

    expect(() =>
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    ).toThrowError(/not safe/u);
    await expect(
      verifyCantonEd25519Signature({
        publicKeyBase64,
        payloadHex: "01",
        signatureBase64: bytesToBase64(trivialSignature),
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("verifies Ed25519 signatures over the exact payload", async () => {
    const key = await createKey();
    const request = requestFor(key);
    const signatureBase64 = bytesToBase64(await key.sign(request.payloadHex));
    await expect(
      verifyCantonEd25519Signature({
        publicKeyBase64: key.publicKeyBase64,
        payloadHex: request.payloadHex,
        signatureBase64,
      }),
    ).resolves.toBe(true);
    await expect(
      verifyCantonEd25519Signature({
        publicKeyBase64: key.publicKeyBase64,
        payloadHex: "1220" + "cd".repeat(32),
        signatureBase64,
      }),
    ).resolves.toBe(false);
  });

  it("parses only the versioned prepared-operation protocol", async () => {
    const key = await createKey();
    expect(parseCantonPrivyPreparedOperation(preparedFor(key)).version).toBe(1);
    expect(() =>
      parseCantonPrivyPreparedOperation({
        ...preparedFor(key),
        version: 2,
      }),
    ).toThrowError(/invalid prepared/u);
  });

  it("rejects malformed and cyclic Privy signature wrappers with typed errors", () => {
    const cyclic: { signature?: unknown } = {};
    cyclic.signature = cyclic;

    for (const response of [cyclic, { signature: "not base64!" }]) {
      expect(() => normalizePrivySignatureBytes(response)).toThrowError(
        expect.objectContaining({
          code: "PRIVY_INVALID_RESPONSE",
          phase: "verify",
        }),
      );
    }
  });
});

describe("browser signer and client", () => {
  it("privy-prompt shows Privy's cancellable modal and verifies the signature", async () => {
    const key = await createKey();
    const signMessage = vi.fn(async ({ message }: { message: Uint8Array }) => ({
      signature: await key.sign(
        Array.from(message, (byte) => byte.toString(16).padStart(2, "0")).join(
          "",
        ),
      ),
    }));
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address, standardWallet: { name: "Embedded" } },
      signMessage,
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Create party",
          description: "Create Alice's party.",
          buttonText: "Approve",
        }),
      },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).resolves.toMatchObject({
      signatureBase64: expect.any(String) as string,
    });
    expect(signMessage).toHaveBeenCalledWith(
      expect.objectContaining({
        options: {
          uiOptions: {
            title: "Create party",
            description: "Create Alice's party.",
            buttonText: "Approve",
            isCancellable: true,
            showWalletUIs: true,
          },
        },
      }),
    );
  });

  it("signs party topology only; transactions go through the CIP-0103 provider", async () => {
    const key = await createKey();
    const signMessage = vi.fn();
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address, standardWallet: { name: "Privy" } },
      signMessage,
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Sign",
          description: "Sign a Canton transaction.",
          buttonText: "Approve",
        }),
      },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await expect(
      signer.signCantonPayload(
        requestFor(key, {
          purpose: "interactive-submission",
          payloadHex: "ab".repeat(32),
          payloadBase64: bytesToBase64(new Uint8Array(32).fill(0xab)),
        }),
      ),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("topology only") as unknown,
    });
    expect(signMessage).not.toHaveBeenCalled();
  });

  it("app-confirm asks the app first, then signs without Privy's UI", async () => {
    const key = await createKey();
    const signMessage = vi.fn(async ({ message }: { message: Uint8Array }) => ({
      signature: await key.sign(
        Array.from(message, (byte) => byte.toString(16).padStart(2, "0")).join(
          "",
        ),
      ),
    }));
    const confirm = vi.fn(async () => true);
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address, standardWallet: { name: "Privy" } },
      signMessage,
      approval: { mode: "app-confirm", confirm },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).resolves.toMatchObject({
      signatureBase64: expect.any(String) as string,
    });
    expect(confirm).toHaveBeenCalledWith(
      expect.objectContaining({ purpose: "external-party-topology" }),
      expect.objectContaining({ signal: expect.any(AbortSignal) as unknown }),
    );
    expect(signMessage).toHaveBeenCalledWith(
      expect.objectContaining({
        options: { uiOptions: { showWalletUIs: false } },
      }),
    );

    confirm.mockResolvedValueOnce(false);
    signMessage.mockClear();
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({ code: "USER_REJECTED" });
    expect(signMessage).not.toHaveBeenCalled();
  });

  it("refuses app-confirm for a wallet that is not the Privy embedded wallet", async () => {
    const key = await createKey();
    expect(() =>
      createPrivyBrowserCantonSigner({
        wallet: { address: key.address, standardWallet: { name: "Phantom" } },
        signMessage: vi.fn(),
        approval: { mode: "app-confirm", confirm: async () => true },
      }),
    ).toThrow(/Privy embedded wallet/u);
  });

  it("rechecks expiry after browser signature verification", async () => {
    const key = await createKey();
    const validNow = Date.parse("2026-07-09T12:01:00.000Z");
    const expiredNow = Date.parse("2026-07-09T12:05:00.000Z");
    let clockReads = 0;
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address },
      signMessage: async ({ message }) => ({
        signature: await key.sign(
          Array.from(message, (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join(""),
        ),
      }),
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Create party",
          description: "Create the requested Canton party.",
          buttonText: "Approve",
        }),
      },
      now: () => (++clockReads < 4 ? validNow : expiredNow),
    });

    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
  });

  it("fails closed on a wrong signature", async () => {
    const key = await createKey();
    const wrong = await createKey();
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address },
      signMessage: async ({ message }) => ({
        signature: await wrong.sign(
          Array.from(message, (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join(""),
        ),
      }),
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Sign",
          description: "Sign it",
          buttonText: "Sign",
        }),
      },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({
      code: "PRIVY_SIGNATURE_INVALID",
    });
  });

  it("rechecks expiry after the user finishes approving", async () => {
    const key = await createKey();
    let now = Date.parse("2026-07-09T12:04:59.000Z");
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address },
      signMessage: async ({ message }) => {
        const signature = await key.sign(
          Array.from(message, (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join(""),
        );
        now = Date.parse("2026-07-09T12:05:00.000Z");
        return { signature };
      },
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Sign",
          description: "Sign the Canton request.",
          buttonText: "Sign",
        }),
      },
      now: () => now,
    });
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
  });

  it("coordinates prepare, approval, and submit without exposing Canton clients", async () => {
    const key = await createKey();
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address },
      signMessage: async ({ message }) => ({
        signature: await key.sign(
          Array.from(message, (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join(""),
        ),
      }),
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Sign",
          description: "Sign it",
          buttonText: "Sign",
        }),
      },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    const prepared = preparedFor(key);
    const transport = {
      prepareParty: vi.fn(async () => prepared),
      submitOperation: vi.fn(async () => ({
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        partyId: prepared.partyId,
        outcome: "created" as const,
        completedAt: "2026-07-09T12:01:01.000Z",
      })),
    };
    const client = createCantonPrivyBrowserClient({
      audience: "fairmint-apiv2",
      signer,
      transport,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await expect(
      client.createParty({ requestId: " request-1 ", partyHint: " alice " }),
    ).resolves.toMatchObject({ outcome: "created" });
    expect(transport.prepareParty).toHaveBeenCalledWith(
      expect.objectContaining({ requestId: "request-1", partyHint: "alice" }),
    );
    expect(transport.submitOperation).toHaveBeenCalledWith(
      expect.objectContaining({
        bindingToken: "opaque-binding-token",
        signatureBase64: expect.any(String) as string,
      }),
    );
  });

  it("rejects a prepared operation that does not match the requested party action", async () => {
    const key = await createKey();
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address },
      signMessage: vi.fn(),
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Create party",
          description: "Create the requested Canton party.",
          buttonText: "Approve",
        }),
      },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    const mismatches: CantonPrivyPreparedOperation[] = [
      preparedFor(key, { requestId: "another-request" }),
      preparedFor(key, { purpose: "interactive-submission" }),
      preparedFor(key, {
        partyId: `bob::${deriveCantonEd25519PublicKeyFingerprint(key.publicKeyBase64)}`,
      }),
    ];

    for (const prepared of mismatches) {
      const client = createCantonPrivyBrowserClient({
        audience: "fairmint-apiv2",
        signer,
        transport: {
          prepareParty: async () => prepared,
          submitOperation: vi.fn(),
        },
        now: () => Date.parse("2026-07-09T12:01:00.000Z"),
      });
      await expect(
        client.prepareParty({ requestId: "request-1", partyHint: "alice" }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
  });

  it("rejects a reserved Canton party separator before preparing", async () => {
    const key = await createKey();
    const prepareParty = vi.fn();
    const client = createCantonPrivyBrowserClient({
      audience: "fairmint-apiv2",
      signer: createPrivyBrowserCantonSigner({
        wallet: { address: key.address },
        signMessage: vi.fn(),
        approval: {
          mode: "privy-prompt",
          prompt: () => ({
            title: "Create party",
            description: "Create the requested Canton party.",
            buttonText: "Approve",
          }),
        },
      }),
      transport: {
        prepareParty,
        submitOperation: vi.fn(),
      },
    });

    await expect(
      client.prepareParty({
        requestId: "request-1",
        partyHint: "alice::reserved",
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(prepareParty).not.toHaveBeenCalled();
  });

  it("rejects a generic submission receipt for a party operation", async () => {
    const key = await createKey();
    const prepared = preparedFor(key);
    const signer = createPrivyBrowserCantonSigner({
      wallet: { address: key.address },
      signMessage: async ({ message }) => ({
        signature: await key.sign(
          Array.from(message, (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join(""),
        ),
      }),
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: "Create party",
          description: "Create the requested Canton party.",
          buttonText: "Approve",
        }),
      },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    const client = createCantonPrivyBrowserClient({
      audience: "fairmint-apiv2",
      signer,
      transport: {
        prepareParty: async () => prepared,
        submitOperation: async () => ({
          operationId: prepared.operationId,
          requestId: prepared.requestId,
          partyId: prepared.partyId,
          outcome: "submitted",
          completedAt: "2026-07-09T12:01:01.000Z",
        }),
      },
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await expect(
      client.createParty({ requestId: "request-1", partyHint: "alice" }),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("validates fetch transport responses", async () => {
    const key = await createKey();
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify(preparedFor(key)), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const transport = createCantonPrivyFetchTransport({
      preparePartyUrl: "/prepare",
      submitOperationUrl: "/submit",
      fetch: fetchMock,
      getHeaders: () => ({ authorization: "Bearer token" }),
    });
    await expect(
      transport.prepareParty({
        audience: "fairmint-apiv2",
        requestId: "request-1",
        partyHint: "alice",
        publicKeyBase64: key.publicKeyBase64,
      }),
    ).resolves.toMatchObject({ operationId: "operation-1" });
    expect(fetchMock).toHaveBeenCalledWith(
      "/prepare",
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({
          authorization: "Bearer token",
        }) as unknown,
      }),
    );
  });
});

describe("server identity", () => {
  it("matches exact linked Solana wallet forms", async () => {
    const key = await createKey();
    const account = {
      type: "wallet",
      chain_type: "solana",
      address: key.address,
    };
    expect(
      findPrivyIdentityLinkedSolanaKey({
        verifiedIdentity: { linked_accounts: JSON.stringify([account]) },
        publicKeyBase64: key.publicKeyBase64,
      }),
    ).toMatchObject({ address: key.address });
    expect(
      assertPrivyIdentityLinkedSolanaKey({
        verifiedIdentity: { linkedAccounts: [account] },
        publicKeyBase64: key.publicKeyBase64,
      }),
    ).toMatchObject({ address: key.address });
  });

  it("rejects an unlinked key", async () => {
    const key = await createKey();
    expect(() =>
      assertPrivyIdentityLinkedSolanaKey({
        verifiedIdentity: { linked_accounts: [] },
        publicKeyBase64: key.publicKeyBase64,
      }),
    ).toThrowError(/not linked/u);
  });
});

describe("managed signer", () => {
  it("stops before wallet access when signer setup is already cancelled", async () => {
    const controller = new AbortController();
    const findWalletByExternalIds = vi.fn();
    controller.abort();

    await expect(
      ensurePrivyManagedCantonSigner({
        resourceKey: "devnet/5n/cancelled-setup",
        chainType: "stellar",
        displayName: "Cancelled setup",
        authorizationKey: {
          keyRef: "unused",
          publicKeyDerBase64: "unused",
        },
        privy: {
          findWalletByExternalIds,
          createWallet: vi.fn(),
          rawSign: vi.fn(),
        },
        policy: {
          id: "managed-canton",
          privyPolicyIds: ["policy-1"],
          authorize: vi.fn(),
        },
        allowCreate: false,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED", phase: "wallet" });
    expect(findWalletByExternalIds).not.toHaveBeenCalled();
  });

  it("rejects malformed P-256 authorization public keys before wallet lookup", async () => {
    const invalidDer = new Uint8Array(91);
    invalidDer.set(base64ToBytes("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"));
    const findWalletByExternalIds = vi.fn();

    await expect(
      ensurePrivyManagedCantonSigner({
        resourceKey: "devnet/5n/invalid-authorization-key",
        chainType: "stellar",
        displayName: "Invalid authorization key",
        authorizationKey: {
          keyRef: "ssm://stage/invalid-canton-key",
          publicKeyDerBase64: bytesToBase64(invalidDer),
        },
        privy: {
          findWalletByExternalIds,
          createWallet: vi.fn(),
          rawSign: vi.fn(),
        },
        policy: {
          id: "managed-canton",
          privyPolicyIds: ["policy-1"],
          authorize: vi.fn(),
        },
        allowCreate: false,
      }),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
    expect(findWalletByExternalIds).not.toHaveBeenCalled();
  });

  it("maps malformed managed-wallet metadata to a typed Privy response error", async () => {
    const authorizationKey = await createAuthorizationKey();
    const malformedWallet = {
      walletId: 42,
      externalId: "wallet-external-id",
      chainType: "stellar",
      address: "invalid",
      publicKeyBase64: "invalid",
      ownerAuthorizationPublicKeyDerBase64: authorizationKey.publicKeyDerBase64,
      policyIds: ["policy-1"],
    } as unknown as PrivyManagedCantonWallet;

    await expect(
      ensurePrivyManagedCantonSigner({
        resourceKey: "devnet/5n/malformed-wallet",
        chainType: "stellar",
        displayName: "Malformed wallet",
        authorizationKey,
        privy: {
          findWalletByExternalIds: async () => malformedWallet,
          createWallet: vi.fn(),
          rawSign: vi.fn(),
        },
        policy: {
          id: "managed-canton",
          privyPolicyIds: ["policy-1"],
          authorize: vi.fn(),
        },
        allowCreate: false,
      }),
    ).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      phase: "wallet",
    });
  });

  it("maps malformed raw-sign responses to a typed Privy response error", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    const signer = await ensurePrivyManagedCantonSigner({
      resourceKey: "devnet/5n/malformed-signature",
      chainType: "stellar",
      displayName: "Malformed signature",
      authorizationKey,
      privy: {
        findWalletByExternalIds: async ({ externalIds }) => ({
          walletId: "wallet-malformed-signature",
          externalId: externalIds[0],
          chainType: "stellar",
          address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
          publicKeyBase64: key.publicKeyBase64,
          ownerAuthorizationPublicKeyDerBase64:
            authorizationKey.publicKeyDerBase64,
          policyIds: ["policy-1"],
        }),
        createWallet: vi.fn(),
        rawSign: async () =>
          ({ signatureHex: 42 }) as unknown as {
            readonly signatureHex: string;
          },
      },
      policy: {
        id: "managed-canton",
        privyPolicyIds: ["policy-1"],
        authorize: async () => ({
          allow: true,
          decisionId: "decision-invalid",
        }),
      },
      allowCreate: false,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });

    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      phase: "verify",
    });
  });

  it("propagates cancellation signals through wallet, policy, and raw-sign adapters", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    const controller = new AbortController();
    const findWalletByExternalIds = vi.fn(async ({ externalIds }) => ({
      walletId: "wallet-signal",
      externalId: externalIds[0],
      chainType: "stellar" as const,
      address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
      publicKeyBase64: key.publicKeyBase64,
      ownerAuthorizationPublicKeyDerBase64: authorizationKey.publicKeyDerBase64,
      policyIds: ["policy-1"] as const,
    }));
    const authorize = vi.fn(async () => ({
      allow: true as const,
      decisionId: "decision-signal",
    }));
    const rawSign = vi.fn(async ({ payloadHex }) => ({
      signatureHex: Array.from(await key.sign(payloadHex), (byte) =>
        byte.toString(16).padStart(2, "0"),
      ).join(""),
    }));
    const signer = await ensurePrivyManagedCantonSigner({
      resourceKey: "devnet/5n/signal",
      chainType: "stellar",
      displayName: "Signal propagation",
      authorizationKey,
      privy: {
        findWalletByExternalIds,
        createWallet: vi.fn(),
        rawSign,
      },
      policy: {
        id: "managed-canton",
        privyPolicyIds: ["policy-1"],
        authorize,
      },
      allowCreate: false,
      signal: controller.signal,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await signer.signCantonPayload(requestFor(key), {
      signal: controller.signal,
    });

    expect(findWalletByExternalIds).toHaveBeenCalledWith(
      expect.objectContaining({ signal: controller.signal }),
    );
    expect(authorize).toHaveBeenCalledWith(expect.any(Object), {
      signal: controller.signal,
    });
    expect(rawSign).toHaveBeenCalledWith(
      expect.objectContaining({ signal: controller.signal }),
    );
  });

  it("rejects an already-cancelled signing request before policy evaluation", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    const authorize = vi.fn();
    const rawSign = vi.fn();
    const signer = await ensurePrivyManagedCantonSigner({
      resourceKey: "devnet/5n/cancelled-signing",
      chainType: "stellar",
      displayName: "Cancelled signing",
      authorizationKey,
      privy: {
        findWalletByExternalIds: async ({ externalIds }) => ({
          walletId: "wallet-cancelled-signing",
          externalId: externalIds[0],
          chainType: "stellar",
          address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
          publicKeyBase64: key.publicKeyBase64,
          ownerAuthorizationPublicKeyDerBase64:
            authorizationKey.publicKeyDerBase64,
          policyIds: ["policy-1"],
        }),
        createWallet: vi.fn(),
        rawSign,
      },
      policy: {
        id: "managed-canton",
        privyPolicyIds: ["policy-1"],
        authorize,
      },
      allowCreate: false,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    const controller = new AbortController();
    controller.abort();

    await expect(
      signer.signCantonPayload(requestFor(key), {
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED", phase: "policy" });
    expect(authorize).not.toHaveBeenCalled();
    expect(rawSign).not.toHaveBeenCalled();
  });

  it("finds or creates idempotently, applies policy, signs, and verifies", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    let storedWallet: PrivyManagedCantonWallet | null = null;
    const createWallet = vi.fn(async (input: { externalId: string }) => {
      storedWallet = {
        walletId: "wallet-1",
        externalId: input.externalId,
        chainType: "stellar",
        address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
        publicKeyBase64: key.publicKeyBase64,
        ownerAuthorizationPublicKeyDerBase64:
          authorizationKey.publicKeyDerBase64,
        policyIds: ["policy-1"],
      };
      return storedWallet;
    });
    const rawSign = vi.fn(async (input: { payloadHex: string }) => ({
      signatureHex: Array.from(await key.sign(input.payloadHex), (byte) =>
        byte.toString(16).padStart(2, "0"),
      ).join(""),
    }));
    const adapter = {
      findWalletByExternalIds: vi.fn(async () => storedWallet),
      createWallet,
      rawSign,
    };
    const policy = {
      id: "managed-canton",
      privyPolicyIds: ["policy-1"] as const,
      authorize: vi.fn(async () => ({
        allow: true as const,
        decisionId: "decision-1",
      })),
    };
    const options = {
      resourceKey: "devnet/5n/user-1",
      chainType: "stellar" as const,
      displayName: "User 1 Canton wallet",
      authorizationKey,
      privy: adapter,
      policy,
      allowCreate: true,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    };
    const signer = await ensurePrivyManagedCantonSigner(options);
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).resolves.toMatchObject({ signatureBase64: expect.any(String) as string });
    expect(rawSign).toHaveBeenCalledWith(
      expect.objectContaining({
        authorizationKeyRef: "ssm://stage/canton-key",
        idempotencyKey: expect.stringMatching(/^privy_raw_sign_/u) as unknown,
      }),
    );

    const resumed = await ensurePrivyManagedCantonSigner(options);
    expect(resumed.wallet.walletId).toBe("wallet-1");
    expect(resumed.publicKeyBase64).toBe(
      normalizeEd25519PublicKeyForCanton(key.publicKeyBase64),
    );
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("denies before rawSign for an exactly recovered wallet", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    const rawSign = vi.fn();
    const adapter = {
      findWalletByExternalIds: vi.fn(
        async ({ externalIds }: { externalIds: readonly string[] }) => ({
          walletId: "wallet-2",
          externalId: externalIds[0] ?? "",
          chainType: "stellar" as const,
          address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
          publicKeyBase64: key.publicKeyBase64,
          ownerAuthorizationPublicKeyDerBase64:
            authorizationKey.publicKeyDerBase64,
          policyIds: ["policy-1"] as const,
        }),
      ),
      createWallet: vi.fn(),
      rawSign,
    };
    const signer = await ensurePrivyManagedCantonSigner({
      resourceKey: "devnet/5n/user-2",
      chainType: "stellar",
      displayName: "User 2 Canton wallet",
      authorizationKey,
      privy: adapter,
      policy: {
        id: "managed-canton",
        privyPolicyIds: ["policy-1"],
        authorize: async () => ({ allow: false, reason: "not approved" }),
      },
      allowCreate: false,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(rawSign).not.toHaveBeenCalled();
    expect(adapter.createWallet).not.toHaveBeenCalled();
  });

  it("never creates a replacement wallet for a legacy recovery", async () => {
    const authorizationKey = await createAuthorizationKey();
    const createWallet = vi.fn();
    await expect(
      ensurePrivyManagedCantonSigner({
        resourceKey: "devnet/5n/legacy-user",
        chainType: "stellar",
        displayName: "Legacy Canton wallet",
        authorizationKey,
        privy: {
          findWalletByExternalIds: async () => null,
          createWallet,
          rawSign: vi.fn(),
        },
        policy: {
          id: "managed-canton",
          privyPolicyIds: ["policy-1"],
          authorize: vi.fn(),
        },
        legacyExternalIds: ["legacy-wallet-id"],
        allowCreate: false,
      }),
    ).rejects.toMatchObject({ code: "MANAGED_WALLET_REQUIRES_RECOVERY" });
    expect(createWallet).not.toHaveBeenCalled();
  });

  it("rechecks expiry after policy evaluation before raw signing", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    const rawSign = vi.fn();
    let now = Date.parse("2026-07-09T12:01:00.000Z");
    const signer = await ensurePrivyManagedCantonSigner({
      resourceKey: "devnet/5n/user-3",
      chainType: "stellar",
      displayName: "User 3 Canton wallet",
      authorizationKey,
      privy: {
        findWalletByExternalIds: async ({ externalIds }) => ({
          walletId: "wallet-3",
          externalId: externalIds[0],
          chainType: "stellar",
          address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
          publicKeyBase64: key.publicKeyBase64,
          ownerAuthorizationPublicKeyDerBase64:
            authorizationKey.publicKeyDerBase64,
          policyIds: ["policy-1"],
        }),
        createWallet: vi.fn(),
        rawSign,
      },
      policy: {
        id: "managed-canton",
        privyPolicyIds: ["policy-1"],
        authorize: async () => {
          now = Date.parse("2026-07-09T12:05:00.000Z");
          return { allow: true, decisionId: "late-decision" };
        },
      },
      allowCreate: false,
      now: () => now,
    });
    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    expect(rawSign).not.toHaveBeenCalled();
  });

  it("rejects a signature when the request expires during raw signing", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    let now = Date.parse("2026-07-09T12:01:00.000Z");
    const signer = await ensurePrivyManagedCantonSigner({
      resourceKey: "devnet/5n/user-4",
      chainType: "stellar",
      displayName: "User 4 Canton wallet",
      authorizationKey,
      privy: {
        findWalletByExternalIds: async ({ externalIds }) => ({
          walletId: "wallet-4",
          externalId: externalIds[0],
          chainType: "stellar",
          address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
          publicKeyBase64: key.publicKeyBase64,
          ownerAuthorizationPublicKeyDerBase64:
            authorizationKey.publicKeyDerBase64,
          policyIds: ["policy-1"],
        }),
        createWallet: vi.fn(),
        rawSign: async ({ payloadHex }) => {
          const signatureHex = Array.from(await key.sign(payloadHex), (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join("");
          now = Date.parse("2026-07-09T12:05:00.000Z");
          return { signatureHex };
        },
      },
      policy: {
        id: "managed-canton",
        privyPolicyIds: ["policy-1"],
        authorize: async () => ({ allow: true, decisionId: "decision-4" }),
      },
      allowCreate: false,
      now: () => now,
    });

    await expect(
      signer.signCantonPayload(requestFor(key)),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
  });

  it("rejects a signature when raw signing is aborted in flight", async () => {
    const key = await createKey();
    const authorizationKey = await createAuthorizationKey();
    const controller = new AbortController();
    const signer = await ensurePrivyManagedCantonSigner({
      resourceKey: "devnet/5n/user-5",
      chainType: "stellar",
      displayName: "User 5 Canton wallet",
      authorizationKey,
      privy: {
        findWalletByExternalIds: async ({ externalIds }) => ({
          walletId: "wallet-5",
          externalId: externalIds[0],
          chainType: "stellar",
          address: ed25519PublicKeyBase64ToStellarAddress(key.publicKeyBase64),
          publicKeyBase64: key.publicKeyBase64,
          ownerAuthorizationPublicKeyDerBase64:
            authorizationKey.publicKeyDerBase64,
          policyIds: ["policy-1"],
        }),
        createWallet: vi.fn(),
        rawSign: async ({ payloadHex }) => {
          const signatureHex = Array.from(await key.sign(payloadHex), (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join("");
          controller.abort();
          return { signatureHex };
        },
      },
      policy: {
        id: "managed-canton",
        privyPolicyIds: ["policy-1"],
        authorize: async () => ({ allow: true, decisionId: "decision-5" }),
      },
      allowCreate: false,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
    });

    await expect(
      signer.signCantonPayload(requestFor(key), { signal: controller.signal }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
  });
});
