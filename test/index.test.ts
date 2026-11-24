import { describe, expect, it, vi } from "vitest";
import {
  CantonPrivyCip103Error,
  CantonPrivyError,
  base64ToBytes,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  deriveCantonPrivyStableId,
  describeCantonPrivySigningIntent,
  ed25519PublicKeyBase64ToSolanaAddress,
  normalizeEd25519PublicKeyForCanton,
  normalizePrivySignatureBytes,
  verifyCantonEd25519Signature,
  type CantonPrivyApprovalPrompt,
  type CantonPrivyCip103Client,
  type CantonPrivyPreparedOperation,
  type CantonPrivySigningIntent,
} from "../src/index.js";
import {
  validateCantonSigningRequest,
  type CantonEd25519SigningRequest,
} from "../src/internal/signing.js";
import { parseCantonPrivyPreparedOperation } from "../src/internal/operation.js";
import {
  createCantonPrivyFetchClient,
  onboardCantonPrivyParty as onboardUserSignedParty,
  type CantonPrivyApproval,
} from "../src/browser.js";
import {
  assertPrivyIdentityLinkedSolanaKey,
  findPrivyIdentityLinkedSolanaKey,
  onboardCantonPrivyParty as onboardManagedParty,
  type PrivyManagedWalletRecord,
  type PrivyManagedWalletAdapter,
} from "../src/server.js";
import {
  AUDIENCE,
  allowAllPolicy,
  createAuthorizationKey as createTestAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  createTestBackend,
  createTestPartyLedger,
  managedWallet,
  type TestAuth,
} from "./support.js";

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

  it.each([
    // The eight small-order points (multiples 0..7 of an order-8 point): the order-8 c7176a…037a and both sign
    // encodings were missed or mistyped before rc.12.
    "0100000000000000000000000000000000000000000000000000000000000000",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  ])(
    "refuses the small-order key %s, raw and DER, as INVALID_SIGNING_REQUEST",
    async (hex) => {
      const raw = Uint8Array.from(hex.match(/../gu) ?? [], (byte) =>
        Number.parseInt(byte, 16),
      );
      const der = new Uint8Array([
        0x30,
        0x2a,
        0x30,
        0x05,
        0x06,
        0x03,
        0x2b,
        0x65,
        0x70,
        0x03,
        0x21,
        0x00,
        ...raw,
      ]);
      for (const publicKeyBase64 of [bytesToBase64(raw), bytesToBase64(der)]) {
        expect(() =>
          deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
        ).toThrowError(
          expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
        );
        expect(() =>
          deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
        ).toThrowError(CantonPrivyError);
        await expect(
          verifyCantonEd25519Signature({
            publicKeyBase64,
            payloadHex: "01",
            signatureBase64: bytesToBase64(new Uint8Array(64)),
          }),
        ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
      }
    },
  );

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

const MANAGED: TestAuth = { type: "managed", publicKeyBase64: "" };

/** A backend served over the fetch client, as a browser reaches it. */
async function userSignedSetup(
  options: {
    readonly name?: string;
    readonly approval?: CantonPrivyApproval;
    readonly now?: () => number;
    readonly sign?: (message: Uint8Array) => Promise<Uint8Array>;
    readonly client?: (
      inner: CantonPrivyCip103Client,
    ) => CantonPrivyCip103Client;
    readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
  } = {},
) {
  const key = await createEd25519Key();
  const { backend, partyLedger } = await createTestBackend({
    ...(options.now ? { now: options.now } : {}),
    ...(options.partyLedger ? { partyLedger: options.partyLedger } : {}),
  });
  const inner = createCantonPrivyFetchClient({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const response = await backend.handle(JSON.parse(String(init?.body)), {
        type: "session",
      });
      return new Response(JSON.stringify(response.body), {
        status: response.status,
      });
    },
  });
  const signMessage = vi.fn(
    async (input: {
      readonly message: Uint8Array;
      readonly options: { readonly uiOptions: unknown };
    }) => ({
      signature: await (options.sign ?? key.sign)(input.message),
    }),
  );
  const wallet = {
    kind: "user-signed" as const,
    privyWallet: {
      address: key.address,
      standardWallet: { name: options.name ?? "Privy" },
    },
    signMessage,
    approval: options.approval ?? {
      mode: "privy-prompt" as const,
      prompt: describeCantonPrivySigningIntent,
    },
  };
  const onboard = (input: { requestId?: string; partyHint?: string } = {}) =>
    onboardUserSignedParty({
      wallet,
      audience: AUDIENCE,
      backend: options.client ? options.client(inner) : inner,
      requestId: input.requestId ?? "request-1",
      partyHint: input.partyHint ?? "alice",
      ...(options.now ? { now: options.now } : {}),
    });
  return { key, wallet, signMessage, partyLedger, onboard };
}

describe("user-signed onboarding", () => {
  it("privy-prompt shows Privy's cancellable modal, verifies the signature and allocates the party", async () => {
    const { key, signMessage, partyLedger, onboard } = await userSignedSetup();
    const result = await onboard();
    expect(result).toMatchObject({
      walletKind: "user-signed",
      partyId: key.partyId,
      publicKeyBase64: normalizeEd25519PublicKeyForCanton(key.publicKeyBase64),
      outcome: "created",
      receipt: { partyId: key.partyId, outcome: "created" },
    });
    expect(signMessage.mock.calls[0]?.[0].options.uiOptions).toEqual({
      title: "Create Canton party",
      description: expect.stringContaining(key.partyId) as string,
      buttonText: "Create party",
      isCancellable: true,
      showWalletUIs: true,
    });
    expect(partyLedger.allocate).toHaveBeenCalledWith(
      expect.objectContaining({
        partyId: key.partyId,
        publicKeyFingerprint: key.fingerprint,
        topologyTransactions: ["dG9wb2xvZ3k="],
      }),
    );
    await expect(onboard({ requestId: "request-2" })).resolves.toMatchObject({
      outcome: "already-existed",
    });
  });

  it("passes the prompt to Privy's modal unchanged: no trim, collapse or cut", async () => {
    const description = "  Create a party.\n\nMessage: hi\\u{A}\n \t";
    const { signMessage, onboard } = await userSignedSetup({
      approval: {
        mode: "privy-prompt",
        prompt: () => ({
          title: " Create party ",
          description,
          buttonText: "Create  party\n",
        }),
      },
    });
    await onboard();
    expect(signMessage.mock.calls[0]?.[0].options.uiOptions).toEqual({
      title: " Create party ",
      description,
      buttonText: "Create  party\n",
      isCancellable: true,
      showWalletUIs: true,
    });
  });

  it("refuses a prompt field that is missing or only whitespace, and signs nothing", async () => {
    for (const bad of [
      { title: "T", description: " \n\t", buttonText: "B" },
      { title: "", description: "D", buttonText: "B" },
      { title: "T", description: "D" },
    ]) {
      const { signMessage, onboard } = await userSignedSetup({
        approval: {
          mode: "privy-prompt",
          prompt: () => bad as CantonPrivyApprovalPrompt,
        },
      });
      await expect(onboard()).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
      expect(signMessage).not.toHaveBeenCalled();
    }
  });

  it("keeps a message's trailing line break visible in the description Privy shows", () => {
    const descriptionOf = (message: string) =>
      describeCantonPrivySigningIntent({
        kind: "message",
        partyId: "alice::1220" + "a".repeat(64),
        message,
      } as unknown as CantonPrivySigningIntent).description;
    const plain = descriptionOf("hello");
    const newline = descriptionOf("hello\n");
    const space = descriptionOf("hello ");
    expect(plain.endsWith("Message: hello")).toBe(true);
    expect(newline.endsWith("Message: hello\\u{A}")).toBe(true);
    expect(space.endsWith("Message: hello\\u{20}")).toBe(true);
    // Even a UI that trims what it shows cannot make them read the same.
    expect(new Set([plain, newline, space].map((d) => d.trim())).size).toBe(3);
  });

  it("reports an allocation whose response was lost as outcome unknown, and a retry as already-existed", async () => {
    // The same multi-hash for the same party, so the retry is the same operation (and signature) as the lost one.
    let lose = true;
    const { key, partyLedger, onboard } = await userSignedSetup({
      partyLedger: createTestPartyLedger({ deterministicMultiHash: true }),
      client: (inner) => ({
        call: async (op, account, params, options) => {
          const result = await inner.call(op, account, params, options);
          if (op === "allocateParty" && lose) {
            lose = false;
            throw new Error("connection reset");
          }
          return result;
        },
      }),
    });
    await expect(onboard()).rejects.toMatchObject({
      code: -32002,
      data: { partyId: key.partyId },
    });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    await expect(onboard({ requestId: "request-2" })).resolves.toMatchObject({
      partyId: key.partyId,
      outcome: "already-existed",
    });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(2);
    const [first, retry] = partyLedger.allocate.mock.calls.map(
      ([input]) => input,
    );
    expect(retry?.submissionId).toBe(first?.submissionId);
    expect(retry?.signatureBase64).toBe(first?.signatureBase64);
  });

  it("keeps a backend refusal made before the ledger as it is", async () => {
    const refusal = new CantonPrivyCip103Error(-32602, "Bad signature.", {
      submitted: false,
    });
    const { partyLedger, onboard } = await userSignedSetup({
      client: (inner) => ({
        call: async (op, account, params, options) => {
          if (op === "allocateParty") throw refusal;
          return inner.call(op, account, params, options);
        },
      }),
    });
    await expect(onboard()).rejects.toBe(refusal);
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("app-confirm asks the app with the prepared topology, then signs without Privy's UI", async () => {
    const confirm = vi.fn(async () => true);
    const { key, signMessage, onboard } = await userSignedSetup({
      approval: { mode: "app-confirm", confirm },
    });
    await onboard();
    expect(confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "party",
        partyId: key.partyId,
        partyHint: "alice",
        prepared: expect.objectContaining({
          purpose: "external-party-topology",
          payloadHex: expect.stringMatching(/^1220/u) as unknown,
        }) as unknown,
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) as unknown }),
    );
    const intent = (confirm.mock.calls[0] as unknown[])[0] as {
      prepared: Record<string, unknown>;
    };
    expect("bindingToken" in intent.prepared).toBe(false);
    expect(signMessage.mock.calls[0]?.[0].options.uiOptions).toEqual({
      showWalletUIs: false,
    });
  });

  it("refuses app-confirm for a wallet that is not the Privy embedded wallet", async () => {
    const { onboard } = await userSignedSetup({
      name: "Phantom",
      approval: { mode: "app-confirm", confirm: async () => true },
    });
    await expect(onboard()).rejects.toThrowError(/Privy embedded wallet/u);
  });

  it("reports a decline as USER_REJECTED and allocates nothing", async () => {
    const { signMessage, partyLedger, onboard } = await userSignedSetup({
      approval: { mode: "app-confirm", confirm: async () => false },
    });
    await expect(onboard()).rejects.toMatchObject({ code: "USER_REJECTED" });
    expect(signMessage).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("fails closed on a wrong signature", async () => {
    const other = await createEd25519Key("mallory");
    const { partyLedger, onboard } = await userSignedSetup({
      sign: other.sign,
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "PRIVY_SIGNATURE_INVALID",
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("rechecks expiry after the user finishes approving", async () => {
    let now = Date.now();
    const { signMessage, onboard } = await userSignedSetup({
      now: () => now,
      approval: {
        mode: "app-confirm",
        confirm: async () => {
          now += 6 * 60_000;
          return true;
        },
      },
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
    expect(signMessage).not.toHaveBeenCalled();
  });

  it("rechecks expiry after browser signature verification", async () => {
    let now = Date.now();
    const key = await createEd25519Key();
    const { partyLedger, onboard } = await userSignedSetup({
      now: () => now,
      sign: async (message) => {
        now += 6 * 60_000;
        return key.sign(message);
      },
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("rejects a prepared operation that does not match the requested party", async () => {
    const other = await createEd25519Key("bob");
    for (const change of [
      { partyId: other.partyId },
      { purpose: "interactive-submission" },
      { requestId: "another-request" },
      { audience: "another-app" },
    ]) {
      const { signMessage, onboard } = await userSignedSetup({
        client: (inner) => ({
          async call(op, account, params, callOptions) {
            const result = await inner.call(op, account, params, callOptions);
            return (
              op === "prepareParty"
                ? { ...(result as Record<string, unknown>), ...change }
                : result
            ) as never;
          },
        }),
      });
      await expect(onboard(), JSON.stringify(change)).rejects.toBeInstanceOf(
        CantonPrivyError,
      );
      expect(signMessage).not.toHaveBeenCalled();
    }
  });

  it("rejects a reserved Canton party separator before preparing", async () => {
    const { partyLedger, onboard } = await userSignedSetup();
    await expect(onboard({ partyHint: "alice::bob" })).rejects.toThrowError(
      /separator/u,
    );
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
  });

  it("rejects a receipt for another operation", async () => {
    const { onboard } = await userSignedSetup({
      client: (inner) => ({
        async call(op, account, params, callOptions) {
          const result = await inner.call(op, account, params, callOptions);
          return (
            op === "allocateParty"
              ? { ...(result as Record<string, unknown>), requestId: "other" }
              : result
          ) as never;
        },
      }),
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "TRANSPORT_INVALID_RESPONSE",
    });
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

describe("privy-managed wallet resolution and onboarding", () => {
  async function managedSetup(
    options: {
      readonly existing?: boolean;
      readonly now?: () => number;
      readonly policy?: Parameters<typeof allowAllPolicy>[0];
      readonly rawSign?: PrivyManagedWalletAdapter["rawSign"];
      readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
    } = {},
  ) {
    const key = await createEd25519Key();
    const authorizationKey = await createTestAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      ...(options.existing ? { existing: true } : {}),
    });
    if (options.rawSign) adapter.rawSign.mockImplementation(options.rawSign);
    const policy = allowAllPolicy(options.policy ?? {});
    const { backend, partyLedger } = await createTestBackend({
      ...(options.now ? { now: options.now } : {}),
      ...(options.partyLedger ? { partyLedger: options.partyLedger } : {}),
    });
    const wallet = managedWallet(authorizationKey, adapter, { policy });
    const onboard = (
      input: {
        readonly allowCreate?: boolean;
        readonly signal?: AbortSignal;
        readonly wallet?: typeof wallet;
      } = {},
    ) =>
      onboardManagedParty({
        wallet: input.wallet ?? wallet,
        allowCreate: input.allowCreate ?? true,
        audience: AUDIENCE,
        backend,
        auth: (account): TestAuth => ({
          type: "managed",
          publicKeyBase64: account.publicKeyBase64,
        }),
        requestId: "request-1",
        partyHint: "treasury",
        ...(options.now ? { now: options.now } : {}),
        ...(input.signal ? { signal: input.signal } : {}),
      });
    return {
      key,
      authorizationKey,
      adapter,
      policy,
      wallet,
      partyLedger,
      onboard,
    };
  }

  it("reports a cancellation after allocateParty was sent as outcome unknown", async () => {
    const partyLedger = createTestPartyLedger();
    let allocating!: () => void;
    const started = new Promise<void>((resolve) => {
      allocating = resolve;
    });
    partyLedger.allocate.mockImplementation(async () => {
      allocating();
      return new Promise(() => undefined);
    });
    const { key, onboard } = await managedSetup({ partyLedger });
    const controller = new AbortController();
    const result = onboard({ signal: controller.signal });
    await started;
    controller.abort();
    await expect(result).rejects.toMatchObject({
      code: -32002,
      data: { partyId: `treasury::${key.fingerprint}` },
    });
  });

  it("stops before wallet access when onboarding is already cancelled", async () => {
    const { adapter, onboard } = await managedSetup();
    const controller = new AbortController();
    controller.abort();
    await expect(onboard({ signal: controller.signal })).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      phase: "wallet",
    });
    expect(adapter.findWalletByExternalIds).not.toHaveBeenCalled();
  });

  it("rejects malformed P-256 authorization public keys before wallet lookup", async () => {
    const { adapter, wallet, onboard } = await managedSetup();
    const invalidDer = new Uint8Array(91);
    invalidDer.set(base64ToBytes("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"));
    await expect(
      onboard({
        wallet: {
          ...wallet,
          authorizationKey: {
            keyRef: "ssm://stage/invalid-canton-key",
            publicKeyDerBase64: bytesToBase64(invalidDer),
          },
        },
      }),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
    expect(adapter.findWalletByExternalIds).not.toHaveBeenCalled();
  });

  it("maps malformed managed-wallet metadata to a typed Privy response error", async () => {
    const { adapter, onboard } = await managedSetup();
    adapter.findWalletByExternalIds.mockResolvedValueOnce({
      walletId: 42,
      externalId: "wallet-external-id",
      chainType: "stellar",
      address: "invalid",
      publicKeyBase64: "invalid",
      ownerAuthorizationPublicKeyDerBase64: "invalid",
      policyIds: ["policy-1"],
    } as unknown as PrivyManagedWalletRecord);
    await expect(onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      phase: "wallet",
    });
  });

  it("maps malformed raw-sign responses to a typed Privy response error", async () => {
    const { partyLedger, onboard } = await managedSetup({
      rawSign: async () =>
        ({ signatureHex: 42 }) as unknown as { readonly signatureHex: string },
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      phase: "verify",
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("propagates cancellation signals through wallet, policy, and raw-sign adapters", async () => {
    const { adapter, policy, onboard } = await managedSetup();
    const controller = new AbortController();
    await onboard({ signal: controller.signal });
    expect(adapter.findWalletByExternalIds).toHaveBeenCalledWith(
      expect.objectContaining({ signal: controller.signal }),
    );
    expect(adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({ signal: expect.any(AbortSignal) as unknown }),
    );
    const authorize = policy.authorize as ReturnType<typeof vi.fn>;
    expect(authorize).toHaveBeenCalledWith(expect.any(Object), {
      signal: expect.any(AbortSignal) as unknown,
    });
  });

  it("stops before the policy when cancelled after the backend prepared", async () => {
    const controller = new AbortController();
    const partyLedger = createTestPartyLedger();
    const generate = partyLedger.generateTopology.getMockImplementation();
    partyLedger.generateTopology.mockImplementation(async (input) => {
      controller.abort();
      return generate!(input);
    });
    const { adapter, policy, onboard } = await managedSetup({ partyLedger });
    await expect(onboard({ signal: controller.signal })).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
    });
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(adapter.rawSign).not.toHaveBeenCalled();
  });

  it("finds or creates idempotently, applies policy, signs, verifies and allocates", async () => {
    const { key, adapter, policy, partyLedger, onboard } = await managedSetup();
    const first = await onboard();
    expect(first).toMatchObject({
      walletKind: "privy-managed",
      partyId: `treasury::${key.fingerprint}`,
      outcome: "created",
    });
    expect(policy.authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "party",
        partyHint: "treasury",
        prepared: expect.objectContaining({
          purpose: "external-party-topology",
        }) as unknown,
      }),
      expect.any(Object),
    );
    expect(adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({
        authorizationKeyRef: "ssm://stage/canton-key",
        walletId: "wallet-1",
        idempotencyKey: expect.stringMatching(/^privy_raw_sign_/u) as unknown,
      }),
    );
    const again = await onboard({ allowCreate: false });
    expect(again.outcome).toBe("already-existed");
    expect(again.publicKeyBase64).toBe(
      normalizeEd25519PublicKeyForCanton(key.publicKeyBase64),
    );
    expect(adapter.createWallet).toHaveBeenCalledTimes(1);
    expect(partyLedger.allocate).toHaveBeenCalledTimes(2);
  });

  it("denies before rawSign for an exactly recovered wallet", async () => {
    const { adapter, partyLedger, onboard } = await managedSetup({
      existing: true,
      policy: {
        authorize: async () => ({ allow: false, reason: "not approved" }),
      },
    });
    await expect(onboard({ allowCreate: false })).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
    expect(adapter.rawSign).not.toHaveBeenCalled();
    expect(adapter.createWallet).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("never creates a replacement wallet for a legacy recovery", async () => {
    const { adapter, wallet, onboard } = await managedSetup();
    await expect(
      onboard({
        allowCreate: false,
        wallet: { ...wallet, legacyExternalIds: ["legacy-wallet-id"] },
      }),
    ).rejects.toMatchObject({ code: "MANAGED_WALLET_REQUIRES_RECOVERY" });
    expect(adapter.findWalletByExternalIds).toHaveBeenCalledWith(
      expect.objectContaining({
        externalIds: [expect.any(String), "legacy-wallet-id"],
      }),
    );
    expect(adapter.createWallet).not.toHaveBeenCalled();
  });

  it("rechecks expiry after policy evaluation before raw signing", async () => {
    let now = Date.now();
    const { adapter, onboard } = await managedSetup({
      now: () => now,
      policy: {
        authorize: async () => {
          now += 6 * 60_000;
          return { allow: true, decisionId: "late-decision" };
        },
      },
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
    expect(adapter.rawSign).not.toHaveBeenCalled();
  });

  it("rejects a signature when the request expires during raw signing", async () => {
    let now = Date.now();
    const key = await createEd25519Key();
    const { partyLedger, onboard } = await managedSetup({
      now: () => now,
      rawSign: async ({ payloadHex }) => {
        const signatureHex = await key.signHex(payloadHex);
        now += 6 * 60_000;
        return { signatureHex };
      },
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("rejects a signature when raw signing is aborted in flight", async () => {
    const controller = new AbortController();
    const holder: { key?: Awaited<ReturnType<typeof createEd25519Key>> } = {};
    const { key, partyLedger, onboard } = await managedSetup({
      rawSign: async ({ payloadHex }) => {
        const signatureHex = await holder.key!.signHex(payloadHex);
        controller.abort();
        return { signatureHex };
      },
    });
    holder.key = key;
    await expect(onboard({ signal: controller.signal })).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses an onboarding without an explicit allowCreate", async () => {
    const { adapter, wallet } = await managedSetup();
    const { backend } = await createTestBackend();
    await expect(
      onboardManagedParty({
        wallet,
        allowCreate: undefined as unknown as boolean,
        audience: AUDIENCE,
        backend,
        auth: MANAGED,
        requestId: "request-1",
        partyHint: "treasury",
      }),
    ).rejects.toThrowError(/allowCreate/u);
    expect(adapter.findWalletByExternalIds).not.toHaveBeenCalled();
  });
});
