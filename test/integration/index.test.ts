import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_PREPARED_TTL_MS,
  CantonProviderError,
  CantonPrivyError,
  deriveCantonPrivyStableId,
  isCantonPrivyUserRejection,
  describeCantonPrivySigningIntent,
  privyCantonWalletPublicKeyDer,
  toSafeCantonPrivyError,
  type CantonPrivyTransport,
  type CantonPrivyPreparedOperation,
  type CantonPrivySigningIntent,
} from "../../src/index.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../../src/internal/keys.js";
import { verifyHashSignature } from "../../src/internal/signature.js";
import { verifyEd25519Signature } from "@fairmint/canton-protocol/signature";
import {
  validateCantonSigningRequest,
  type CantonEd25519SigningRequest,
} from "../../src/internal/signing.js";
import { parseCantonPrivyPreparedOperation } from "../../src/internal/operation.js";
import { validatePreparedOperation } from "../../src/internal/cip103.js";
import {
  createCantonPrivyConfirmQueue,
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty as onboardUserParty,
  type CantonPrivyAppConfirm,
} from "../../src/browser.js";
import {
  assertPrivyIdentityLinkedCantonKey,
  findPrivyIdentityLinkedCantonKey,
  type PrivyServerWalletRecord,
  type CantonPrivyServerWalletAdapter,
  type CantonPartyPort,
} from "../../src/server.js";
import { onboardCantonPrivyParty as onboardManagedParty } from "../../src/server/managed/onboarding.js";
import {
  AUDIENCE,
  allowAllPolicy,
  createAuthorizationKey as createTestAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  createTestBackend,
  createTestPartyLedger,
  managedWallet,
  privyCantonWallet,
  toHex,
  type TestAuth,
} from "../support/index.js";
import { PRIVY_DECLINES, PRIVY_FAILURES } from "../support/privy-errors.js";
import { generatedTopology } from "../support/topology.js";
import { MAX_PREPARED_TTL_MS } from "../../src/internal/lifetime.js";
import { base64ToBytes, bytesToBase64 } from "../../src/core/encoding.js";
import {
  normalizePrivySignatureBytes,
  privyCantonPublicKeyToDer,
} from "../../src/core/privy-keys.js";

type GeneratedTopology = Awaited<
  ReturnType<CantonPartyPort["generateTopology"]>
>;
type TopologyInput = Parameters<CantonPartyPort["generateTopology"]>[0];

/** Participant answers the backend must refuse before anything is shown or signed. */
const TAMPERED_TOPOLOGIES: readonly (readonly [
  string,
  (
    topology: GeneratedTopology,
    input: TopologyInput,
  ) => Promise<GeneratedTopology>,
])[] = [
  [
    "another multi-hash",
    async (topology) => ({
      ...topology,
      multiHashHex: `1220${"00".repeat(32)}`,
    }),
  ],
  [
    "another hosting participant",
    async (topology, input) => ({
      partyId: topology.partyId,
      ...(await generatedTopology({
        partyId: topology.partyId,
        publicKeyDer: input.publicKeyDer,
        participantUid: `mallory::1220${"cd".repeat(32)}`,
      })),
    }),
  ],
  [
    "a second transaction",
    async (topology, input) => {
      const other = await generatedTopology({
        partyId: topology.partyId,
        publicKeyDer: input.publicKeyDer,
        protoVersion: 30,
      });
      return {
        ...topology,
        topologyTransactions: [
          ...topology.topologyTransactions,
          ...other.topologyTransactions,
        ],
      };
    },
  ],
];

/** Makes `partyLedger.generateTopology` answer `tamper` of the real topology. */
function tamperTopology(
  partyLedger: ReturnType<typeof createTestPartyLedger>,
  tamper: (typeof TAMPERED_TOPOLOGIES)[number][1],
) {
  const real = partyLedger.generateTopology.getMockImplementation();
  if (real === undefined) throw new Error("no generateTopology");
  partyLedger.generateTopology.mockImplementation(async (input) =>
    tamper(await real(input), input),
  );
}

interface TestEd25519Key {
  readonly publicKeyDer: string;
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
  const publicKeyDer = bytesToBase64(raw);
  return {
    publicKeyDer,
    address: cantonPublicKeyFingerprint(publicKeyDer),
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
  const fingerprint = cantonPublicKeyFingerprint(key.publicKeyDer);
  const payloadHex = "1220" + "ab".repeat(32);
  return {
    operationId: "operation-1",
    purpose: "external-party-topology",
    partyId: `alice::${fingerprint}`,
    publicKeyDer: canonicalCantonPublicKey(key.publicKeyDer),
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
    protocol: "canton-privy-rpc",
    version: 1,
    audience: "example-app",
    requestId: "request-1",
    bindingToken: "opaque-binding-token",
    ...requestFor(key),
    ...overrides,
  };
}

describe("root protocol", () => {
  it("exports the prepared-operation lifetime: 5 minutes by default, 24 hours at most", () => {
    expect(DEFAULT_PREPARED_TTL_MS).toBe(5 * 60_000);
    expect(MAX_PREPARED_TTL_MS).toBe(24 * 60 * 60_000);
  });

  it("derives stable fingerprints and collision-resistant IDs", async () => {
    const key = await createKey();
    expect(cantonPublicKeyFingerprint(key.publicKeyDer)).toMatch(
      /^1220[0-9a-f]{64}$/u,
    );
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
        publicKeyDer: key.publicKeyDer,
        now: () => Date.parse("2026-07-09T12:05:00.000Z"),
      }),
    ).toThrowError(CantonPrivyError);
    expect(() =>
      validateCantonSigningRequest(
        requestFor(key, { partyId: `mallory::${"1220" + "00".repeat(32)}` }),
        {
          publicKeyDer: key.publicKeyDer,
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
          publicKeyDer: key.publicKeyDer,
          now: () => Date.parse("2026-07-09T12:01:00.000Z"),
        },
      ),
    ).toThrowError(/future/u);
    expect(() =>
      validateCantonSigningRequest(requestFor(key, { payloadBase64: "AQ==" }), {
        publicKeyDer: key.publicKeyDer,
        now: () => Date.parse("2026-07-09T12:01:00.000Z"),
      }),
    ).toThrowError(/encodings do not match/u);
  });

  it.each([
    // The eight small-order points (multiples 0..7 of an order-8 point), the order-8 c7176a…037a and both sign
    // encodings included.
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
      for (const publicKeyDer of [bytesToBase64(raw), bytesToBase64(der)]) {
        expect(() => cantonPublicKeyFingerprint(publicKeyDer)).toThrowError(
          expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
        );
        expect(() => cantonPublicKeyFingerprint(publicKeyDer)).toThrowError(
          CantonPrivyError,
        );
        await expect(
          verifyHashSignature({
            publicKeyDer,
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
    const publicKeyDer = bytesToBase64(identityKey);

    expect(() => cantonPublicKeyFingerprint(publicKeyDer)).toThrowError(
      /not safe/u,
    );
    await expect(
      verifyHashSignature({
        publicKeyDer,
        payloadHex: "01",
        signatureBase64: bytesToBase64(trivialSignature),
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("verifies Ed25519 signatures over the exact Canton hash", async () => {
    const key = await createKey();
    const request = requestFor(key);
    const signatureBase64 = bytesToBase64(await key.sign(request.payloadHex));
    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: request.payloadHex,
        signatureBase64,
      }),
    ).resolves.toBe(true);
    // Either case of hex, and the key as canonical DER.
    await expect(
      verifyHashSignature({
        publicKeyDer: canonicalCantonPublicKey(key.publicKeyDer),
        payloadHex: request.payloadHex.toUpperCase(),
        signatureBase64,
      }),
    ).resolves.toBe(true);
    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: "1220" + "cd".repeat(32),
        signatureBase64,
      }),
    ).resolves.toBe(false);
    // A 32-byte prepared-transaction hash.
    const preparedHashHex = "ef".repeat(32);
    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: preparedHashHex,
        signatureBase64: bytesToBase64(await key.sign(preparedHashHex)),
      }),
    ).resolves.toBe(true);
    // Another key's signature over the same hash.
    const other = await createKey();
    await expect(
      verifyHashSignature({
        publicKeyDer: other.publicKeyDer,
        payloadHex: request.payloadHex,
        signatureBase64,
      }),
    ).resolves.toBe(false);
  });

  it("never verifies a signature over a payload that is not a Canton hash, even a valid one", async () => {
    const key = await createKey();
    for (const payloadHex of [
      "01",
      "ab".repeat(31),
      "ab".repeat(33),
      // 34 bytes, but not 1220 and a SHA-256 digest.
      "1221" + "ab".repeat(32),
      "ab".repeat(34),
      "1220" + "ab".repeat(33),
      "ab".repeat(64),
    ]) {
      await expect(
        verifyHashSignature({
          publicKeyDer: key.publicKeyDer,
          payloadHex,
          signatureBase64: bytesToBase64(await key.sign(payloadHex)),
        }),
      ).resolves.toBe(false);
    }
  });

  it("refuses a malformed hash signature without verifying it", async () => {
    const key = await createKey();
    const request = requestFor(key);
    const signature = await key.sign(request.payloadHex);
    // Not 64 bytes: never valid.
    for (const bytes of [
      signature.slice(0, 63),
      new Uint8Array([...signature, 0]),
      new Uint8Array(0x01),
    ]) {
      await expect(
        verifyHashSignature({
          publicKeyDer: key.publicKeyDer,
          payloadHex: request.payloadHex,
          signatureBase64: bytesToBase64(bytes),
        }),
      ).resolves.toBe(false);
    }
    // Not base64, not hex, or an empty or malformed key: refused as input.
    for (const input of [
      { signatureBase64: "" },
      { signatureBase64: "not base64!" },
      { signatureBase64: "A" },
      { payloadHex: "" },
      { payloadHex: "abc" },
      { payloadHex: "zz".repeat(32) },
      { publicKeyDer: "" },
      { publicKeyDer: bytesToBase64(new Uint8Array(31)) },
    ]) {
      await expect(
        verifyHashSignature({
          publicKeyDer: key.publicKeyDer,
          payloadHex: request.payloadHex,
          signatureBase64: bytesToBase64(signature),
          ...input,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    // A signature with a non-canonical scalar (S + L) does not verify.
    const L = [
      0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2,
      0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    const malleable = Uint8Array.from(signature);
    let carry = 0;
    for (let index = 0; index < 32; index += 1) {
      const sum = (malleable[32 + index] ?? 0) + (L[index] ?? 0) + carry;
      malleable[32 + index] = sum & 0xff;
      carry = sum >> 8;
    }
    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: request.payloadHex,
        signatureBase64: bytesToBase64(malleable),
      }),
    ).resolves.toBe(false);
  });

  it("verifies a message signature over the exact bytes, and nothing else", async () => {
    const key = await createKey();
    const message = new TextEncoder().encode(
      "Sign in to the example app ".repeat(3),
    );
    const messageHex = Array.from(message, (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
    const signature = await key.sign(messageHex);
    await expect(
      verifyEd25519Signature({
        publicKey: key.publicKeyDer,
        message,
        signature,
      }),
    ).resolves.toBe(true);
    // A message is not a Canton hash: the hash check never accepts it.
    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: messageHex,
        signatureBase64: bytesToBase64(signature),
      }),
    ).resolves.toBe(false);
    const altered = Uint8Array.from(message);
    altered[0] = (altered[0] ?? 0) ^ 1;
    await expect(
      verifyEd25519Signature({
        publicKey: key.publicKeyDer,
        message: altered,
        signature,
      }),
    ).resolves.toBe(false);
  });

  it("verifies with @noble/curves when the platform's WebCrypto cannot verify Ed25519", async () => {
    const key = await createKey();
    const other = await createKey();
    const request = requestFor(key);
    const signatureBase64 = bytesToBase64(await key.sign(request.payloadHex));
    const otherSignature = bytesToBase64(await other.sign(request.payloadHex));
    const subtle = globalThis.crypto.subtle;
    const failures = [
      () => Promise.reject(new DOMException("no Ed25519", "NotSupportedError")),
      () => Promise.reject(new Error("broken polyfill")),
    ];
    for (const failure of failures) {
      for (const method of ["importKey", "verify"] as const) {
        const spy = vi.spyOn(subtle, method).mockImplementation(failure);
        try {
          // canton-protocol 0.8 falls back: the key's signature verifies, another key's does not.
          await expect(
            verifyHashSignature({
              publicKeyDer: key.publicKeyDer,
              payloadHex: request.payloadHex,
              signatureBase64,
            }),
          ).resolves.toBe(true);
          await expect(
            verifyHashSignature({
              publicKeyDer: key.publicKeyDer,
              payloadHex: request.payloadHex,
              signatureBase64: otherSignature,
            }),
          ).resolves.toBe(false);
        } finally {
          spy.mockRestore();
        }
      }
    }
    // A verify that answers something other than true is not a valid signature.
    const spy = vi
      .spyOn(subtle, "verify")
      .mockImplementation(() => Promise.resolve(1 as unknown as boolean));
    try {
      await expect(
        verifyHashSignature({
          publicKeyDer: key.publicKeyDer,
          payloadHex: request.payloadHex,
          signatureBase64,
        }),
      ).resolves.toBe(false);
    } finally {
      spy.mockRestore();
    }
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

  it("reads a prepared operation's fingerprint as a canonical Canton hash", async () => {
    const key = await createKey();
    const fingerprint = cantonPublicKeyFingerprint(key.publicKeyDer);
    expect(
      parseCantonPrivyPreparedOperation(
        preparedFor(key, { publicKeyFingerprint: ` ${fingerprint}\t` }),
      ).publicKeyFingerprint,
    ).toBe(fingerprint);
    for (const publicKeyFingerprint of [
      fingerprint.toUpperCase(),
      `1221${fingerprint.slice(4)}`,
      fingerprint.slice(0, -2),
      `${fingerprint}00`,
      "",
    ]) {
      expect(() =>
        parseCantonPrivyPreparedOperation(
          preparedFor(key, { publicKeyFingerprint }),
        ),
      ).toThrowError(/invalid prepared/u);
    }
  });

  it("matches a prepared party's hint only through a Daml-LF party ID", async () => {
    const key = await createKey();
    const fingerprint = cantonPublicKeyFingerprint(key.publicKeyDer);
    const expected = {
      audience: "example-app",
      publicKeyDer: key.publicKeyDer,
      maxTtlMs: 5 * 60_000,
      now: () => Date.parse("2026-07-09T12:01:00.000Z"),
      purpose: "external-party-topology",
      requestId: "request-1",
      partyHint: "alice",
    } as const;
    expect(validatePreparedOperation(preparedFor(key), expected).partyId).toBe(
      `alice::${fingerprint}`,
    );
    for (const partyId of [
      `bob::${fingerprint}`,
      // The text before the first "::" is "alice", but this is not a party ID: no hint is read from it.
      `alice::x::${fingerprint}`,
      `alice::`,
      `alice.b::${fingerprint}`,
    ]) {
      expect(() =>
        validatePreparedOperation(preparedFor(key, { partyId }), expected),
      ).toThrowError(
        expect.objectContaining({
          code: "INVALID_SIGNING_REQUEST",
          message:
            "The prepared Canton operation does not match the requested operation.",
        }),
      );
    }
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

const MANAGED: TestAuth = { type: "managed", publicKeyDer: "" };

/** A backend served over the fetch client, as a browser reaches it. */
async function userSetup(
  options: {
    readonly privyWallet?: Record<string, unknown>;
    readonly confirm?: CantonPrivyAppConfirm;
    readonly now?: () => number;
    readonly sign?: (message: Uint8Array) => Promise<Uint8Array>;
    readonly client?: (inner: CantonPrivyTransport) => CantonPrivyTransport;
    readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
  } = {},
) {
  const key = await createEd25519Key();
  const { backend, partyLedger } = await createTestBackend({
    ...(options.now ? { now: options.now } : {}),
    ...(options.partyLedger ? { partyLedger: options.partyLedger } : {}),
  });
  const inner = createCantonPrivyFetchTransport({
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
  const signRawHash = vi.fn(
    async (input: {
      readonly address: string;
      readonly chainType: string;
      readonly hash: `0x${string}`;
    }) => ({
      signature: `0x${toHex(
        await (options.sign ?? key.sign)(
          Uint8Array.from(Buffer.from(input.hash.slice(2), "hex")),
        ),
      )}`,
    }),
  );
  const confirm = vi.fn(options.confirm ?? (async () => true));
  const wallet = {
    kind: "user" as const,
    privyWallet: {
      ...privyCantonWallet(key),
      ...options.privyWallet,
    } as ReturnType<typeof privyCantonWallet>,
    signRawHash,
    appConfirm: confirm,
  };
  const onboard = (input: { requestId?: string; partyHint?: string } = {}) =>
    onboardUserParty({
      wallet,
      audience: AUDIENCE,
      transport: options.client ? options.client(inner) : inner,
      requestId: input.requestId ?? "request-1",
      partyHint: input.partyHint ?? "alice",
      ...(options.now ? { now: options.now } : {}),
    });
  return { key, wallet, signRawHash, confirm, partyLedger, onboard };
}

describe("user onboarding", () => {
  it("refuses a topology the backend cannot bind to the request before the app or Privy sees it", async () => {
    for (const [why, tamper] of TAMPERED_TOPOLOGIES) {
      const { signRawHash, confirm, partyLedger, onboard } = await userSetup();
      tamperTopology(partyLedger, tamper);
      await expect(onboard(), why).rejects.toMatchObject({
        message: expect.stringMatching(/nothing was signed/u),
      });
      expect(confirm, why).not.toHaveBeenCalled();
      expect(signRawHash, why).not.toHaveBeenCalled();
      expect(partyLedger.allocate, why).not.toHaveBeenCalled();
    }
  });

  it("asks the app, raw-signs the topology hash with Privy's canton wallet, verifies it and allocates the party", async () => {
    const { key, signRawHash, confirm, partyLedger, onboard } =
      await userSetup();
    const result = await onboard();
    expect(result).toMatchObject({
      walletKind: "user",
      partyId: key.partyId,
      publicKeyDer: canonicalCantonPublicKey(key.publicKeyDer),
      outcome: "created",
      receipt: { partyId: key.partyId, outcome: "created" },
    });
    expect(confirm).toHaveBeenCalledTimes(1);
    // The multi-hash itself, as 0x hex: no rehash, no prefix.
    const allocated = partyLedger.generateTopology.mock.results[0]
      ?.value as Promise<{
      multiHashHex: string;
      topologyTransactions: readonly string[];
    }>;
    expect(signRawHash).toHaveBeenCalledWith({
      address: key.address,
      chainType: "canton",
      hash: `0x${(await allocated).multiHashHex}`,
    });
    expect(partyLedger.allocate).toHaveBeenCalledWith(
      expect.objectContaining({
        partyId: key.partyId,
        publicKeyFingerprint: key.fingerprint,
        multiHashHex: (await allocated).multiHashHex,
        topologyTransactions: (await allocated).topologyTransactions,
      }),
    );
    // Again: the lookup finds the party, so nothing is approved, signed or allocated.
    await expect(onboard({ requestId: "request-2" })).resolves.toMatchObject({
      outcome: "recovered",
      recovered: true,
    });
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(signRawHash).toHaveBeenCalledTimes(1);
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    // A lookup that misses the party (a participant that has not caught up): the allocation reports it already existed.
    partyLedger.findPartyMock.mockResolvedValueOnce({ exists: false });
    await expect(onboard({ requestId: "request-3" })).resolves.toMatchObject({
      outcome: "already-existed",
    });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(2);
  });

  it("keeps a message's trailing line break visible in the description the app shows", () => {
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
    const { key, partyLedger, onboard } = await userSetup({
      partyLedger: createTestPartyLedger(),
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
      name: "CantonPrivyError",
      code: "LEDGER_OUTCOME_UNKNOWN",
      rpcCode: -32002,
      outcome: "unknown",
      safeContext: { partyId: key.partyId },
    });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    // The retry's lookup finds the allocated party: recovered, nothing signed again.
    await expect(onboard({ requestId: "request-2" })).resolves.toMatchObject({
      partyId: key.partyId,
      outcome: "recovered",
    });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    // A retry whose lookup misses it is the same operation and signature as the lost one: already-existed.
    partyLedger.findPartyMock.mockResolvedValueOnce({ exists: false });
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
    const refusal = new CantonProviderError(-32602, "Bad signature.", {
      submitted: false,
    });
    const { partyLedger, onboard } = await userSetup({
      client: (inner) => ({
        call: async (op, account, params, options) => {
          if (op === "allocateParty") throw refusal;
          return inner.call(op, account, params, options);
        },
      }),
    });
    // Thrown as the SDK's error, wrapping the backend's refusal unchanged.
    await expect(onboard()).rejects.toMatchObject({
      name: "CantonPrivyError",
      code: "INVALID_SIGNING_REQUEST",
      rpcCode: -32602,
      outcome: "not-submitted",
      message: "Bad signature.",
      cause: refusal,
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("asks the app with the prepared topology before Privy signs", async () => {
    const { key, signRawHash, confirm, onboard } = await userSetup();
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
    expect(confirm.mock.invocationCallOrder[0]).toBeLessThan(
      signRawHash.mock.invocationCallOrder[0] ?? 0,
    );
  });

  it("refuses a wallet that is not a Privy canton embedded wallet, and signs nothing", async () => {
    for (const privyWallet of [
      { chainType: "solana" },
      { chainType: "stellar" },
      { walletClientType: "phantom" },
    ]) {
      const { signRawHash, partyLedger, onboard } = await userSetup({
        privyWallet,
      });
      await expect(
        onboard(),
        JSON.stringify(privyWallet),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
      expect(signRawHash).not.toHaveBeenCalled();
      expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    }
  });

  it("refuses a canton wallet whose address is not its key's fingerprint, or that has no key", async () => {
    const other = await createEd25519Key("mallory");
    const mismatched = await userSetup({
      privyWallet: { publicKey: other.privyPublicKey },
    });
    await expect(mismatched.onboard()).rejects.toMatchObject({
      code: "WALLET_PUBLIC_KEY_MISMATCH",
    });
    expect(mismatched.signRawHash).not.toHaveBeenCalled();
    const keyless = await userSetup({ privyWallet: { publicKey: null } });
    await expect(keyless.onboard()).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
  });

  it("requires appConfirm: Privy shows no approval UI for a raw-hash signature", async () => {
    const { wallet, signRawHash } = await userSetup();
    await expect(
      onboardUserParty({
        wallet: { ...wallet, appConfirm: undefined as never },
        audience: AUDIENCE,
        transport: { call: vi.fn() },
        partyHint: "alice",
      }),
    ).rejects.toThrowError(/appConfirm is required/u);
    expect(signRawHash).not.toHaveBeenCalled();
  });

  it("refuses a raw signature that is not 64 bytes of 0x hex", async () => {
    const { signRawHash, partyLedger, onboard } = await userSetup();
    signRawHash.mockResolvedValueOnce({
      signature: "not-a-signature" as `0x${string}`,
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("reports a decline as USER_REJECTED and allocates nothing", async () => {
    const { signRawHash, partyLedger, onboard } = await userSetup({
      confirm: async () => false,
    });
    await expect(onboard()).rejects.toMatchObject({ code: "USER_REJECTED" });
    expect(signRawHash).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("says where the user declined: the app's appConfirm resolving false", async () => {
    const { onboard } = await userSetup({ confirm: async () => false });
    await expect(onboard()).rejects.toMatchObject({
      code: "USER_REJECTED",
      retryable: false,
      safeContext: { declinedIn: "app-confirm" },
    });
  });

  it.each(PRIVY_DECLINES)(
    "%s in Privy is USER_REJECTED (declined in %s) and allocates nothing",
    async (_name, make, declinedIn) => {
      const { signRawHash, partyLedger, onboard } = await userSetup();
      signRawHash.mockRejectedValueOnce(make() as never);
      const error: unknown = await onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "USER_REJECTED",
        safeContext: { declinedIn },
        message:
          declinedIn === "privy-mfa"
            ? "The user cancelled Privy's verification; nothing was signed."
            : "The user declined the app's signing prompt; nothing was signed.",
      });
      expect(isCantonPrivyUserRejection(error)).toBe(true);
      expect(partyLedger.allocate).not.toHaveBeenCalled();
    },
  );

  it.each(PRIVY_FAILURES)(
    "%s in Privy is not a decline, keeps its code, is not submitted and allocates nothing",
    async (_name, make, code) => {
      const { signRawHash, partyLedger, onboard } = await userSetup();
      const cause = make();
      signRawHash.mockRejectedValueOnce(cause as never);
      const error: unknown = await onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({ code, outcome: "not-submitted" });
      expect((error as Error).cause).toBe(cause);
      expect(isCantonPrivyUserRejection(error)).toBe(false);
      expect(partyLedger.allocate).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["undefined", undefined],
    ["the string 'true'", "true"],
    ["the number 1", 1],
  ])(
    "appConfirm resolving %s is PRIVY_SIGNING_FAILED, not a decline, and nothing is signed",
    async (_name, value) => {
      const { signRawHash, partyLedger, onboard } = await userSetup({
        confirm: (async () => value) as unknown as CantonPrivyAppConfirm,
      });
      const error: unknown = await onboard().catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "PRIVY_SIGNING_FAILED",
        retryable: false,
      });
      expect(isCantonPrivyUserRejection(error)).toBe(false);
      expect(signRawHash).not.toHaveBeenCalled();
      expect(partyLedger.allocate).not.toHaveBeenCalled();
    },
  );

  it("fails closed on a wrong signature", async () => {
    const other = await createEd25519Key("mallory");
    const { partyLedger, onboard } = await userSetup({
      sign: other.sign,
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "PRIVY_SIGNATURE_INVALID",
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("rechecks expiry after the user finishes approving", async () => {
    let now = Date.now();
    const { signRawHash, onboard } = await userSetup({
      now: () => now,
      confirm: async () => {
        now += 6 * 60_000;
        return true;
      },
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
    expect(signRawHash).not.toHaveBeenCalled();
  });

  it("ends an approval nobody answers at the topology's expiry, closing the dialog and allocating nothing", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    try {
      const queue = createCantonPrivyConfirmQueue();
      const { signRawHash, partyLedger, onboard } = await userSetup({
        confirm: queue.confirm,
      });
      const pending = onboard().catch((error: unknown) => error);
      await vi.waitFor(() => expect(queue.getSnapshot()).not.toBeNull());
      const dialog = queue.getSnapshot()!;
      await vi.advanceTimersByTimeAsync(5 * 60_000);
      const error = await pending;
      expect(error).toMatchObject({
        code: "SIGNING_REQUEST_EXPIRED",
        outcome: "not-submitted",
      });
      expect(isCantonPrivyUserRejection(error)).toBe(false);
      expect(queue.getSnapshot()).toBeNull();
      queue.settle(dialog.id, true);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(signRawHash).not.toHaveBeenCalled();
      expect(partyLedger.allocate).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("rechecks expiry after browser signature verification", async () => {
    let now = Date.now();
    const key = await createEd25519Key();
    const { partyLedger, onboard } = await userSetup({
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
      const { signRawHash, onboard } = await userSetup({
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
      expect(signRawHash).not.toHaveBeenCalled();
    }
  });

  it("reads a timed-out prepareParty as TRANSPORT_FAILED, not submitted and retryable", async () => {
    const { signRawHash, onboard } = await userSetup({
      client: (inner) => ({
        async call(op, account, params, callOptions) {
          if (op === "prepareParty") {
            throw new CantonProviderError(-32603, "Timed out.", {
              transport: "timeout",
            });
          }
          return inner.call(op, account, params, callOptions);
        },
      }),
    });
    await expect(onboard()).rejects.toMatchObject({
      code: "TRANSPORT_FAILED",
      category: "timeout",
      outcome: "not-submitted",
      retryable: true,
    });
    expect(signRawHash).not.toHaveBeenCalled();
  });

  it("rejects a reserved Canton party separator before preparing", async () => {
    const { partyLedger, onboard } = await userSetup();
    await expect(onboard({ partyHint: "alice::bob" })).rejects.toThrowError(
      /separator/u,
    );
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
  });

  it.each([
    ["for another operation", { requestId: "other" }],
    ["with a field it does not know", { later: "field" }],
    ["with an outcome it does not know", { outcome: "later" }],
  ])("rejects a receipt %s", async (_name, change) => {
    const { onboard } = await userSetup({
      client: (inner) => ({
        async call(op, account, params, callOptions) {
          const result = await inner.call(op, account, params, callOptions);
          return (
            op === "allocateParty"
              ? { ...(result as Record<string, unknown>), ...change }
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
  it("matches a linked Privy canton embedded wallet whose address is the key's fingerprint", async () => {
    const key = await createKey();
    const account = {
      type: "wallet",
      chain_type: "canton",
      wallet_client_type: "privy",
      address: key.address,
    };
    expect(key.address).toBe(cantonPublicKeyFingerprint(key.publicKeyDer));
    expect(
      findPrivyIdentityLinkedCantonKey({
        verifiedIdentity: { linked_accounts: JSON.stringify([account]) },
        publicKeyDer: key.publicKeyDer,
      }),
    ).toEqual({ address: key.address, raw: account });
    // @privy-io/server-auth's camelCase form.
    expect(
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: {
          linkedAccounts: [
            {
              type: "wallet",
              chainType: "canton",
              walletClientType: "privy",
              address: key.address,
            },
          ],
        },
        publicKeyDer: key.publicKeyDer,
      }),
    ).toMatchObject({ address: key.address });
  });

  it("refuses another chain, a wallet that is not Privy's embedded one, or another key's address", async () => {
    const key = await createKey();
    const other = await createKey();
    const base = {
      type: "wallet",
      chain_type: "canton",
      wallet_client_type: "privy",
      address: key.address,
    };
    for (const account of [
      { ...base, chain_type: "solana" },
      { ...base, chain_type: "stellar" },
      { ...base, wallet_client_type: "metamask" },
      { ...base, wallet_client_type: undefined },
      { ...base, address: other.address },
      { ...base, address: key.address.toUpperCase() },
      { ...base, type: "smart_wallet" },
    ]) {
      expect(
        findPrivyIdentityLinkedCantonKey({
          verifiedIdentity: { linked_accounts: [account] },
          publicKeyDer: key.publicKeyDer,
        }),
        JSON.stringify(account),
      ).toBeNull();
    }
  });

  it("rejects an unlinked key, and a missing identity", async () => {
    const key = await createKey();
    expect(() =>
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: { linked_accounts: [] },
        publicKeyDer: key.publicKeyDer,
      }),
    ).toThrowError(/not a Privy canton wallet linked/u);
    expect(() =>
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: null,
        publicKeyDer: key.publicKeyDer,
      }),
    ).toThrowError(/verified Privy identity is required/u);
  });
});

describe("Privy canton wallet keys", () => {
  it("reads Privy's 00-prefixed hex key, with or without 0x, and the raw 32 bytes", async () => {
    const key = await createKey();
    const hex = toHex(base64ToBytes(key.publicKeyDer));
    const der = canonicalCantonPublicKey(key.publicKeyDer);
    for (const value of [
      `00${hex}`,
      `0x00${hex}`,
      hex,
      `0X${hex.toUpperCase()}`,
    ]) {
      expect(privyCantonPublicKeyToDer(value), value).toBe(der);
    }
    expect(
      privyCantonWalletPublicKeyDer({
        address: key.address,
        publicKey: `00${hex}`,
      }),
    ).toBe(der);
  });

  it("refuses a malformed key, and an address that is not exactly the key's fingerprint", async () => {
    const key = await createKey();
    const other = await createKey();
    const hex = toHex(base64ToBytes(key.publicKeyDer));
    for (const value of [`01${hex}`, `00${hex}00`, hex.slice(2), "zz", ""]) {
      expect(() => privyCantonPublicKeyToDer(value), value).toThrowError(
        CantonPrivyError,
      );
    }
    for (const address of [
      other.address,
      key.address.toUpperCase(),
      key.address.slice(4),
    ]) {
      expect(() =>
        privyCantonWalletPublicKeyDer({ address, publicKey: `00${hex}` }),
      ).toThrowError(
        expect.objectContaining({
          code: "WALLET_PUBLIC_KEY_MISMATCH",
        }) as Error,
      );
    }
  });
});

describe("server wallet resolution and onboarding", () => {
  async function managedSetup(
    options: {
      readonly existing?: boolean;
      readonly now?: () => number;
      readonly policy?: Parameters<typeof allowAllPolicy>[0];
      readonly rawSign?: CantonPrivyServerWalletAdapter["rawSign"];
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
          publicKeyDer: account.publicKeyDer,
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

  it("refuses a topology the backend cannot bind to the request before the policy or Privy raw signing runs", async () => {
    for (const [why, tamper] of TAMPERED_TOPOLOGIES) {
      const partyLedger = createTestPartyLedger();
      tamperTopology(partyLedger, tamper);
      const { adapter, policy, onboard } = await managedSetup({ partyLedger });
      await expect(onboard(), why).rejects.toMatchObject({
        message: expect.stringMatching(/nothing was signed/u),
      });
      expect(partyLedger.generateTopology, why).toHaveBeenCalledTimes(1);
      expect(policy.authorize, why).not.toHaveBeenCalled();
      expect(adapter.rawSign, why).not.toHaveBeenCalled();
      expect(partyLedger.allocate, why).not.toHaveBeenCalled();
    }
  });

  it("creates a canton wallet, raw-signs the topology hash under the policy and verifies it", async () => {
    const { key, adapter, policy, partyLedger, wallet, onboard } =
      await managedSetup();
    await expect(onboard()).resolves.toMatchObject({
      walletKind: "server",
      partyId: `treasury::${key.fingerprint}`,
      outcome: "created",
    });
    // The external ID is derived from the resource key alone.
    const externalId = deriveCantonPrivyStableId("canton_privy", [
      wallet.resourceKey,
    ]);
    expect(adapter.findWalletByExternalId).toHaveBeenCalledTimes(1);
    expect(adapter.findWalletByExternalId).toHaveBeenCalledWith(
      expect.objectContaining({ externalId }),
    );
    expect(adapter.createWallet).toHaveBeenCalledWith(
      expect.objectContaining({ externalId, policyIds: ["policy-1"] }),
    );
    expect(Object.keys(adapter.createWallet.mock.calls[0]![0]).sort()).toEqual([
      "displayName",
      "externalId",
      "idempotencyKey",
      "ownerAuthorizationPublicKeyDer",
      "policyIds",
    ]);
    expect(policy.authorize).toHaveBeenCalledTimes(1);
    const { multiHashHex } = await (partyLedger.generateTopology.mock.results[0]
      ?.value as Promise<{ multiHashHex: string }>);
    expect(adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({ payloadHex: multiHashHex }),
    );
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("refuses a canton wallet whose address is not exactly its key's fingerprint, before any signature", async () => {
    const other = await createEd25519Key("mallory");
    for (const address of [
      other.fingerprint,
      "invalid",
      (await createEd25519Key()).fingerprint.toUpperCase(),
    ]) {
      const { key, adapter, policy, partyLedger, onboard } =
        await managedSetup();
      adapter.createWallet.mockImplementationOnce(async (input) => ({
        walletId: "wallet-1",
        externalId: input.externalId,
        address: address === "invalid" ? key.fingerprint.slice(4) : address,
        publicKeyDer: key.publicKeyDer,
        ownerAuthorizationPublicKeyDer: input.ownerAuthorizationPublicKeyDer,
        additionalSignerIds: [],
        policyIds: input.policyIds,
      }));
      await expect(onboard(), address).rejects.toMatchObject({
        code: "WALLET_PUBLIC_KEY_MISMATCH",
        phase: "wallet",
      });
      expect(policy.authorize).not.toHaveBeenCalled();
      expect(adapter.rawSign).not.toHaveBeenCalled();
      expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    }
  });

  it("refuses a record whose address is the key's Solana or Stellar address, before the policy and raw signing", async () => {
    for (const chain of ["solana", "stellar"] as const) {
      const { key, adapter, policy, partyLedger, onboard } =
        await managedSetup();
      // canonicalCantonPublicKey gives DER SPKI: the raw key is its last 32 bytes.
      const raw = base64ToBytes(
        canonicalCantonPublicKey(key.publicKeyDer),
      ).slice(-32);
      expect(raw).toHaveLength(32);
      const address =
        chain === "solana" ? solanaAddress(raw) : stellarAddress(raw);
      expect(address).toMatch(
        chain === "solana"
          ? /^[1-9A-HJ-NP-Za-km-z]{43,44}$/u
          : /^G[A-Z2-7]{55}$/u,
      );
      for (const lookup of ["find", "create"] as const) {
        const record = (externalId: string): PrivyServerWalletRecord => ({
          walletId: "wallet-1",
          externalId,
          address,
          publicKeyDer: key.publicKeyDer,
          ownerAuthorizationPublicKeyDer: "x",
          additionalSignerIds: [],
          policyIds: ["policy-1"],
        });
        if (lookup === "find") {
          adapter.findWalletByExternalId.mockImplementationOnce(
            async ({ externalId }) => record(externalId),
          );
        } else {
          adapter.createWallet.mockImplementationOnce(async ({ externalId }) =>
            record(externalId),
          );
        }
        await expect(onboard(), `${chain} ${lookup}`).rejects.toMatchObject({
          code: "WALLET_PUBLIC_KEY_MISMATCH",
          phase: "wallet",
        });
      }
      expect(policy.authorize, chain).not.toHaveBeenCalled();
      expect(adapter.rawSign, chain).not.toHaveBeenCalled();
      expect(partyLedger.generateTopology, chain).not.toHaveBeenCalled();
    }
  });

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
      code: "LEDGER_OUTCOME_UNKNOWN",
      rpcCode: -32002,
      outcome: "unknown",
      safeContext: { partyId: `treasury::${key.fingerprint}` },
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
    expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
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
            publicKeyDer: bytesToBase64(invalidDer),
          },
        },
      }),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
    expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
  });

  it("refuses onboarding with no authorization key, creating no wallet and allocating nothing", async () => {
    const { adapter, authorizationKey, policy, partyLedger, wallet, onboard } =
      await managedSetup();
    const secretRef = "ssm://stage/secret-ref-XYZ";
    const der = authorizationKey.publicKeyDer;
    for (const value of [
      undefined,
      null,
      {},
      { keyRef: secretRef },
      { keyRef: "", publicKeyDer: der },
      { keyRef: "   ", publicKeyDer: der },
      { keyRef: secretRef, publicKeyDer: "" },
      { keyRef: secretRef, publicKeyDer: "not base64!" },
    ]) {
      const name = JSON.stringify(value) ?? "undefined";
      // allowCreate: deny by default even where a wallet may be created.
      const error = await onboard({
        wallet: { ...wallet, authorizationKey: value as never },
        allowCreate: true,
      }).catch((caught: unknown) => caught);
      expect(error, name).toBeInstanceOf(CantonPrivyError);
      expect(error, name).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
      });
      const text = `${(error as Error).message}\n${JSON.stringify(toSafeCantonPrivyError(error))}`;
      expect(text, name).not.toContain("secret-ref-XYZ");
      expect(text, name).not.toContain(der);
    }
    expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(adapter.createWallet).not.toHaveBeenCalled();
    expect(adapter.rawSign).not.toHaveBeenCalled();
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("raw-signs with the authorization keyRef it validated, trimmed", async () => {
    const { adapter, authorizationKey, wallet, onboard } = await managedSetup();
    await expect(
      onboard({
        wallet: {
          ...wallet,
          authorizationKey: {
            ...authorizationKey,
            keyRef: `  ${authorizationKey.keyRef}  `,
          },
        },
      }),
    ).resolves.toMatchObject({ outcome: "created" });
    expect(adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({ authorizationKeyRef: authorizationKey.keyRef }),
    );
  });

  it("maps malformed managed-wallet metadata to a typed Privy response error", async () => {
    const { adapter, onboard } = await managedSetup();
    adapter.findWalletByExternalId.mockResolvedValueOnce({
      walletId: 42,
      externalId: "wallet-external-id",
      address: "invalid",
      publicKeyDer: "invalid",
      ownerAuthorizationPublicKeyDer: "invalid",
      policyIds: ["policy-1"],
    } as unknown as PrivyServerWalletRecord);
    await expect(onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      phase: "wallet",
    });
  });

  it("refuses a single-key record without additionalSignerIds, found or created, before the policy or any signature", async () => {
    // A record as an adapter written before organization wallets returns it: no additional_signers at all.
    const withoutSigners = (
      record: PrivyServerWalletRecord | null,
    ): PrivyServerWalletRecord => {
      const { additionalSignerIds: _signers, ...rest } = record!;
      return rest as unknown as PrivyServerWalletRecord;
    };
    for (const lookup of ["find", "create"] as const) {
      const { adapter, policy, partyLedger, onboard } = await managedSetup({
        existing: lookup === "find",
      });
      if (lookup === "find") {
        const find = adapter.findWalletByExternalId.getMockImplementation()!;
        adapter.findWalletByExternalId.mockImplementationOnce(async (input) =>
          withoutSigners(await find(input)),
        );
      } else {
        const create = adapter.createWallet.getMockImplementation()!;
        adapter.createWallet.mockImplementationOnce(async (input) =>
          withoutSigners(await create(input)),
        );
      }
      await expect(onboard(), lookup).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
        phase: "wallet",
      });
      expect(policy.authorize, lookup).not.toHaveBeenCalled();
      expect(adapter.rawSign, lookup).not.toHaveBeenCalled();
      expect(partyLedger.generateTopology, lookup).not.toHaveBeenCalled();
      expect(partyLedger.allocate, lookup).not.toHaveBeenCalled();
    }
  });

  it("refuses a single-key wallet whose Privy record reports additional signers none were configured for", async () => {
    const { adapter, policy, onboard } = await managedSetup({ existing: true });
    const find = adapter.findWalletByExternalId.getMockImplementation()!;
    adapter.findWalletByExternalId.mockImplementationOnce(async (input) => ({
      ...(await find(input))!,
      additionalSignerIds: ["kq-delegate"],
    }));
    await expect(onboard()).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      phase: "wallet",
    });
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(adapter.rawSign).not.toHaveBeenCalled();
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
    expect(adapter.findWalletByExternalId).toHaveBeenCalledWith(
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
      walletKind: "server",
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
    expect(again.outcome).toBe("recovered");
    expect(again.publicKeyDer).toBe(canonicalCantonPublicKey(key.publicKeyDer));
    expect(adapter.rawSign).toHaveBeenCalledTimes(1);
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    // A lookup that misses the party: the allocation is idempotent and reports it already existed.
    partyLedger.findPartyMock.mockResolvedValueOnce({ exists: false });
    const raced = await onboard({ allowCreate: false });
    expect(raced.outcome).toBe("already-existed");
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

  it("never creates a replacement wallet without allowCreate", async () => {
    const { adapter, policy, partyLedger, wallet, onboard } =
      await managedSetup();
    await expect(onboard({ allowCreate: false })).rejects.toMatchObject({
      code: "MANAGED_WALLET_REQUIRES_RECOVERY",
    });
    expect(adapter.findWalletByExternalId).toHaveBeenCalledTimes(1);
    expect(adapter.findWalletByExternalId).toHaveBeenCalledWith(
      expect.objectContaining({
        externalId: deriveCantonPrivyStableId("canton_privy", [
          wallet.resourceKey,
        ]),
      }),
    );
    expect(adapter.createWallet).not.toHaveBeenCalled();
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(adapter.rawSign).not.toHaveBeenCalled();
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
  });

  it.each(["legacyExternalIds", "chainType", "resourcekey"])(
    "refuses a managed wallet with the unknown field %s before any Privy call",
    async (field) => {
      const { adapter, policy, partyLedger, wallet, onboard } =
        await managedSetup();
      await expect(
        onboard({
          wallet: { ...wallet, [field]: "x" } as typeof wallet,
        }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringMatching(/^wallet takes only kind, /u),
      });
      expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
      expect(adapter.createWallet).not.toHaveBeenCalled();
      expect(policy.authorize).not.toHaveBeenCalled();
      expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    },
  );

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
    expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
  });
});

/** Solana's address of an Ed25519 key: base58 (Bitcoin alphabet) of the raw 32 bytes. */
function solanaAddress(raw: Uint8Array): string {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let value = BigInt(`0x${toHex(raw)}`);
  let out = "";
  while (value > 0n) {
    out = alphabet[Number(value % 58n)]! + out;
    value /= 58n;
  }
  for (const byte of raw) {
    if (byte !== 0) break;
    out = `1${out}`;
  }
  return out;
}

/** Stellar's address of an Ed25519 key: StrKey `G…` (version byte 6 << 3, the key, CRC16-XModem little endian, base32). */
function stellarAddress(raw: Uint8Array): string {
  const payload = new Uint8Array([6 << 3, ...raw]);
  let crc = 0;
  for (const byte of payload) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  const bytes = new Uint8Array([...payload, crc & 0xff, crc >> 8]);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let buffer = 0;
  let out = "";
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(buffer >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(buffer << (5 - bits)) & 31];
  return out;
}
