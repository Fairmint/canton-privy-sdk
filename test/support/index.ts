/** Test fixtures shared by the provider, onboarding and managed-wallet suites. */

import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";
import { vi } from "vitest";

import {
  bytesToBase64,
  base64ToBytes,
  type CantonPrivyCip103Account,
} from "../../src/index.js";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCip103Ledger,
  type CantonPrivyCip103Op,
  type CantonPrivyManagedWallet,
  type CantonPrivyPartyLedger,
  type PrivyManagedCantonPolicy,
  type PrivyManagedWalletRecord,
  type PrivyManagedWalletAdapter,
} from "../../src/server.js";
import { TEST_PARTICIPANT_UID, generatedTopology } from "./topology.js";

export { TEST_PARTICIPANT_UID } from "./topology.js";

export const SECRET = "test-binding-secret-with-32-bytes!!";
export const AUDIENCE = "explorer";
export const SYNCHRONIZER = "global-domain::1220abcd";

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function fromHex(hex: string): Uint8Array {
  return Uint8Array.from({ length: hex.length / 2 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16),
  );
}

export async function createEd25519Key(hint = "alice") {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKeyBase64 = bytesToBase64(
    new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
  );
  const sign = async (message: Uint8Array) =>
    new Uint8Array(
      await crypto.subtle.sign(
        { name: "Ed25519" },
        pair.privateKey,
        Uint8Array.from(message),
      ),
    );
  return {
    publicKeyBase64,
    /** Privy's `canton` address: the key's Canton fingerprint. */
    address: fingerprintEd25519PublicKey(publicKeyBase64),
    /** Privy's `canton` public key: hex, `00` and the 32-byte key. */
    privyPublicKey: `00${toHex(base64ToBytes(publicKeyBase64))}`,
    fingerprint: fingerprintEd25519PublicKey(publicKeyBase64),
    partyId: `${hint}::${fingerprintEd25519PublicKey(publicKeyBase64)}`,
    sign,
    signHex: async (payloadHex: string) =>
      toHex(await sign(fromHex(payloadHex))),
  };
}

export type TestKey = Awaited<ReturnType<typeof createEd25519Key>>;

/** The key as a Privy `canton` embedded wallet, the linked account `usePrivy().user.linkedAccounts` lists. */
export function privyCantonWallet(key: TestKey) {
  return {
    type: "wallet",
    chainType: "canton",
    walletClientType: "privy",
    address: key.address,
    publicKey: key.privyPublicKey,
  } as const;
}

/** Privy's `useSignRawHash().signRawHash` over the key: `{ signature: "0x<128 hex>" }` for `0x<hash>`. */
export function signRawHashWith(key: TestKey) {
  return vi.fn(
    async (input: {
      readonly address: string;
      readonly chainType: string;
      readonly hash: `0x${string}`;
    }): Promise<{ signature: `0x${string}` }> => ({
      signature: `0x${await key.signHex(input.hash.slice(2))}`,
    }),
  );
}

export async function createAuthorizationKey() {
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

export type TestHashingScheme =
  "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3";

/**
 * A real prepared transaction (one create node acting as `partyId`), as the JSON API returns it, with its Canton hash
 * computed by `@canton-network/core-tx-hashing`. A different `note` or `commandId` gives a different hash, as Canton's
 * prepared transactions differ per prepare.
 */
export async function buildPreparedTransaction(input: {
  readonly partyId: string;
  readonly commandId: string;
  readonly note?: string;
  readonly synchronizerId?: string;
  readonly scheme?: TestHashingScheme;
  /** The metadata's `actAs` (defaults to `[partyId]`). */
  readonly actAs?: readonly string[];
  /** The metadata's `maxRecordTime` (ISO-8601), as a participant sets it from the prepare request. */
  readonly maxRecordTime?: string;
  /** The metadata's raw `maxRecordTime` in microseconds (an unsigned 64-bit value on the wire), instead of `maxRecordTime`. */
  readonly maxRecordTimeMicros?: bigint;
  /** The metadata's `preparationTime` in milliseconds (defaults to `Date.now()`, as a participant prepares now). */
  readonly preparationTimeMs?: number;
}): Promise<{
  preparedTransaction: string;
  preparedTransactionHashHex: string;
  hashingSchemeVersion: TestHashingScheme;
}> {
  const scheme = input.scheme ?? "HASHING_SCHEME_VERSION_V2";
  const templateId = {
    packageId: "ab".repeat(32),
    moduleName: "Test",
    entityName: "Note",
  };
  const bytes = PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: "2.1",
        roots: ["0"],
        nodes: [
          {
            nodeId: "0",
            versionedNode: {
              oneofKind: "v1",
              v1: {
                nodeType: {
                  oneofKind: "create",
                  create: {
                    lfVersion: "2.1",
                    contractId: `00${"cd".repeat(33)}`,
                    packageName: "test",
                    templateId,
                    argument: {
                      sum: {
                        oneofKind: "record",
                        record: {
                          recordId: templateId,
                          fields: [
                            {
                              label: "owner",
                              value: {
                                sum: {
                                  oneofKind: "party",
                                  party: input.partyId,
                                },
                              },
                            },
                            {
                              label: "note",
                              value: {
                                sum: {
                                  oneofKind: "text",
                                  text: input.note ?? "",
                                },
                              },
                            },
                          ],
                        },
                      },
                    },
                    signatories: [input.partyId],
                    stakeholders: [input.partyId],
                  },
                },
              },
            },
          },
        ],
        nodeSeeds: [{ nodeId: 0, seed: new Uint8Array(32).fill(1) }],
      },
      metadata: {
        submitterInfo: {
          actAs: [...(input.actAs ?? [input.partyId])],
          commandId: input.commandId,
        },
        synchronizerId: input.synchronizerId ?? SYNCHRONIZER,
        transactionUuid: "53a00b41-b390-4313-80eb-f3ae2f7112e1",
        preparationTime:
          BigInt(input.preparationTimeMs ?? Date.now()) * 1_000n + 48n,
        inputContracts: [],
        // Canton's timestamps are microseconds since the epoch.
        ...(input.maxRecordTimeMicros !== undefined
          ? { maxRecordTime: input.maxRecordTimeMicros }
          : input.maxRecordTime !== undefined
            ? {
                maxRecordTime: BigInt(Date.parse(input.maxRecordTime)) * 1_000n,
              }
            : {}),
      },
    }),
  );
  return {
    preparedTransaction: bytesToBase64(bytes),
    preparedTransactionHashHex: toHex(
      await computePreparedTransactionHash(bytes, scheme),
    ),
    hashingSchemeVersion: scheme,
  };
}

/**
 * A participant in memory. Like `createNodeSdkCip103Ledger`, it prepares under the requested scheme (or `scheme`, a
 * participant answering another) and, under V3, writes the backend's required `maxRecordTime` into the transaction's
 * metadata. It prepares at `now()` (the backend's clock in tests with a fixed one).
 */
export function createTestLedger(
  options: {
    readonly scheme?: TestHashingScheme;
    readonly now?: () => number;
  } = {},
) {
  const now = options.now ?? Date.now;
  let hashes = 0;
  const prepareSubmission = vi.fn<CantonPrivyCip103Ledger["prepareSubmission"]>(
    async (input) => {
      hashes += 1;
      // A fresh transaction (and hash) per prepare, as Canton's prepared transactions differ.
      return buildPreparedTransaction({
        partyId: input.partyId,
        commandId: input.commandId,
        synchronizerId: input.synchronizerId,
        note: String(hashes),
        scheme: options.scheme ?? input.hashingSchemeVersion,
        preparationTimeMs: now(),
        ...(input.hashingSchemeVersion === "HASHING_SCHEME_VERSION_V3"
          ? { maxRecordTime: input.maxRecordTime }
          : {}),
      });
    },
  );
  const executeSubmissionAndWait = vi.fn<
    CantonPrivyCip103Ledger["executeSubmissionAndWait"]
  >(async () => ({ updateId: "update-1", completionOffset: 42 }));
  const read = vi.fn<CantonPrivyCip103Ledger["read"]>(async () => ({
    offset: 5,
  }));
  return { prepareSubmission, executeSubmissionAndWait, read };
}

/**
 * A participant's party onboarding in memory. `allocate` is idempotent. `generateTopology` returns the real topology a
 * Canton 3.7 participant generates for the key and hint (proto v31, or v30 with `protoVersion: 30`), hosted on
 * {@link TEST_PARTICIPANT_UID}, with the visualizer oracle's multi-hash: deterministic for a party, as Canton's is, so
 * a repeat onboarding signs the same hash. `findParty` looks a party up exactly and `listParties` lists every known
 * party in the key's namespace (complete unless `list.complete` is false).
 */
export function createTestPartyLedger(
  options: {
    readonly protoVersion?: 30 | 31;
    /** Parties the participant already has. */
    readonly existing?: readonly string[];
    /** `hostedHere` of every party found; defaults to true. */
    readonly hostedHere?: boolean;
    /** What `listParties` answers as `complete`; defaults to true. */
    readonly list?: { readonly complete: boolean };
    /** Parties the participant knows but does not host. */
    readonly notHosted?: readonly string[];
  } = {},
) {
  const parties = new Set<string>(options.existing ?? []);
  const participantId = vi.fn<CantonPrivyPartyLedger["participantId"]>(
    async () => TEST_PARTICIPANT_UID,
  );
  const generateTopology = vi.fn<CantonPrivyPartyLedger["generateTopology"]>(
    async (input) => {
      const partyId = `${input.partyHint}::${input.publicKeyFingerprint}`;
      return {
        partyId,
        ...(await generatedTopology({
          partyId,
          publicKeyBase64: input.publicKeyBase64,
          ...(options.protoVersion !== undefined
            ? { protoVersion: options.protoVersion }
            : {}),
        })),
      };
    },
  );
  const allocate = vi.fn<CantonPrivyPartyLedger["allocate"]>(async (input) => {
    const existed = parties.has(input.partyId);
    parties.add(input.partyId);
    return { outcome: existed ? "already-existed" : "created" };
  });
  const findParty = vi.fn<CantonPrivyPartyLedger["findParty"]>(async (input) =>
    parties.has(input.partyId)
      ? { exists: true, hostedHere: options.hostedHere ?? true }
      : { exists: false },
  );
  const notHosted = new Set<string>(options.notHosted ?? []);
  const listParties = vi.fn<CantonPrivyPartyLedger["listParties"]>(
    async (input) => ({
      parties: [
        ...[...parties].map((partyId) => ({
          partyId,
          hostedHere: options.hostedHere ?? true,
        })),
        ...[...notHosted].map((partyId) => ({ partyId, hostedHere: false })),
      ].filter((party) =>
        party.partyId.endsWith(`::${input.publicKeyFingerprint}`),
      ),
      complete: options.list?.complete ?? true,
    }),
  );
  return {
    participantId,
    generateTopology,
    allocate,
    findParty,
    listParties,
    parties,
    findPartyMock: findParty,
    listPartiesMock: listParties,
  };
}

export type TestAuth =
  | { readonly type: "session"; readonly publicKeyBase64?: string }
  | { readonly type: "managed"; readonly publicKeyBase64: string };

/** A backend whose callers are trusted for any account (the tests check the SDK, not the app's identity rules). */
export async function createTestBackend(
  options: {
    readonly now?: () => number;
    readonly ledger?: ReturnType<typeof createTestLedger>;
    readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
    readonly resolveAccount?: (
      auth: TestAuth,
      claimed: CantonPrivyCip103Account,
      context: { readonly op: CantonPrivyCip103Op },
    ) => Promise<CantonPrivyCip103Account | null>;
    readonly authorizeCommand?: Parameters<
      typeof createCantonPrivyCip103Backend<TestAuth>
    >[0]["authorizeCommand"];
    readonly onError?: Parameters<
      typeof createCantonPrivyCip103Backend<TestAuth>
    >[0]["onError"];
    readonly ttlMs?: number;
    readonly hashingSchemeVersion?: TestHashingScheme;
    /** Use the backend's default command policy instead of the token-wallet rules alone. */
    readonly defaultPolicy?: boolean;
    readonly tokenWallet?: Parameters<
      typeof createCantonPrivyCip103Backend<TestAuth>
    >[0]["tokenWallet"];
  } = {},
) {
  const ledger =
    options.ledger ??
    createTestLedger(options.now !== undefined ? { now: options.now } : {});
  const partyLedger = options.partyLedger ?? createTestPartyLedger();
  const backend = await createCantonPrivyCip103Backend<TestAuth>({
    audience: AUDIENCE,
    secret: SECRET,
    replayStore: createInMemoryCantonPrivyReplayStore(),
    ...(options.now ? { now: options.now } : {}),
    ledger,
    resolveAccount:
      options.resolveAccount ?? (async (_auth, claimed) => claimed),
    ...(options.defaultPolicy
      ? {}
      : {
          authorizeCommand:
            options.authorizeCommand ??
            allowCantonPrivyCip103Choices(
              CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
            ),
        }),
    ...(options.onError ? { onError: options.onError } : {}),
    ...(options.tokenWallet !== undefined
      ? { tokenWallet: options.tokenWallet }
      : {}),
    ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    ...(options.hashingSchemeVersion !== undefined
      ? { hashingSchemeVersion: options.hashingSchemeVersion }
      : {}),
    synchronizerId: SYNCHRONIZER,
    onboarding: { ledger: partyLedger, authorizeParty: () => true },
  });
  return { backend, ledger, partyLedger };
}

/** Privy's managed-wallet API in memory: one wallet per external ID, keyed by `key`. */
export function createManagedAdapter(
  key: TestKey,
  authorizationKey: { readonly publicKeyDerBase64: string },
  options: {
    readonly walletId?: string;
    readonly existing?: boolean;
    readonly policyIds?: readonly [string, ...string[]];
  } = {},
) {
  const wallets = new Map<string, PrivyManagedWalletRecord>();
  const walletFor = (externalId: string): PrivyManagedWalletRecord => ({
    walletId: options.walletId ?? "wallet-1",
    externalId,
    address: key.address,
    publicKeyBase64: key.publicKeyBase64,
    ownerAuthorizationPublicKeyDerBase64: authorizationKey.publicKeyDerBase64,
    additionalSignerIds: [],
    policyIds: options.policyIds ?? ["policy-1"],
  });
  const findWalletByExternalId = vi.fn<
    PrivyManagedWalletAdapter["findWalletByExternalId"]
  >(async ({ externalId }) => {
    if (options.existing) return walletFor(externalId);
    return wallets.get(externalId) ?? null;
  });
  const createWallet = vi.fn<PrivyManagedWalletAdapter["createWallet"]>(
    async (input) => {
      const wallet = walletFor(input.externalId);
      wallets.set(input.externalId, wallet);
      return wallet;
    },
  );
  const rawSign = vi.fn<PrivyManagedWalletAdapter["rawSign"]>(
    async ({ payloadHex }) => ({ signatureHex: await key.signHex(payloadHex) }),
  );
  return { findWalletByExternalId, createWallet, rawSign };
}

export function allowAllPolicy(
  overrides: Partial<PrivyManagedCantonPolicy> = {},
): PrivyManagedCantonPolicy {
  return {
    id: "managed-canton",
    privyPolicyIds: ["policy-1"],
    authorize: vi.fn<PrivyManagedCantonPolicy["authorize"]>(async () => ({
      allow: true,
      decisionId: "decision-1",
    })),
    ...overrides,
  };
}

export function managedWallet(
  authorizationKey: {
    readonly keyRef: string;
    readonly publicKeyDerBase64: string;
  },
  privy: PrivyManagedWalletAdapter,
  overrides: Partial<CantonPrivyManagedWallet> = {},
): CantonPrivyManagedWallet {
  return {
    kind: "privy-managed",
    resourceKey: "devnet/5n/user-1",
    displayName: "User 1 Canton wallet",
    authorizationKey,
    privy,
    policy: allowAllPolicy(),
    ...overrides,
  };
}
