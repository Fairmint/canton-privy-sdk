/**
 * Test fixtures shared by the provider, onboarding and managed-wallet suites. The ports over an in-memory Ledger JSON
 * API are in `./ledger.ts`. Frozen at Phase 0: helper names and signatures never change, only implementations.
 */

import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";
import { vi } from "vitest";

import {
  type Cip103Account,
  type Cip103Command,
  type Cip103DisclosedContract,
} from "../../src/index.js";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  TOKEN_WALLET_ACTIONS,
  allowChoices,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  type CantonLedgerPort,
  type CantonPrivyCommandCheckInput,
  type CantonPrivyCommandPolicy,
  type CantonPrivyPolicy,
  type CantonPrivyServer,
  type CantonPrivyServerOptions,
  type CantonPartyPort,
  type PrivyServerWalletPolicy,
  type PrivyServerWalletRecord,
  type CantonPrivyServerWalletAdapter,
} from "../../src/server.js";
import { serverContextOf } from "../../src/server/backend/create.js";
import type { CantonPrivyBackend } from "../../src/server/backend/options.js";
import { inProcessBackend } from "../../src/server/managed/facade.js";
import type { ServerWalletConfig } from "../../src/server/managed/types.js";
import { TEST_PARTICIPANT_UID, generatedTopology } from "./topology.js";
import { bytesToBase64, base64ToBytes } from "../../src/core/encoding.js";

export { TEST_PARTICIPANT_UID } from "./topology.js";

export const SECRET = "test-binding-secret-with-32-bytes!!";
export const AUDIENCE = "explorer";
export const SYNCHRONIZER = "global-domain::1220abcd";
export const NETWORK_ID = "canton:devnet";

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
  const publicKeyDer = bytesToBase64(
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
    publicKeyDer,
    /** Privy's `canton` address: the key's Canton fingerprint. */
    address: fingerprintEd25519PublicKey(publicKeyDer),
    /** Privy's `canton` public key: hex, `00` and the 32-byte key. */
    privyPublicKey: `00${toHex(base64ToBytes(publicKeyDer))}`,
    fingerprint: fingerprintEd25519PublicKey(publicKeyDer),
    partyId: `${hint}::${fingerprintEd25519PublicKey(publicKeyDer)}`,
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
    publicKeyDer: bytesToBase64(
      new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)),
    ),
  };
}

export type TestHashingScheme =
  | "HASHING_SCHEME_VERSION_V2"
  | "HASHING_SCHEME_VERSION_V3"
  | "HASHING_SCHEME_VERSION_V4";

/** An external call as a test transaction makes it: the bytes as lowercase hex. */
export interface TestExternalCall {
  readonly extensionId: string;
  readonly functionId: string;
  readonly config: string;
  readonly input: string;
  readonly output: string;
}

/**
 * An external call shaped like the one Canton 3.6.4 recorded in Digital Asset's `v4-external-call` vector
 * (`test/vectors/prepared-transactions.ts`): the `echo` function of `test-extension`.
 */
export const TEST_EXTERNAL_CALL: TestExternalCall = Object.freeze({
  extensionId: "test-extension",
  functionId: "echo",
  config: "00ff",
  input: "deadbeef",
  output: "594614b441f946abf428c0a0d1c2dbb5b648f65af9a5b9bdad3a38d22a3fc2d7",
});

/**
 * A real prepared transaction (one create node acting as `partyId`), as the JSON API returns it, with its Canton hash
 * computed by `@canton-network/core-tx-hashing`. A different `note` or `commandId` gives a different hash, as Canton's
 * prepared transactions differ per prepare. With `externalCalls` (V4 only) a second root, a non-consuming exercise of
 * Daml-LF 3 (as Canton 3.6 records one), makes them; with `childExternalCalls` an exercise below that root makes those.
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
  /** External calls made by a second root exercise (hashing scheme V4 only). */
  readonly externalCalls?: readonly TestExternalCall[];
  /** External calls made by an exercise below that second root, its one child (hashing scheme V4 only). */
  readonly childExternalCalls?: readonly TestExternalCall[];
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
  const calls = input.externalCalls ?? [];
  const childCalls = input.childExternalCalls ?? [];
  const callingNodes = calls.length > 0 || childCalls.length > 0;
  const exerciseNode = (
    nodeId: string,
    made: readonly TestExternalCall[],
    children: readonly string[],
  ) => ({
    nodeId,
    versionedNode: {
      oneofKind: "v1" as const,
      v1: {
        nodeType: {
          oneofKind: "exercise" as const,
          exercise: {
            lfVersion: "3",
            contractId: `00${"ce".repeat(33)}`,
            packageName: "test",
            templateId,
            signatories: [input.partyId],
            stakeholders: [input.partyId],
            actingParties: [input.partyId],
            choiceId: "Call",
            consuming: false,
            children: [...children],
            choiceObservers: [],
            byKey: false,
            chosenValue: { sum: { oneofKind: "unit" as const, unit: {} } },
            externalCallResults: made.map((call) => ({
              extensionId: call.extensionId,
              functionId: call.functionId,
              config: fromHex(call.config),
              input: fromHex(call.input),
              output: fromHex(call.output),
            })),
          },
        },
      },
    },
  });
  const callerNodes = !callingNodes
    ? []
    : childCalls.length > 0
      ? [exerciseNode("1", calls, ["2"]), exerciseNode("2", childCalls, [])]
      : [exerciseNode("1", calls, [])];
  const bytes = PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: callingNodes ? "3" : "2.1",
        roots: callingNodes ? ["0", "1"] : ["0"],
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
          ...callerNodes,
        ],
        nodeSeeds: [
          { nodeId: 0, seed: new Uint8Array(32).fill(1) },
          ...callerNodes.map((node) => ({
            nodeId: Number(node.nodeId),
            seed: new Uint8Array(32).fill(1 + Number(node.nodeId)),
          })),
        ],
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
 * A participant in memory, as a mocked {@link CantonLedgerPort}. Like a real ledger port, it prepares under the requested scheme (or `scheme`, a
 * participant answering another) and, under V3 or V4, writes the backend's required `maxRecordTime` into the transaction's
 * metadata. It prepares at `now()` (the backend's clock in tests with a fixed one).
 */
export function createTestLedger(
  options: {
    readonly scheme?: TestHashingScheme;
    readonly now?: () => number;
    /** External calls every prepared transaction makes (a V4 participant). */
    readonly externalCalls?: readonly TestExternalCall[];
    /** External calls an exercise below the calling root makes, in every prepared transaction. */
    readonly childExternalCalls?: readonly TestExternalCall[];
  } = {},
) {
  const now = options.now ?? Date.now;
  let hashes = 0;
  const prepareSubmission = vi.fn<CantonLedgerPort["prepareSubmission"]>(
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
        ...(input.hashingSchemeVersion !== "HASHING_SCHEME_VERSION_V2"
          ? { maxRecordTime: input.maxRecordTime }
          : {}),
        ...(options.externalCalls !== undefined
          ? { externalCalls: options.externalCalls }
          : {}),
        ...(options.childExternalCalls !== undefined
          ? { childExternalCalls: options.childExternalCalls }
          : {}),
      });
    },
  );
  const executeSubmissionAndWait = vi.fn<
    CantonLedgerPort["executeSubmissionAndWait"]
  >(async () => ({ updateId: "update-1", completionOffset: 42 }));
  const read = vi.fn<CantonLedgerPort["read"]>(async () => ({
    offset: 5,
  }));
  return {
    prepareSubmission,
    executeSubmissionAndWait,
    read,
  } satisfies CantonLedgerPort;
}

/**
 * A participant's party onboarding in memory, as a mocked {@link CantonPartyPort}. `allocate` is idempotent. `generateTopology` returns the real topology a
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
    /** Whether a party with several hosts waits for them (the default) until the test adds it to `parties`. */
    readonly pending?: boolean;
  } = {},
) {
  const parties = new Set<string>(options.existing ?? []);
  const participantId = vi.fn<CantonPartyPort["participantId"]>(
    async () => TEST_PARTICIPANT_UID,
  );
  const generateTopology = vi.fn<CantonPartyPort["generateTopology"]>(
    async (input) => {
      const partyId = `${input.partyHint}::${input.publicKeyFingerprint}`;
      return {
        partyId,
        ...(await generatedTopology({
          partyId,
          publicKeyDer: input.publicKeyDer,
          ...(options.protoVersion !== undefined
            ? { protoVersion: options.protoVersion }
            : {}),
          ...(input.hosting !== undefined
            ? {
                participants: input.hosting.participants.map(
                  ({ participantUid, permission }) => ({
                    participantUid,
                    permission: permission === "CONFIRMATION" ? 2 : 3,
                  }),
                ),
                threshold: input.hosting.confirmationThreshold,
              }
            : {}),
        })),
      };
    },
  );
  const allocate = vi.fn<CantonPartyPort["allocate"]>(async (input) => {
    const existed = parties.has(input.partyId);
    if (
      !existed &&
      (input.hosting?.participants.length ?? 1) > 1 &&
      options.pending !== false
    ) {
      return { outcome: "pending" };
    }
    parties.add(input.partyId);
    return { outcome: existed ? "already-existed" : "created" };
  });
  const findParty = vi.fn<CantonPartyPort["findParty"]>(async (input) =>
    parties.has(input.partyId)
      ? { exists: true, hostedHere: options.hostedHere ?? true }
      : { exists: false },
  );
  const notHosted = new Set<string>(options.notHosted ?? []);
  const listParties = vi.fn<CantonPartyPort["listParties"]>(async (input) => ({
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
  }));
  return {
    participantId,
    generateTopology,
    allocate,
    findParty,
    listParties,
    parties,
    findPartyMock: findParty,
    listPartiesMock: listParties,
  } satisfies CantonPartyPort & Record<string, unknown>;
}

export type TestAuth =
  | { readonly type: "session"; readonly publicKeyDer?: string }
  | { readonly type: "managed"; readonly publicKeyDer: string };

/** What {@link decide}'s answer judges: one command of the submission, with its context flattened. */
export interface DecideInput<TCaller> {
  readonly operation: CantonPrivyCommandCheckInput["operation"];
  readonly caller: TCaller;
  readonly account: Cip103Account;
  /** True for an organization operation. */
  readonly organization: boolean;
  readonly command: Cip103Command;
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  readonly synchronizerId?: string;
  readonly packageIdSelectionPreference?: readonly string[];
}

/**
 * A command policy that asks `answer` about each command and allows exactly when every answer is (or resolves to)
 * true; a throw stays a throw.
 */
export function decide<TCaller = unknown>(
  answer: (input: DecideInput<TCaller>) => unknown,
): CantonPrivyCommandPolicy<TCaller> {
  return {
    check: async (input) => {
      for (const command of input.commands) {
        const allowed: unknown = await answer({
          operation: input.operation,
          caller: input.caller,
          account: {
            partyId: input.account.partyId,
            publicKeyDer: input.account.publicKeyDer,
          },
          organization: input.account.organization === true,
          command,
          disclosedContracts: input.disclosedContracts,
          ...(input.synchronizerId !== undefined
            ? { synchronizerId: input.synchronizerId }
            : {}),
          ...(input.packageIdSelectionPreference !== undefined
            ? {
                packageIdSelectionPreference:
                  input.packageIdSelectionPreference,
              }
            : {}),
        });
        if (allowed !== true) return { allow: false };
      }
      return input.commands.length > 0 ? { allow: true } : { allow: false };
    },
  };
}

/** The server's RPC in process, without the `writes` gate: what the server-wallet and organization facades call. */
export function backendOf<TCaller>(
  server: CantonPrivyServer<TCaller>,
): CantonPrivyBackend<TCaller> {
  return inProcessBackend(serverContextOf(server));
}

/** {@link createCantonPrivyServer}, and its in-process backend ({@link backendOf}). */
export async function createTestServer<TCaller>(
  options: CantonPrivyServerOptions<TCaller>,
): Promise<{
  readonly server: CantonPrivyServer<TCaller>;
  readonly backend: CantonPrivyBackend<TCaller>;
}> {
  const server = await createCantonPrivyServer(options);
  return { server, backend: backendOf(server) };
}

/** {@link createTestServer}'s in-process backend alone. */
export async function backendFor<TCaller>(
  options: CantonPrivyServerOptions<TCaller>,
): Promise<CantonPrivyBackend<TCaller>> {
  return (await createTestServer(options)).backend;
}

/**
 * A server whose callers are trusted for any account (the tests check the SDK, not the app's identity rules). `policy`
 * overrides the trusting defaults (`writes` and `account` allow everything; `commands` is the token-wallet rules, or
 * the server's default with `defaultPolicy`).
 */
export async function createTestBackend(
  options: {
    readonly now?: () => number;
    readonly ledger?: ReturnType<typeof createTestLedger>;
    readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
    readonly policy?: Partial<CantonPrivyPolicy<TestAuth>>;
    readonly onError?: CantonPrivyServerOptions<TestAuth>["onError"];
    readonly ttlMs?: number;
    readonly hashingSchemeVersion?: TestHashingScheme;
    readonly externalCalls?: CantonPrivyServerOptions<TestAuth>["externalCalls"];
    readonly partyHosting?: CantonPrivyServerOptions<TestAuth>["partyHosting"];
    /** The replay store (defaults to a new in-memory one), so two instances can share one. */
    readonly replayStore?: CantonPrivyServerOptions<TestAuth>["replayStore"];
    /** Use the server's default command policy instead of the token-wallet rules alone. */
    readonly defaultPolicy?: boolean;
  } = {},
) {
  const ledger =
    options.ledger ??
    createTestLedger(options.now !== undefined ? { now: options.now } : {});
  const partyLedger = options.partyLedger ?? createTestPartyLedger();
  const policy: CantonPrivyPolicy<TestAuth> = {
    writes: () => true,
    account: async (_auth, claimed) => claimed,
    ...(options.defaultPolicy
      ? {}
      : { commands: allowChoices(Object.values(TOKEN_WALLET_ACTIONS)) }),
    ...options.policy,
  };
  const { server, backend } = await createTestServer<TestAuth>({
    audience: AUDIENCE,
    networkId: NETWORK_ID,
    secret: SECRET,
    replayStore: options.replayStore ?? createInMemoryCantonPrivyReplayStore(),
    ...(options.now ? { now: options.now } : {}),
    ledger,
    parties: partyLedger,
    policy,
    ...(options.onError ? { onError: options.onError } : {}),
    ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    ...(options.hashingSchemeVersion !== undefined
      ? { hashingSchemeVersion: options.hashingSchemeVersion }
      : {}),
    ...(options.externalCalls !== undefined
      ? { externalCalls: options.externalCalls }
      : {}),
    ...(options.partyHosting !== undefined
      ? { partyHosting: options.partyHosting }
      : {}),
    synchronizerId: SYNCHRONIZER,
  });
  return { server, backend, ledger, partyLedger };
}

/** Privy's managed-wallet API in memory: one wallet per external ID, keyed by `key`. */
export function createManagedAdapter(
  key: TestKey,
  authorizationKey: { readonly publicKeyDer: string },
  options: {
    readonly walletId?: string;
    readonly existing?: boolean;
    readonly policyIds?: readonly [string, ...string[]];
  } = {},
) {
  const wallets = new Map<string, PrivyServerWalletRecord>();
  const walletFor = (externalId: string): PrivyServerWalletRecord => ({
    walletId: options.walletId ?? "wallet-1",
    externalId,
    address: key.address,
    publicKeyDer: key.publicKeyDer,
    ownerAuthorizationPublicKeyDer: authorizationKey.publicKeyDer,
    additionalSignerIds: [],
    policyIds: options.policyIds ?? ["policy-1"],
  });
  const findWalletByExternalId = vi.fn<
    CantonPrivyServerWalletAdapter["findWalletByExternalId"]
  >(async ({ externalId }) => {
    if (options.existing) return walletFor(externalId);
    return wallets.get(externalId) ?? null;
  });
  const createWallet = vi.fn<CantonPrivyServerWalletAdapter["createWallet"]>(
    async (input) => {
      const wallet = walletFor(input.externalId);
      wallets.set(input.externalId, wallet);
      return wallet;
    },
  );
  const rawSign = vi.fn<CantonPrivyServerWalletAdapter["rawSign"]>(
    async ({ payloadHex }) => ({ signatureHex: await key.signHex(payloadHex) }),
  );
  return { findWalletByExternalId, createWallet, rawSign };
}

export function allowAllPolicy(
  overrides: Partial<PrivyServerWalletPolicy> = {},
): PrivyServerWalletPolicy {
  return {
    id: "managed-canton",
    privyPolicyIds: ["policy-1"],
    authorize: vi.fn<PrivyServerWalletPolicy["authorize"]>(async () => ({
      allow: true,
      decisionId: "decision-1",
    })),
    ...overrides,
  };
}

export function managedWallet(
  authorizationKey: {
    readonly keyRef: string;
    readonly publicKeyDer: string;
  },
  privy: CantonPrivyServerWalletAdapter,
  overrides: Partial<ServerWalletConfig> = {},
): ServerWalletConfig {
  return {
    kind: "server",
    resourceKey: "devnet/app/user-1",
    displayName: "User 1 Canton wallet",
    authorizationKey,
    privy,
    policy: allowAllPolicy(),
    ...overrides,
  };
}
