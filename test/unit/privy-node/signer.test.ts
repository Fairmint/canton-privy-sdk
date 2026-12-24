/**
 * `createPrivyCantonSigner` and `server.serverWallet(spec).signer()`: standalone signers over a Privy `canton` wallet,
 * with a real `PrivyClient` over the fake Privy API.
 */
import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { verifyCantonHashSignature } from "@fairmint/canton-protocol/signature";
import { describe, expect, it, vi } from "vitest";

import {
  CantonPrivyError,
  MAX_COMMANDS_PER_SUBMISSION,
} from "../../../src/index.js";
import {
  createPrivyCantonSigner,
  type CantonPrivySigner,
  type CantonPrivySignerPolicy,
  type CantonPrivyQuorumSigner,
  type CantonWalletSdkPrepareResponse,
} from "../../../src/privy-node.js";
import {
  allowChoices,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  TOKEN_WALLET_ACTIONS,
  type CantonPrivyCommandPolicy,
} from "../../../src/server.js";
import { privyServerWallets } from "../../../src/privy-node.js";
import { base64ToBytes } from "../../../src/core/encoding.js";
import {
  AUDIENCE,
  buildPreparedTransaction,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  NETWORK_ID,
  SECRET,
  SYNCHRONIZER,
  TEST_EXTERNAL_CALL,
  TEST_PARTICIPANT_UID,
  type TestAuth,
} from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
} from "../../support/privy-api.js";
import {
  buildRollbackTransaction,
  buildRootsTransaction,
  fakeWalletSdk,
} from "../../support/privy-signer.js";
import { generatedTopology } from "../../support/topology.js";

function allowPolicy(
  overrides: Partial<CantonPrivySignerPolicy> = {},
): CantonPrivySignerPolicy {
  return {
    id: "signer-v1",
    privyPolicyIds: ["policy-1"],
    authorize: vi.fn<CantonPrivySignerPolicy["authorize"]>(async () => ({
      allow: true,
      decisionId: "decision-1",
    })),
    ...overrides,
  };
}

async function setup() {
  const key = await createEd25519Key("treasury");
  const api = createFakePrivyApi(key);
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  const app = await generateP256KeyPair();
  const rawSigns = () => api.calls("POST", /\/raw_sign$/u);
  return { key, api, client, app, rawSigns };
}

async function keySigner(
  s: Awaited<ReturnType<typeof setup>>,
  policy = allowPolicy(),
  participantId?: string,
): Promise<CantonPrivySigner> {
  const signer = await createPrivyCantonSigner({
    client: s.client,
    authorizationKey: s.app.privateKey,
    wallet: { resourceKey: "devnet/treasury", create: true },
    policy,
    ...(participantId !== undefined ? { participantId } : {}),
  });
  if (signer.kind !== "key") throw new Error("expected a single-key signer");
  return signer;
}

async function expectCode(promise: Promise<unknown>, code: string) {
  const error: unknown = await promise.then(
    () => undefined,
    (thrown: unknown) => thrown,
  );
  expect(error).toBeInstanceOf(CantonPrivyError);
  expect((error as CantonPrivyError).code).toBe(code);
  return error as CantonPrivyError;
}

describe("createPrivyCantonSigner: a single-key wallet", () => {
  it("exposes the key raw (DA) and DER, signs a transaction of its party under the fallback, verified", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const signer = await keySigner(s, policy);
    expect(signer.publicKey.fingerprint).toBe(s.key.fingerprint);
    expect(signer.publicKey.der).toBe(signer.publicKeyBase64);
    expect(base64ToBytes(signer.publicKey.raw)).toHaveLength(32);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    const signature = await signer.signPreparedTransaction({
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: tx.preparedTransactionHashHex,
      hashingSchemeVersion: tx.hashingSchemeVersion,
    });
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature,
        publicKey: signer.publicKey.raw,
      }),
    ).resolves.toBe(true);
    // The policy saw the intent read from the bytes: the party, the metadata's command and synchronizer, the command.
    const [intent, options] = vi.mocked(policy.authorize).mock.calls[0] ?? [];
    expect(intent).toMatchObject({
      kind: "transaction",
      partyId: s.key.partyId,
      commandId: "cmd-1",
      synchronizerId: SYNCHRONIZER,
      prepared: { payloadHex: tx.preparedTransactionHashHex },
    });
    expect(intent?.kind === "transaction" && intent.commands).toHaveLength(1);
    expect(options?.knownContracts).toBeDefined();
    expect(s.rawSigns()).toHaveLength(1);
  });

  it("refuses a transaction acting as another party when nothing is expected, before the policy or Privy", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const signer = await keySigner(s, policy);
    const other = await createEd25519Key("other");
    const tx = await buildPreparedTransaction({
      partyId: other.partyId,
      commandId: "cmd-1",
    });
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: tx.hashingSchemeVersion,
      }),
      "SIGNER_PARTY_MISMATCH",
    );
    // Two parties, one of them the signer's: also refused without an expected actAs.
    const both = await buildPreparedTransaction({
      partyId: s.key.partyId,
      actAs: [s.key.partyId, other.partyId],
      commandId: "cmd-2",
    });
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: both.preparedTransaction,
        preparedTransactionHash: both.preparedTransactionHashHex,
        hashingSchemeVersion: both.hashingSchemeVersion,
      }),
      "SIGNER_PARTY_MISMATCH",
    );
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(s.rawSigns()).toHaveLength(0);
  });

  it("binds the transaction to expected: another command ID is refused, the exact set of parties is signed", async () => {
    const s = await setup();
    const signer = await keySigner(s);
    const other = await createEd25519Key("other");
    const both = await buildPreparedTransaction({
      partyId: s.key.partyId,
      actAs: [s.key.partyId, other.partyId],
      commandId: "cmd-2",
    });
    const input = {
      preparedTransaction: both.preparedTransaction,
      preparedTransactionHash: both.preparedTransactionHashHex,
      hashingSchemeVersion: both.hashingSchemeVersion,
    };
    await expectCode(
      signer.signPreparedTransaction({
        ...input,
        expected: { actAs: [s.key.partyId, other.partyId], commandId: "x" },
      }),
      "HASH_MISMATCH",
    );
    await expect(
      signer.signPreparedTransaction({
        ...input,
        expected: { actAs: [other.partyId, s.key.partyId] },
      }),
    ).resolves.toMatch(/^[A-Za-z0-9+/]+=*$/u);
  });

  it("asks the policy with a V4 transaction's external calls, and never signs calls too large to show", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const signer = await keySigner(s, policy);
    const maxRecordTime = new Date(Date.now() + 60 * 60_000).toISOString();
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
      scheme: "HASHING_SCHEME_VERSION_V4",
      maxRecordTime,
      externalCalls: [TEST_EXTERNAL_CALL],
    });
    await expect(
      signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4",
      }),
    ).resolves.toMatch(/^[A-Za-z0-9+/]+=*$/u);
    const intent = vi.mocked(policy.authorize).mock.calls[0]?.[0];
    expect(
      intent?.kind === "transaction" ? intent.prepared.externalCalls : [],
    ).toEqual([TEST_EXTERNAL_CALL]);
    const large = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-2",
      scheme: "HASHING_SCHEME_VERSION_V4",
      maxRecordTime,
      externalCalls: [{ ...TEST_EXTERNAL_CALL, input: "ab".repeat(8_193) }],
    });
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: large.preparedTransaction,
        preparedTransactionHash: large.preparedTransactionHashHex,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4",
      }),
      "UNSUPPORTED_TRANSACTION",
    );
    expect(policy.authorize).toHaveBeenCalledTimes(1);
    expect(s.rawSigns()).toHaveLength(1);
  });

  it("refuses a hash that is not the transaction's, and a scheme it does not know", async () => {
    const s = await setup();
    const signer = await keySigner(s);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: "ab".repeat(32),
        hashingSchemeVersion: tx.hashingSchemeVersion,
      }),
      "HASH_MISMATCH",
    );
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V5" as never,
      }),
      "INVALID_SIGNING_REQUEST",
    );
    expect(s.rawSigns()).toHaveLength(0);
  });

  it("signs a two-root transaction, asking the policy with both commands, and refuses one with a rollback root among them", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const signer = await keySigner(s, policy);
    const tx = await buildRootsTransaction(s.key.partyId, ["create", "create"]);
    const signature = await signer.signPreparedTransaction({
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: tx.preparedTransactionHashHex,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature,
        publicKey: signer.publicKey.raw,
      }),
    ).resolves.toBe(true);
    const intent = vi.mocked(policy.authorize).mock.calls[0]?.[0];
    expect(intent?.kind).toBe("transaction");
    expect(intent?.kind === "transaction" ? intent.commands : []).toHaveLength(
      2,
    );
    const mixed = await buildRootsTransaction(s.key.partyId, [
      "create",
      "rollback",
    ]);
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: mixed.preparedTransaction,
        preparedTransactionHash: mixed.preparedTransactionHashHex,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
      "UNSUPPORTED_TRANSACTION",
    );
    expect(policy.authorize).toHaveBeenCalledTimes(1);
    expect(s.rawSigns()).toHaveLength(1);
  });

  it("refuses a fetch root among creates and one root too many as UNSUPPORTED_TRANSACTION, before the policy or Privy", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const signer = await keySigner(s, policy);
    for (const roots of [
      ["create", "fetch"],
      Array.from(
        { length: MAX_COMMANDS_PER_SUBMISSION + 1 },
        () => "create" as const,
      ),
    ] as const) {
      const tx = await buildRootsTransaction(s.key.partyId, roots);
      await expectCode(
        signer.signPreparedTransaction({
          preparedTransaction: tx.preparedTransaction,
          preparedTransactionHash: tx.preparedTransactionHashHex,
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        }),
        "UNSUPPORTED_TRANSACTION",
      );
    }
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(s.rawSigns()).toHaveLength(0);
  });

  it("refuses a transaction with a rollback root as UNSUPPORTED_TRANSACTION: never signed blind", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const signer = await keySigner(s, policy);
    const tx = await buildRollbackTransaction(s.key.partyId);
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
      "UNSUPPORTED_TRANSACTION",
    );
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(s.rawSigns()).toHaveLength(0);
  });

  it("refuses a topology with no participant configured and none expected; signs one hosted on its participant", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const topology = await generatedTopology({
      partyId: s.key.partyId,
      publicKeyDer: s.key.publicKeyDer,
    });
    const input = {
      partyId: s.key.partyId,
      topologyTransactions: topology.topologyTransactions,
      multiHash: topology.multiHashHex,
    };
    const unhosted = await keySigner(s, policy);
    await expectCode(unhosted.signTopology(input), "INVALID_SIGNING_REQUEST");
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(s.rawSigns()).toHaveLength(0);

    // Expected participants stand in for the configured one.
    await expect(
      unhosted.signTopology({
        ...input,
        expected: {
          participants: [
            {
              participantUid: TEST_PARTICIPANT_UID,
              permission: "CONFIRMATION",
            },
          ],
        },
      }),
    ).resolves.toBeTypeOf("string");

    const hosted = await keySigner(s, policy, TEST_PARTICIPANT_UID);
    const signature = await hosted.signTopology(input);
    await expect(
      verifyCantonHashSignature({
        hash: topology.multiHashHex,
        signature,
        publicKey: hosted.publicKey.der,
      }),
    ).resolves.toBe(true);
    expect(vi.mocked(policy.authorize).mock.calls.at(-1)?.[0]).toMatchObject({
      kind: "party",
      partyId: s.key.partyId,
      partyHint: "treasury",
    });

    // Another participant than the configured one: refused.
    const elsewhere = await keySigner(
      s,
      policy,
      `participant2::1220${"cd".repeat(32)}`,
    );
    await expectCode(elsewhere.signTopology(input), "HASH_MISMATCH");
  });

  it("gives the approver every host and the threshold from the signed topology, not from expected", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const second = `participant2::1220${"cd".repeat(32)}`;
    const third = `participant3::1220${"ef".repeat(32)}`;
    const topology = await generatedTopology({
      partyId: s.key.partyId,
      publicKeyDer: s.key.publicKeyDer,
      participants: [
        { participantUid: third, permission: 1 },
        { participantUid: TEST_PARTICIPANT_UID, permission: 2 },
        { participantUid: second, permission: 3 },
      ],
      threshold: 2,
    });
    const signer = await keySigner(s, policy);
    await signer.signTopology({
      partyId: s.key.partyId,
      topologyTransactions: topology.topologyTransactions,
      multiHash: topology.multiHashHex,
      expected: {
        participants: [
          { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
          { participantUid: second, permission: "OBSERVATION" },
          { participantUid: third, permission: "SUBMISSION" },
        ],
        threshold: 2,
      },
    });
    const intent = vi.mocked(policy.authorize).mock.calls[0]?.[0];
    // In the topology's own order, which is not the caller's.
    expect(intent).toMatchObject({
      kind: "party",
      hosting: {
        participants: [
          { participantUid: third, permission: "SUBMISSION" },
          { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
          { participantUid: second, permission: "OBSERVATION" },
        ],
        threshold: 2,
      },
    });

    // One host, nothing expected: shown too.
    const alone = await generatedTopology({
      partyId: s.key.partyId,
      publicKeyDer: s.key.publicKeyDer,
    });
    const hosted = await keySigner(s, policy, TEST_PARTICIPANT_UID);
    await hosted.signTopology({
      partyId: s.key.partyId,
      topologyTransactions: alone.topologyTransactions,
      multiHash: alone.multiHashHex,
    });
    expect(vi.mocked(policy.authorize).mock.calls.at(-1)?.[0]).toMatchObject({
      hosting: {
        participants: [
          { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
        ],
        threshold: 1,
      },
    });
  });

  it("refuses a threshold above the hosts that confirm: an observer does not count", async () => {
    const s = await setup();
    const policy = allowPolicy();
    const observer = `participant2::1220${"cd".repeat(32)}`;
    const topology = await generatedTopology({
      partyId: s.key.partyId,
      publicKeyDer: s.key.publicKeyDer,
      participants: [
        { participantUid: TEST_PARTICIPANT_UID, permission: 2 },
        { participantUid: observer, permission: 3 },
      ],
      threshold: 2,
    });
    const signer = await keySigner(s, policy);
    await expectCode(
      signer.signTopology({
        partyId: s.key.partyId,
        topologyTransactions: topology.topologyTransactions,
        multiHash: topology.multiHashHex,
        expected: {
          participants: [
            {
              participantUid: TEST_PARTICIPANT_UID,
              permission: "CONFIRMATION",
            },
            { participantUid: observer, permission: "OBSERVATION" },
          ],
          threshold: 2,
        },
      }),
      "INVALID_SIGNING_REQUEST",
    );
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(s.rawSigns()).toHaveLength(0);
  });

  it("refuses a signature that does not verify against the wallet's key, and never returns it", async () => {
    const s = await setup();
    const signer = await keySigner(s);
    s.api.state.signWith = await createEd25519Key("impostor");
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: tx.hashingSchemeVersion,
      }),
      "PRIVY_SIGNATURE_INVALID",
    );
  });

  it("asks the policy before Privy: a denial signs nothing", async () => {
    const s = await setup();
    const signer = await keySigner(
      s,
      allowPolicy({
        authorize: async () => ({ allow: false, reason: "not today" }),
      }),
    );
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    await expectCode(
      signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: tx.hashingSchemeVersion,
      }),
      "MANAGED_POLICY_DENIED",
    );
    expect(s.rawSigns()).toHaveLength(0);
  });

  it("signs messages only when the policy allows them", async () => {
    const s = await setup();
    await expectCode(
      (await keySigner(s)).signMessage("hello"),
      "MANAGED_POLICY_DENIED",
    );
    const allowing = await keySigner(
      s,
      allowPolicy({ allowMessage: (message) => message === "hello" }),
    );
    await expect(allowing.signMessage("hello")).resolves.toBeTypeOf("string");
    await expectCode(allowing.signMessage("other"), "MANAGED_POLICY_DENIED");
    expect(s.rawSigns()).toHaveLength(1);
  });

  it("submits through DA's wallet SDK: prepare, sign acting as exactly the party, execute", async () => {
    const s = await setup();
    const signer = await keySigner(s);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    const wallet = fakeWalletSdk({
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: Buffer.from(
        fromHex(tx.preparedTransactionHashHex),
      ).toString("base64"),
      hashingSchemeVersion: tx.hashingSchemeVersion,
    });
    await expect(
      signer.submit(wallet.sdk, {
        partyId: s.key.partyId,
        commands: [{ ExerciseCommand: {} }],
      }),
    ).resolves.toEqual({ updateId: "update-1" });
    expect(wallet.executed).toHaveLength(1);
    expect(wallet.executed[0]?.partyId).toBe(s.key.partyId);
    // Another key's party is refused before the wallet SDK prepares anything.
    const other = await createEd25519Key("other");
    await expectCode(
      signer.submit(wallet.sdk, { partyId: other.partyId, commands: [] }),
      "SIGNER_PARTY_MISMATCH",
    );
    expect(wallet.prepares).toHaveLength(1);
  });

  it.each([
    // What DA's LedgerProvider rejects with: the participant's JSON error body.
    [
      "a final verdict",
      {
        code: "LOCAL_VERDICT_LOCKED_CONTRACTS",
        cause: "contention",
        errorCategory: 2,
        grpcCodeValue: 10,
        context: { definite_answer: "true" },
      },
      "LEDGER_REJECTED",
      "rejected",
    ],
    [
      "a contract that is gone",
      {
        code: "CONTRACT_NOT_FOUND",
        cause: "not found",
        errorCategory: 11,
        grpcCodeValue: 5,
      },
      "LEDGER_REJECTED",
      "rejected",
    ],
    [
      "a duplicate: an earlier copy may have executed",
      {
        code: "DUPLICATE_COMMAND",
        cause: "duplicate",
        errorCategory: 10,
        grpcCodeValue: 6,
      },
      "LEDGER_OUTCOME_UNKNOWN",
      "unknown",
    ],
    [
      "a refusal Canton says is not definite",
      {
        code: "CONTRACT_NOT_FOUND",
        cause: "not found",
        errorCategory: 11,
        definiteAnswer: false,
      },
      "LEDGER_OUTCOME_UNKNOWN",
      "unknown",
    ],
    [
      "a lost answer",
      new TypeError("fetch failed"),
      "LEDGER_OUTCOME_UNKNOWN",
      "unknown",
    ],
  ])(
    "says whether a failed execute may have run: %s",
    async (_name, failure, code, outcome) => {
      const s = await setup();
      const signer = await keySigner(s);
      const tx = await buildPreparedTransaction({
        partyId: s.key.partyId,
        commandId: "cmd-1",
      });
      const wallet = fakeWalletSdk(
        {
          preparedTransaction: tx.preparedTransaction,
          preparedTransactionHash: Buffer.from(
            fromHex(tx.preparedTransactionHashHex),
          ).toString("base64"),
          hashingSchemeVersion: tx.hashingSchemeVersion,
        },
        failure,
      );
      const error: unknown = await signer
        .submit(wallet.sdk, {
          partyId: s.key.partyId,
          commands: [{ ExerciseCommand: {} }],
        })
        .catch((cause: unknown) => cause);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({ code, outcome, cause: failure });
      expect(wallet.executed).toHaveLength(1);
    },
  );

  it("signs a submission only under the hashing scheme it expects, never the answer's", async () => {
    const s = await setup();
    const signer = await keySigner(s);
    const answer = async (
      scheme: "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3",
    ) => {
      const tx = await buildPreparedTransaction({
        partyId: s.key.partyId,
        commandId: "cmd-1",
        scheme,
      });
      return {
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: Buffer.from(
          fromHex(tx.preparedTransactionHashHex),
        ).toString("base64"),
        hashingSchemeVersion: tx.hashingSchemeVersion as string,
      };
    };
    const v2 = await answer("HASHING_SCHEME_VERSION_V2");
    const v3 = await answer("HASHING_SCHEME_VERSION_V3");
    const refused = async (
      prepared: CantonWalletSdkPrepareResponse,
      hashingSchemeVersion?:
        "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3",
    ) => {
      const wallet = fakeWalletSdk(prepared);
      const error = await signer
        .submit(wallet.sdk, {
          partyId: s.key.partyId,
          commands: [{ ExerciseCommand: {} }],
          ...(hashingSchemeVersion === undefined
            ? {}
            : { hashingSchemeVersion }),
        })
        .then(
          () => undefined,
          (cause: unknown) => cause,
        );
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect((error as CantonPrivyError).code).toBe("INVALID_SIGNING_REQUEST");
      expect((error as CantonPrivyError).outcome).toBe("not-submitted");
      expect(wallet.executed).toHaveLength(0);
      return wallet;
    };
    // A downgrade: V3 asked for, the answer is V2.
    const downgraded = await refused(v2, "HASHING_SCHEME_VERSION_V3");
    // The scheme is checked, not sent: DA's wallet SDK names none in its prepare.
    expect(downgraded.prepares[0]).not.toHaveProperty("hashingSchemeVersion");
    // The default is V2: a V3 answer is refused too.
    await refused(v3);
    // A scheme this package does not hash, and none at all.
    await refused({ ...v3, hashingSchemeVersion: "HASHING_SCHEME_VERSION_V5" });
    await refused({ ...v3, hashingSchemeVersion: undefined as never });
    expect(s.rawSigns()).toHaveLength(0);
    const wallet = fakeWalletSdk(v3);
    await expect(
      signer.submit(wallet.sdk, {
        partyId: s.key.partyId,
        commands: [{ ExerciseCommand: {} }],
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      }),
    ).resolves.toEqual({ updateId: "update-1" });
    expect(s.rawSigns()).toHaveLength(1);
  });

  it("signs node-sdk's payload only from the bytes its context carries", async () => {
    const s = await setup();
    const signer = await keySigner(s);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    const request = {
      purpose: "interactive-submission" as const,
      operationId: "op-1",
      partyId: s.key.partyId,
      publicKeyBase64: signer.publicKeyBase64,
      publicKeyFingerprint: signer.publicKey.fingerprint,
      synchronizerId: SYNCHRONIZER,
      payloadHex: tx.preparedTransactionHashHex,
      payloadBase64: "",
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    };
    await expectCode(
      signer.signCantonPayload(request),
      "UNSUPPORTED_TRANSACTION",
    );
    const { signatureBase64 } = await signer.signCantonPayload({
      ...request,
      context: {
        preparedTransaction: tx.preparedTransaction,
        hashingSchemeVersion: tx.hashingSchemeVersion,
      },
    });
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature: signatureBase64,
        publicKey: signer.publicKey.der,
      }),
    ).resolves.toBe(true);
    await expectCode(
      signer.signCantonPayload({
        ...request,
        payloadHex: "cd".repeat(32),
        context: {
          preparedTransaction: tx.preparedTransaction,
          hashingSchemeVersion: tx.hashingSchemeVersion,
        },
      }),
      "HASH_MISMATCH",
    );
  });

  it("finds a wallet by ID and refuses one owned by another key, or missing", async () => {
    const s = await setup();
    const signer = await keySigner(s);
    const created = s.api.wallets[0];
    expect(created).toBeDefined();
    const byId = await createPrivyCantonSigner({
      client: s.client,
      authorizationKey: s.app.privateKey,
      wallet: { walletId: created?.id ?? "" },
      policy: allowPolicy(),
    });
    expect(byId.publicKey).toEqual(signer.publicKey);
    const stranger = await generateP256KeyPair();
    await expectCode(
      createPrivyCantonSigner({
        client: s.client,
        authorizationKey: stranger.privateKey,
        wallet: { walletId: created?.id ?? "" },
        policy: allowPolicy(),
      }),
      "WALLET_OWNERSHIP_MISMATCH",
    );
    await expectCode(
      createPrivyCantonSigner({
        client: s.client,
        authorizationKey: s.app.privateKey,
        wallet: { walletId: "wallet-missing" },
        policy: allowPolicy(),
      }),
      "NO_CANTON_WALLET",
    );
    await expectCode(
      createPrivyCantonSigner({
        client: s.client,
        authorizationKey: s.app.privateKey,
        wallet: { resourceKey: "devnet/elsewhere" },
        policy: allowPolicy(),
      }),
      "MANAGED_WALLET_REQUIRES_RECOVERY",
    );
  });
});

describe("createPrivyCantonSigner: a key-quorum wallet", () => {
  async function quorumSigner(s: Awaited<ReturnType<typeof setup>>) {
    const alice = await s.api.addUser("alice");
    const quorum = await s.client.keyQuorums().create({
      user_ids: [alice.userId],
      authorization_threshold: 1,
      display_name: "org",
    });
    const wallet = await s.client.wallets().create({
      chain_type: "canton",
      external_id: "org-wallet",
      owner_id: quorum.id,
      policy_ids: ["policy-1"],
      idempotency_key: "org-wallet-1",
    });
    const signer = await createPrivyCantonSigner({
      client: s.client,
      authorizationKey: s.app.privateKey,
      wallet: { walletId: wallet.id },
      policy: allowPolicy(),
      participantId: TEST_PARTICIPANT_UID,
    });
    if (signer.kind !== "quorum") throw new Error("expected a quorum signer");
    return { signer: signer as CantonPrivyQuorumSigner, aliceId: alice.userId };
  }

  it("opens an intent instead of signing, and returns the members' signature once executed, verified", async () => {
    const s = await setup();
    const { signer, aliceId } = await quorumSigner(s);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    const pending = await signer.signPreparedTransaction({
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: tx.preparedTransactionHashHex,
      hashingSchemeVersion: tx.hashingSchemeVersion,
    });
    expect(pending).toMatchObject({
      status: "pending",
      hashHex: tx.preparedTransactionHashHex,
    });
    expect(s.rawSigns()).toHaveLength(1); // the intent's raw sign, not a signature
    await expect(
      signer.signature({ intentId: pending.intentId }),
    ).resolves.toEqual({ status: "pending", intentId: pending.intentId });
    const intent = s.api.intents.get(pending.intentId);
    if (!intent) throw new Error("no intent");
    intent.status = "executed";
    intent.signatureHex = `0x${await s.key.signHex(tx.preparedTransactionHashHex)}`;
    // Executed without the current quorum's approvals (opened under other signers): never returned.
    await expectCode(
      signer.signature({ intentId: pending.intentId }),
      "STATE_CONFLICT",
    );
    intent.signers.add(aliceId);
    const signed = await signer.signature({ intentId: pending.intentId });
    expect(signed).toMatchObject({ status: "signed" });
    // A signature by another key is refused.
    intent.signatureHex = `0x${await (await createEd25519Key("x")).signHex(tx.preparedTransactionHashHex)}`;
    await expectCode(
      signer.signature({ intentId: pending.intentId }),
      "PRIVY_SIGNATURE_INVALID",
    );
    intent.status = "rejected";
    await expect(
      signer.signature({ intentId: pending.intentId }),
    ).resolves.toMatchObject({ status: "rejected", code: "USER_REJECTED" });
  });
});

describe("createPrivyCantonSigner: a retried quorum signature", () => {
  async function retrySetup(options: { readonly ttlMs?: number } = {}) {
    const s = await setup();
    let at = Date.now();
    const signerOf = async () => {
      const alice = await s.api.addUser("alice");
      const quorum = await s.client.keyQuorums().create({
        user_ids: [alice.userId],
        authorization_threshold: 1,
        display_name: "org",
      });
      const wallet = await s.client.wallets().create({
        chain_type: "canton",
        external_id: "org-wallet",
        owner_id: quorum.id,
        policy_ids: ["policy-1"],
        idempotency_key: "org-wallet-1",
      });
      const signer = await createPrivyCantonSigner({
        client: s.client,
        authorizationKey: s.app.privateKey,
        wallet: { walletId: wallet.id },
        policy: allowPolicy(),
        participantId: TEST_PARTICIPANT_UID,
        now: () => at,
      });
      if (signer.kind !== "quorum") throw new Error("expected a quorum signer");
      return signer;
    };
    const signer = await signerOf();
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-retry",
      ...(options.ttlMs !== undefined
        ? {
            scheme: "HASHING_SCHEME_VERSION_V3" as const,
            maxRecordTime: new Date(at + options.ttlMs).toISOString(),
          }
        : {}),
    });
    const pendingOf = async () => {
      const pending = await signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: tx.hashingSchemeVersion,
      });
      if (pending.status !== "pending") throw new Error("not pending");
      return pending;
    };
    const sign = async () => (await pendingOf()).intentId;
    return {
      ...s,
      sign,
      pendingOf,
      now: () => at,
      later: (ms: number) => (at += ms),
    };
  }

  it("reports the reused intent's own expiry, which may close up to the skew earlier", async () => {
    const s = await retrySetup();
    const first = await s.pendingOf();
    const intent = s.api.intents.get(first.intentId)!;
    s.api.intents.set(first.intentId, {
      ...intent,
      expiresAt: intent.expiresAt - 30_000,
    });
    const retried = await s.pendingOf();
    expect(retried.intentId).toBe(first.intentId);
    expect(retried.expiresAt).toBe(
      new Date(intent.expiresAt - 30_000).toISOString(),
    );
    expect(Date.parse(retried.expiresAt)).toBeLessThan(
      Date.parse(first.expiresAt),
    );
    expect(s.rawSigns()).toHaveLength(1);
  });

  it("reports a new intent's expiry from Privy's record, and refuses one Privy set to another time", async () => {
    const s = await retrySetup();
    const first = await s.pendingOf();
    expect(first.expiresAt).toBe(
      new Date(s.api.intents.get(first.intentId)!.expiresAt).toISOString(),
    );
    // A later retry opens another intent; Privy answers with an expiry an hour beyond the one asked for.
    s.later(60_000);
    s.api.state.transformIntent = (intent) => ({
      ...intent,
      expires_at: (intent["expires_at"] as number) + 60 * 60_000,
    });
    await expectCode(s.pendingOf(), "PRIVY_INVALID_RESPONSE");
  });

  it("never reuses an intent that leaves the quorum less than its minimum time to approve", async () => {
    // The transaction allows 80 seconds: the quorum gets them, at least 60.
    const s = await retrySetup({ ttlMs: 80_000 });
    const first = await s.pendingOf();
    expect(first.expiresAt).toBe(new Date(s.now() + 80_000).toISOString());
    // The open intent closes 30 seconds earlier (within the skew), leaving 50 seconds: another intent.
    const intent = s.api.intents.get(first.intentId)!;
    s.api.intents.set(first.intentId, {
      ...intent,
      expiresAt: intent.expiresAt - 30_000,
    });
    const retried = await s.pendingOf();
    expect(retried.intentId).not.toBe(first.intentId);
    expect(retried.expiresAt).toBe(first.expiresAt);
    expect(s.rawSigns()).toHaveLength(2);
  });

  it("reuses the pending intent for the same hash and expiry instead of opening another", async () => {
    const s = await retrySetup();
    const first = await s.sign();
    await expect(s.sign()).resolves.toBe(first);
    expect(s.rawSigns()).toHaveLength(1);
  });

  it("opens another for another expiry, or when the open one was opened under other signers", async () => {
    const s = await retrySetup();
    const first = await s.sign();
    // A later retry asks for a later expiry (beyond the 30-second skew): another intent.
    s.later(60_000);
    const second = await s.sign();
    expect(second).not.toBe(first);
    await expect(s.sign()).resolves.toBe(second);
    // The open one was opened under another quorum (Privy lists its members from then): never reused.
    const intent = s.api.intents.get(second)!;
    s.api.intents.set(second, {
      ...intent,
      members: { threshold: 1, userIds: ["did:privy:mallory"], keys: [] },
    });
    const third = await s.sign();
    expect([first, second]).not.toContain(third);
    expect(s.rawSigns()).toHaveLength(3);
  });
});

describe("the same Privy wallet, app-side and as a signer", () => {
  it("signs for the party the server wallet onboarded, through createPrivyCantonSigner and serverWallet().signer()", async () => {
    const s = await setup();
    const server = await createCantonPrivyServer<TestAuth>({
      audience: AUDIENCE,
      networkId: NETWORK_ID,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger: createTestLedger(),
      parties: createTestPartyLedger(),
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        // The test transaction creates a Test:Note: the server's command policy must allow it (signer() asks it).
        commands: {
          check: async (input) =>
            input.commands.every((command) => "CreateCommand" in command)
              ? { allow: true }
              : allowChoices(Object.values(TOKEN_WALLET_ACTIONS)).check(input),
        },
      },
      synchronizerId: SYNCHRONIZER,
      privy: privyServerWallets(s.client, {
        authorizationKey: s.app.privateKey,
      }),
    });
    const policy = {
      id: "treasury-v1",
      privyPolicyIds: ["policy-1"] as const,
      authorize: vi.fn(async () => ({
        allow: true as const,
        decisionId: "d-1",
      })),
    };
    const treasury = server.serverWallet({
      resourceKey: "devnet/treasury",
      policy,
      auth: { type: "managed", publicKeyDer: s.key.publicKeyDer },
    });
    const { partyId } = await treasury.onboard({
      partyHint: "treasury",
      create: true,
    });
    const standalone = await keySigner(s, allowPolicy());
    const facadeSigner = await treasury.signer();
    expect(s.api.wallets).toHaveLength(1);
    expect(standalone.publicKey).toEqual(facadeSigner.publicKey);
    expect(partyId.split("::")[1]).toBe(standalone.publicKey.fingerprint);
    const tx = await buildPreparedTransaction({ partyId, commandId: "cmd-9" });
    for (const signer of [standalone, facadeSigner]) {
      const signature = await signer.signPreparedTransaction({
        preparedTransaction: tx.preparedTransaction,
        preparedTransactionHash: tx.preparedTransactionHashHex,
        hashingSchemeVersion: tx.hashingSchemeVersion,
      });
      await expect(
        verifyCantonHashSignature({
          hash: tx.preparedTransactionHashHex,
          signature,
          publicKey: signer.publicKey.raw,
        }),
      ).resolves.toBe(true);
    }
    // The server wallet's own policy approved the facade signer's signature.
    expect(policy.authorize).toHaveBeenLastCalledWith(
      expect.objectContaining({ kind: "transaction", partyId }),
      expect.anything(),
    );
    // The facade signer's topology fallback is the server's participant.
    const topology = await generatedTopology({
      partyId,
      publicKeyDer: s.key.publicKeyDer,
    });
    await expect(
      facadeSigner.signTopology({
        partyId,
        topologyTransactions: topology.topologyTransactions,
        multiHash: topology.multiHashHex,
      }),
    ).resolves.toBeTypeOf("string");
  });

  it("serverWallet().signer() asks the server's account and command policy, as the spec's auth, before the wallet policy", async () => {
    const s = await setup();
    const callers: unknown[] = [];
    const commandCheck = vi.fn<CantonPrivyCommandPolicy<TestAuth>["check"]>(
      async () => ({ allow: false, reason: "not on the server's allowlist" }),
    );
    const server = await createCantonPrivyServer<TestAuth>({
      audience: AUDIENCE,
      networkId: NETWORK_ID,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger: createTestLedger(),
      parties: createTestPartyLedger(),
      policy: {
        writes: () => true,
        account: async (auth, claimed) => {
          callers.push(auth);
          return claimed;
        },
        commands: { check: commandCheck },
      },
      synchronizerId: SYNCHRONIZER,
      privy: privyServerWallets(s.client, {
        authorizationKey: s.app.privateKey,
      }),
    });
    const policy = {
      id: "treasury-v1",
      privyPolicyIds: ["policy-1"] as const,
      authorize: vi.fn(async () => ({
        allow: true as const,
        decisionId: "d-1",
      })),
    };
    const job = { type: "managed" as const, publicKeyDer: s.key.publicKeyDer };
    const treasury = server.serverWallet({
      resourceKey: "devnet/treasury",
      policy,
      auth: job,
    });
    const { partyId } = await treasury.onboard({
      partyHint: "treasury",
      create: true,
    });
    const signer = await treasury.signer();
    policy.authorize.mockClear();
    callers.length = 0;
    const rawSigns = () =>
      s.api.requests.filter((r) => r.path.endsWith("/raw_sign")).length;
    const signedBefore = rawSigns();
    const tx = await buildPreparedTransaction({ partyId, commandId: "cmd-10" });
    const input = {
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: tx.preparedTransactionHashHex,
      hashingSchemeVersion: tx.hashingSchemeVersion,
    };
    // The server's command policy refuses: nothing is signed and the wallet policy is never asked.
    await expectCode(
      signer.signPreparedTransaction(input),
      "MANAGED_POLICY_DENIED",
    );
    expect(callers).toEqual([job]);
    expect(commandCheck).toHaveBeenCalledWith(
      expect.objectContaining({
        operation: "prepare",
        caller: job,
        account: expect.objectContaining({ partyId }),
      }),
    );
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(rawSigns()).toBe(signedBefore);
    // Once the server allows the command, the wallet policy decides.
    commandCheck.mockImplementation(async () => ({ allow: true }));
    await expect(signer.signPreparedTransaction(input)).resolves.toBeTypeOf(
      "string",
    );
    expect(policy.authorize).toHaveBeenCalledTimes(1);
  });
});
