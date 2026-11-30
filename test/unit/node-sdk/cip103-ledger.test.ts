/** `createNodeSdkLedgerPort`: the node-sdk ledger port (moved from the token-wallet suite; deleted with `/node-sdk`). */
import { describe, expect, it } from "vitest";

import { PROTOCOL_VERSION, type Cip103Command } from "../../../src/index.js";
import {
  createNodeSdkLedgerPort,
  type CantonPrivyNodeSdkLedgerClient,
} from "../../../src/node-sdk.js";
import {
  createEd25519Key,
  buildPreparedTransaction,
  createTestBackend,
  fromHex,
  type TestKey,
} from "../../support/index.js";
import { RPC_PROTOCOL } from "../../../src/core/wire.js";
import { bytesToBase64 } from "../../../src/core/encoding.js";

const NOW = Date.parse("2026-11-20T12:00:00.000Z");
const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const DAY = 24 * 60 * 60_000;

const ADMIN = `registrar::1220${"1".repeat(64)}`;
const OPERATOR = `operator::1220${"2".repeat(64)}`;
const BOB = `bob::1220${"3".repeat(64)}`;
const ALICE = `alice::1220${"4".repeat(64)}`;

const TRANSFER_FACTORY =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory";
const TRANSFER_INSTRUCTION =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction";
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const ALLOCATION_FACTORY =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory";
const BURN_REQUEST =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Burn:BurnRequest";
const PREAPPROVAL =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval";
const LOCKED_AMULET = "#splice-amulet:Splice.Amulet:LockedAmulet";

const extraArgs = () => ({
  context: { values: { "some/key": { tag: "AV_Text", value: "x" } } },
  meta: { values: {} },
});

// The commands `@fairmint/canton-node-sdk` 0.0.286's `wallets/commands.js` builds, field for field.
const nodeSdk = {
  transfer: (
    overrides: { transfer?: Record<string, unknown> } & Record<
      string,
      unknown
    > = {},
  ): Cip103Command => {
    const { transfer, ...rest } = overrides;
    return {
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId: "00fac",
        choice: "TransferFactory_Transfer",
        choiceArgument: {
          expectedAdmin: ADMIN,
          transfer: {
            sender: ALICE,
            receiver: BOB,
            amount: "12.5",
            instrumentId: { admin: ADMIN, id: "CNTN" },
            requestedAt: iso(-60_000),
            executeBefore: iso(DAY),
            inputHoldingCids: ["00c1", "00c2"],
            meta: {
              values: { "splice.lfdecentralizedtrust.org/reason": "rent" },
            },
            ...transfer,
          },
          extraArgs: extraArgs(),
          ...rest,
        },
      },
    };
  },
  instruction: (
    choice: string,
    argument: unknown = { extraArgs: extraArgs() },
  ): Cip103Command => ({
    ExerciseCommand: {
      templateId: TRANSFER_INSTRUCTION,
      contractId: "00ff",
      choice,
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  acceptMintOffer: (
    argument: unknown = { extraArgs: extraArgs() },
  ): Cip103Command => ({
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: "00d1",
      choice: "MintOffer_Accept",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  rejectMintOffer: (
    argument: unknown = { reason: "Rejected by the holder", extraArgs: null },
  ): Cip103Command => ({
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: "00d1",
      choice: "MintOffer_Reject",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  requestBurn: (
    overrides: { burn?: Record<string, unknown> } & Record<
      string,
      unknown
    > = {},
  ): Cip103Command => {
    const { burn, ...rest } = overrides;
    return {
      ExerciseCommand: {
        templateId: ALLOCATION_FACTORY,
        contractId: "00a1",
        choice: "AllocationFactory_RequestBurn",
        choiceArgument: {
          expectedAdmin: ADMIN,
          burn: {
            instrumentId: { admin: ADMIN, id: "CNTN" },
            amount: "3.0",
            holder: ALICE,
            reference: "holder-burn-20261120T120000Z-abc123",
            requestedAt: iso(-60_000),
            executeBefore: iso(7 * DAY),
            meta: { values: {} },
            ...burn,
          },
          holdingCids: ["00c1"],
          extraArgs: extraArgs(),
          ...rest,
        },
      },
    };
  },
  cancelBurn: (argument: unknown = { extraArgs: null }): Cip103Command => ({
    ExerciseCommand: {
      templateId: BURN_REQUEST,
      contractId: "00b0",
      choice: "BurnRequest_Cancel",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  createPreapproval: (
    overrides: Record<string, unknown> = {},
  ): Cip103Command => ({
    CreateCommand: {
      templateId: PREAPPROVAL,
      createArguments: {
        operator: OPERATOR,
        receiver: ALICE,
        instrumentAdmin: ADMIN,
        instrumentAllowances: [{ id: "CNTN" }],
        ...overrides,
      },
    },
  }),
  withdrawPreapproval: (
    argument: unknown = { actor: ALICE },
  ): Cip103Command => ({
    ExerciseCommand: {
      templateId: PREAPPROVAL,
      contractId: "00e0",
      choice: "TransferPreapproval_Withdraw",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  // `ownerExpireLockCommand` (node-sdk's `reclaimLockedTokens`, for a Canton Coin lock no offer names).
  ownerExpireLock: (
    argument: unknown = {},
    choice = "LockedAmulet_OwnerExpireLockV2",
  ): Cip103Command => ({
    ExerciseCommand: {
      templateId: LOCKED_AMULET,
      contractId: "00a0",
      choice,
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
};

// ---------------------------------------------------------------------------

function envelope(
  op: string,
  key: TestKey,
  params: unknown,
): Record<string, unknown> {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
    params,
  };
}

/** A command node-sdk would build for `key`'s party. */
function mintAccept(): Cip103Command {
  return nodeSdk.acceptMintOffer();
}

describe("createNodeSdkLedgerPort", () => {
  function fakeClient(
    answer: (url: string, body: unknown) => unknown = () => ({}),
  ) {
    const posts: { url: string; body: unknown }[] = [];
    const options: unknown[] = [];
    const gets: string[] = [];
    const client: CantonPrivyNodeSdkLedgerClient = {
      getApiUrl: () => "https://participant.example",
      makeGetRequest: async <T>(url: string) => {
        gets.push(url);
        return { offset: 7 } as T;
      },
      makePostRequest: async <T, Body = unknown>(
        url: string,
        body: Body,
        _config?: unknown,
        requestOptions?: unknown,
      ) => {
        posts.push({ url, body });
        options.push(requestOptions);
        return answer(url, body) as T;
      },
    };
    return { client, posts, gets, options };
  }

  it("prepares as the party, executes with the backend's deduplication period, and reads", async () => {
    const { client, posts, gets } = fakeClient((url) =>
      url.endsWith("/prepare")
        ? {
            preparedTransaction: "dHg=",
            preparedTransactionHash: bytesToBase64(new Uint8Array([1, 2, 255])),
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
            costEstimation: { reassignmentCosts: [] },
          }
        : url.endsWith("/executeAndWait")
          ? { updateId: "u-1", completionOffset: 12 }
          : [],
    );
    const ledger = createNodeSdkLedgerPort({
      ledgerClient: client,
      userId: "app-user",
    });
    await expect(
      ledger.prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-1",
        command: mintAccept(),
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
    ).resolves.toEqual({
      preparedTransaction: "dHg=",
      preparedTransactionHashHex: "0102ff",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect(posts[0]).toEqual({
      url: "https://participant.example/v2/interactive-submission/prepare",
      body: {
        userId: "app-user",
        commandId: "cmd-1",
        commands: [mintAccept()],
        actAs: [ALICE],
        readAs: [],
        synchronizerId: "sync::1220",
        disclosedContracts: [],
        packageIdSelectionPreference: [],
        verboseHashing: false,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      },
    });
    // Without a maxRecordTime the body has no such key.
    expect("maxRecordTime" in (posts[0]!.body as object)).toBe(false);
    await expect(
      ledger.executeSubmissionAndWait({
        partyId: ALICE,
        publicKeyFingerprint: "1220ab",
        signatureBase64: "c2ln",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriodMs: 600_000,
      }),
    ).resolves.toEqual({ updateId: "u-1", completionOffset: 12 });
    expect(posts[1]).toEqual({
      url: "https://participant.example/v2/interactive-submission/executeAndWait",
      body: {
        userId: "app-user",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriod: {
          DeduplicationDuration: { value: { seconds: 600, nanos: 0 } },
        },
        partySignatures: {
          signatures: [
            {
              party: ALICE,
              signatures: [
                {
                  signature: "c2ln",
                  signedBy: "1220ab",
                  format: "SIGNATURE_FORMAT_RAW",
                  signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
                },
              ],
            },
          ],
        },
      },
    });
    await expect(
      ledger.read({ requestMethod: "get", resource: "/v2/state/ledger-end" }),
    ).resolves.toEqual({ offset: 7 });
    expect(gets).toEqual(["https://participant.example/v2/state/ledger-end"]);
  });

  it("prepares under the backend's scheme and forwards maxRecordTime exactly under V3", async () => {
    // The backend owns the scheme: the port has no scheme of its own and sends what each call names.
    const v2 = fakeClient(() => ({
      preparedTransaction: "dHg=",
      preparedTransactionHash: bytesToBase64(new Uint8Array([1, 2, 255])),
    }));
    await expect(
      createNodeSdkLedgerPort({
        ledgerClient: v2.client,
        userId: "app-user",
      }).prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-2",
        command: mintAccept(),
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
      // A participant that names no scheme answered under the requested one.
    ).resolves.toMatchObject({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect(v2.posts[0]!.body).toMatchObject({
      actAs: [ALICE],
      readAs: [],
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect("maxRecordTime" in (v2.posts[0]!.body as object)).toBe(false);

    const { client, posts } = fakeClient(() => ({
      preparedTransaction: "dHg=",
      preparedTransactionHash: bytesToBase64(new Uint8Array([1, 2, 255])),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    }));
    const ledger = createNodeSdkLedgerPort({
      ledgerClient: client,
      userId: "app-user",
    });
    await ledger.prepareSubmission({
      partyId: ALICE,
      commandId: "cmd-2",
      command: mintAccept(),
      disclosedContracts: [],
      synchronizerId: "sync::1220",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: "2026-11-20T12:05:00.000Z",
    });
    expect(posts[0]).toEqual({
      url: "https://participant.example/v2/interactive-submission/prepare",
      body: {
        userId: "app-user",
        commandId: "cmd-2",
        commands: [mintAccept()],
        actAs: [ALICE],
        readAs: [],
        synchronizerId: "sync::1220",
        disclosedContracts: [],
        packageIdSelectionPreference: [],
        verboseHashing: false,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
        maxRecordTime: "2026-11-20T12:05:00.000Z",
      },
    });
  });

  it("refuses a hashingSchemeVersion option, naming the backend option that takes it", () => {
    const { client } = fakeClient(() => ({}));
    for (const hashingSchemeVersion of [
      "HASHING_SCHEME_VERSION_V3",
      "HASHING_SCHEME_VERSION_V2",
      undefined,
    ]) {
      expect(() =>
        createNodeSdkLedgerPort({
          ledgerClient: client,
          userId: "app-user",
          hashingSchemeVersion,
        } as never),
      ).toThrowError(
        expect.objectContaining({
          code: "INVALID_SIGNING_REQUEST",
          message:
            "createNodeSdkLedgerPort takes only ledgerClient, userId and synchronizerParty.",
        }),
      );
    }
  });

  it("marks prepare and both active-contracts reads as reads, and the execute as a mutation", async () => {
    const { client, posts, options } = fakeClient((url) =>
      url.endsWith("/prepare")
        ? {
            preparedTransaction: "dHg=",
            preparedTransactionHash: bytesToBase64(new Uint8Array([1])),
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
          }
        : url.endsWith("/executeAndWait")
          ? { updateId: "u", completionOffset: 1 }
          : [],
    );
    const ledger = createNodeSdkLedgerPort({
      ledgerClient: client,
      userId: "app-user",
    });
    await ledger.prepareSubmission({
      partyId: ALICE,
      commandId: "cmd-1",
      command: mintAccept(),
      disclosedContracts: [],
      synchronizerId: "sync::1220",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    await ledger.read({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: {},
    });
    await ledger.read({
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    });
    await ledger.executeSubmissionAndWait({
      partyId: ALICE,
      publicKeyFingerprint: "1220ab",
      signatureBase64: "c2ln",
      preparedTransaction: "dHg=",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      submissionId: "op-1",
      deduplicationPeriodMs: 600_000,
    });
    expect(posts.map((post) => post.url.split("/v2/")[1])).toEqual([
      "interactive-submission/prepare",
      "state/active-contracts",
      "state/active-contracts-page",
      "interactive-submission/executeAndWait",
    ]);
    expect(options.slice(0, 3)).toEqual([
      { requestSemantics: "read" },
      { requestSemantics: "read" },
      { requestSemantics: "read" },
    ]);
    expect(options[3]).toBeUndefined();
  });

  it("keeps a 501 on the paged read (then answers 404) and a 503 on prepare", async () => {
    const { client } = fakeClient((url) => {
      if (url.endsWith("-page")) throw { status: 501 };
      if (url.endsWith("/prepare")) throw { status: 503 };
      return [];
    });
    const ledger = createNodeSdkLedgerPort({
      ledgerClient: client,
      userId: "app-user",
    });
    const paged = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    } as const;
    await expect(ledger.read(paged)).rejects.toEqual({ status: 501 });
    await expect(ledger.read(paged)).rejects.toEqual({ status: 404 });
    await expect(
      ledger.prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-1",
        command: mintAccept(),
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
    ).rejects.toEqual({ status: 503 });
  });

  it("answers later paged reads 404 once the participant does not serve them", async () => {
    const { client, posts } = fakeClient((url) => {
      if (url.endsWith("-page")) throw { status: 405 };
      return [];
    });
    const ledger = createNodeSdkLedgerPort({
      ledgerClient: client,
      userId: "app-user",
    });
    const paged = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    } as const;
    await expect(ledger.read(paged)).rejects.toEqual({ status: 405 });
    await expect(ledger.read(paged)).rejects.toEqual({ status: 404 });
    expect(posts).toHaveLength(1);
  });

  it("drives the backend end to end, and a replay the participant refuses is -32002", async () => {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    let executes = 0;
    const { client, posts } = fakeClient((url) => {
      if (url.endsWith("/prepare")) {
        return {
          preparedTransaction: built.preparedTransaction,
          preparedTransactionHash: bytesToBase64(
            fromHex(built.preparedTransactionHashHex),
          ),
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        };
      }
      executes += 1;
      if (executes > 1) {
        throw Object.assign(new Error("DUPLICATE_COMMAND"), {
          name: "ApiError",
          status: 409,
          context: { code: "DUPLICATE_COMMAND", grpcCodeValue: 6 },
        });
      }
      return { updateId: "u-1", completionOffset: 3 };
    });
    const ledger = createNodeSdkLedgerPort({
      ledgerClient: client,
      userId: "app-user",
    });
    // Two instances: each has its own in-memory replay store, so only the ledger can refuse the second execute.
    const first = await createTestBackend({ ledger: ledger as never });
    const second = await createTestBackend({ ledger: ledger as never });
    const prepared = await first.backend.handle(
      envelope("prepare", key, { commandId: "cmd-1", command: mintAccept() }),
      { type: "session" },
    );
    const op = (prepared.body as { result: Record<string, string> }).result;
    const submission = envelope("execute", key, {
      operationId: op["operationId"],
      requestId: op["requestId"],
      bindingToken: op["bindingToken"],
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(op["payloadHex"] ?? "")),
      ),
    });
    await expect(
      first.backend.handle(submission, { type: "session" }),
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      second.backend.handle(submission, { type: "session" }),
    ).resolves.toMatchObject({
      body: { error: { code: -32002, data: { category: "duplicate" } } },
    });
    const executeBodies = posts
      .filter(({ url }) => url.endsWith("/executeAndWait"))
      .map(({ body }) => body as { deduplicationPeriod: unknown });
    expect(executeBodies).toHaveLength(2);
    for (const body of executeBodies) {
      expect(body.deduplicationPeriod).toEqual({
        DeduplicationDuration: { value: { seconds: 600, nanos: 0 } },
      });
    }
  });

  it("drives the backend, which refuses a participant hash of another transaction before anything is signed", async () => {
    const key = await createEd25519Key();
    const executed = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "what the participant would execute",
    });
    const shown = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "what the participant claims the party signs",
    });
    const { client, posts } = fakeClient((url) => {
      if (url.endsWith("/prepare")) {
        return {
          preparedTransaction: executed.preparedTransaction,
          preparedTransactionHash: bytesToBase64(
            fromHex(shown.preparedTransactionHashHex),
          ),
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        };
      }
      return { updateId: "u-1", completionOffset: 3 };
    });
    const ledger = createNodeSdkLedgerPort({
      ledgerClient: client,
      userId: "app-user",
    });
    const { backend } = await createTestBackend({ ledger: ledger as never });
    await expect(
      backend.handle(
        envelope("prepare", key, { commandId: "cmd-1", command: mintAccept() }),
        { type: "session" },
      ),
    ).resolves.toMatchObject({
      status: 500,
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    expect(posts.map(({ url }) => url)).toEqual([
      "https://participant.example/v2/interactive-submission/prepare",
    ]);
  });

  it("refuses a client that is not a ledger client and an empty user", () => {
    expect(() =>
      createNodeSdkLedgerPort({
        ledgerClient: {} as CantonPrivyNodeSdkLedgerClient,
        userId: "u",
      }),
    ).toThrow(/LedgerJsonApiClient/u);
    expect(() =>
      createNodeSdkLedgerPort({
        ledgerClient: fakeClient().client,
        userId: " ",
      }),
    ).toThrow(/userId/u);
  });

  it("refuses an unknown option", () => {
    expect(() =>
      createNodeSdkLedgerPort({
        ledgerClient: fakeClient().client,
        userId: "u",
        deduplicationPeriod: 60,
      } as never),
    ).toThrowError(
      expect.objectContaining({
        code: "INVALID_SIGNING_REQUEST",
        message:
          "createNodeSdkLedgerPort takes only ledgerClient, userId and synchronizerParty.",
      }),
    );
  });
});

describe("createNodeSdkLedgerPort connectedSynchronizers (node-sdk's configured party)", () => {
  function client(
    answer: unknown,
    party?: () => string,
  ): CantonPrivyNodeSdkLedgerClient & { gets: string[] } {
    const gets: string[] = [];
    return {
      gets,
      getApiUrl: () => "https://participant.example",
      makeGetRequest: async <T>(url: string) => {
        gets.push(url);
        return answer as T;
      },
      makePostRequest: async <T>() => ({}) as T,
      ...(party ? { getPartyId: party } : {}),
    };
  }

  it("falls back to node-sdk's configured party, and needs one", async () => {
    const configured = client(
      { connectedSynchronizers: [{ synchronizerId: "s::1220" }] },
      () => "operator::1220ab",
    );
    await expect(
      createNodeSdkLedgerPort({
        ledgerClient: configured,
        userId: "u",
      }).connectedSynchronizers(),
    ).resolves.toEqual(["s::1220"]);
    expect(configured.gets[0]).toContain("party=operator%3A%3A1220ab");
    for (const ledgerClient of [
      client({ connectedSynchronizers: [] }),
      client({ connectedSynchronizers: [] }, () => {
        throw new Error("Party ID not configured.");
      }),
    ]) {
      await expect(
        createNodeSdkLedgerPort({
          ledgerClient,
          userId: "u",
        }).connectedSynchronizers(),
      ).rejects.toThrowError(/synchronizerParty/u);
      expect(ledgerClient.gets).toEqual([]);
    }
  });
});
