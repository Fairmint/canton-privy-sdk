/** The backend's defaults: synchronizer auto-resolution, the in-memory replay store and the `authorize` hook. */
import { describe, expect, it, vi } from "vitest";

import {
  bytesToBase64,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
} from "../../../../src/index.js";
import { normalizeEd25519PublicKeyForCanton } from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyCip103Backend,
  type CantonPrivyCip103ErrorEvent,
} from "../../../../src/server.js";
import {
  createNodeSdkCip103Ledger,
  type CantonPrivyNodeSdkLedgerClient,
} from "../../../../src/node-sdk.js";
import {
  AUDIENCE,
  SECRET,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  type TestKey,
} from "../../../support/index.js";

const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const ALLOCATION_FACTORY =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory";
const ADMIN = `registrar::1220${"1".repeat(64)}`;

function mintAccept(contractId = "00d1"): CantonPrivyCip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

function envelope(
  op: string,
  account: CantonPrivyCip103Account,
  params: unknown,
) {
  return { protocol: "canton-privy-cip103", version: 1, op, account, params };
}

function accountOf(key: TestKey): CantonPrivyCip103Account {
  return { partyId: key.partyId, publicKeyBase64: key.publicKeyBase64 };
}

async function backendWith(
  options: Partial<
    Parameters<typeof createCantonPrivyCip103Backend<string>>[0]
  > = {},
) {
  const ledger = createTestLedger();
  const partyLedger = createTestPartyLedger();
  const backend = await createCantonPrivyCip103Backend<string>({
    audience: AUDIENCE,
    secret: SECRET,
    ledger,
    resolveAccount: async (_auth, claimed) => claimed,
    authorizeCommand: () => true,
    onboarding: { ledger: partyLedger, authorizeParty: () => true },
    ...options,
  });
  return { backend, ledger, partyLedger };
}

async function prepareFor(
  backend: Awaited<ReturnType<typeof backendWith>>["backend"],
  key: TestKey,
  params: Record<string, unknown> = {},
) {
  return backend.handle(
    envelope("prepare", accountOf(key), {
      commandId: "cmd-1",
      command: mintAccept(),
      ...params,
    }),
    "session",
  );
}

describe("backend handle", () => {
  it("is an async function named handle that takes three parameters", async () => {
    const { backend } = await backendWith({ synchronizerId: "s1" });
    const AsyncFunction = (async () => undefined).constructor;
    expect(backend.handle).toBeInstanceOf(AsyncFunction);
    expect(backend.handle.name).toBe("handle");
    expect(backend.handle.length).toBe(3);
  });
});

describe("backend synchronizer default", () => {
  it("uses the ledger's one connected synchronizer for prepare and prepareParty, cached for 60 seconds", async () => {
    let time = 1_000_000;
    const key = await createEd25519Key();
    const ledger = createTestLedger({ now: () => time });
    const connectedSynchronizers = vi.fn(async () => ["s1", "s1"]);
    const { backend, partyLedger } = await backendWith({
      ledger: { ...ledger, connectedSynchronizers },
      now: () => time,
    });
    await expect(prepareFor(backend, key)).resolves.toMatchObject({
      status: 200,
      body: { result: { synchronizerId: "s1" } },
    });
    expect(ledger.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ synchronizerId: "s1" }),
    );
    await backend.handle(
      envelope("prepareParty", accountOf(key), {
        requestId: "party-1",
        partyHint: "alice",
      }),
      "session",
    );
    expect(partyLedger.generateTopology).toHaveBeenCalledWith(
      expect.objectContaining({ synchronizerId: "s1" }),
    );
    expect(connectedSynchronizers).toHaveBeenCalledTimes(1);
    time += 61_000;
    await prepareFor(backend, key, { commandId: "cmd-2" });
    expect(connectedSynchronizers).toHaveBeenCalledTimes(2);
  });

  it("refuses none or several connected synchronizers with -32603, not submitted, and reports why", async () => {
    const key = await createEd25519Key();
    for (const ids of [[], ["a", "b"]]) {
      const events: CantonPrivyCip103ErrorEvent[] = [];
      const ledger = createTestLedger();
      const connectedSynchronizers = vi.fn(async () => ids);
      const { backend } = await backendWith({
        ledger: { ...ledger, connectedSynchronizers },
        onError: (event) => events.push(event),
      });
      await expect(prepareFor(backend, key)).resolves.toMatchObject({
        status: 500,
        body: {
          error: {
            code: -32603,
            message: "No synchronizer is configured.",
            data: { submitted: false },
          },
        },
      });
      expect(ledger.prepareSubmission).not.toHaveBeenCalled();
      expect(String(events[0]?.cause)).toContain(String(ids.length));
      // A failure is not cached.
      await prepareFor(backend, key);
      expect(connectedSynchronizers).toHaveBeenCalledTimes(2);
    }
    // A throwing lookup is the same refusal, with its error as the cause.
    const events: CantonPrivyCip103ErrorEvent[] = [];
    const failure = new Error("participant down");
    const { backend } = await backendWith({
      ledger: {
        ...createTestLedger(),
        connectedSynchronizers: async () => {
          throw failure;
        },
      },
      onError: (event) => events.push(event),
    });
    await expect(
      backend.handle(
        envelope("prepareParty", accountOf(key), {
          requestId: "party-1",
          partyHint: "alice",
        }),
        "session",
      ),
    ).resolves.toMatchObject({
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    expect(events[0]?.cause).toBe(failure);
  });

  it("requires synchronizerId when the ledger cannot list its synchronizers", async () => {
    await expect(
      createCantonPrivyCip103Backend<string>({
        audience: AUDIENCE,
        secret: SECRET,
        ledger: createTestLedger(),
        resolveAccount: async (_auth, claimed) => claimed,
      }),
    ).rejects.toThrowError(/connectedSynchronizers/u);
    await expect(backendWith({ synchronizerId: "" })).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
  });

  it("lets the request's or the disclosed contracts' synchronizer win over the default", async () => {
    const key = await createEd25519Key();
    const ledger = createTestLedger();
    const connectedSynchronizers = vi.fn(async () => ["s1"]);
    const { backend } = await backendWith({
      ledger: { ...ledger, connectedSynchronizers },
    });
    await expect(
      prepareFor(backend, key, { synchronizerId: "requested" }),
    ).resolves.toMatchObject({
      body: { result: { synchronizerId: "requested" } },
    });
    await expect(
      prepareFor(backend, key, {
        commandId: "cmd-2",
        disclosedContracts: [
          {
            contractId: "00d1",
            createdEventBlob: "YmxvYg==",
            synchronizerId: "disclosed",
          },
        ],
      }),
    ).resolves.toMatchObject({
      body: { result: { synchronizerId: "disclosed" } },
    });
    expect(connectedSynchronizers).not.toHaveBeenCalled();
  });
});

describe("backend replay store default", () => {
  it("claims each submission once in memory when no replayStore is given", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await backendWith({ synchronizerId: "s1" });
    const prepared = (await prepareFor(backend, key)).body as {
      result: {
        operationId: string;
        requestId: string;
        bindingToken: string;
        payloadHex: string;
      };
    };
    const submission = {
      operationId: prepared.result.operationId,
      requestId: prepared.result.requestId,
      bindingToken: prepared.result.bindingToken,
      publicKeyBase64: key.publicKeyBase64,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(prepared.result.payloadHex)),
      ),
    };
    await expect(
      backend.handle(envelope("execute", accountOf(key), submission), "s"),
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      backend.handle(envelope("execute", accountOf(key), submission), "s"),
    ).resolves.toMatchObject({ body: { error: { code: -32002 } } });
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });
});

describe("backend authorize hook", () => {
  /** node-sdk's `requestBurn` command for `holder`. */
  const burn = (holder: string): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: ALLOCATION_FACTORY,
      contractId: "00a1",
      choice: "AllocationFactory_RequestBurn",
      choiceArgument: {
        expectedAdmin: ADMIN,
        burn: {
          instrumentId: { admin: ADMIN, id: "CNTN" },
          amount: "3.0",
          holder,
          reference: "holder-burn-1",
          requestedAt: new Date(Date.now() - 60_000).toISOString(),
          executeBefore: new Date(Date.now() + 86_400_000).toISOString(),
          meta: { values: {} },
        },
        holdingCids: ["00c1"],
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  });

  it("runs before the command policy, and a denial skips the policy", async () => {
    const key = await createEd25519Key();
    const authorizeCommand = vi.fn(() => true);
    const authorize = vi.fn(() => false);
    const { backend, ledger } = await backendWith({
      synchronizerId: "s1",
      authorize,
      authorizeCommand,
    });
    await expect(prepareFor(backend, key)).resolves.toMatchObject({
      status: 400,
      body: {
        error: {
          code: -32000,
          message: "Command not allowed.",
          data: { category: "not-allowed", submitted: false },
        },
      },
    });
    expect(authorizeCommand).not.toHaveBeenCalled();
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        auth: "session",
        account: {
          partyId: key.partyId,
          publicKeyBase64: normalizeEd25519PublicKeyForCanton(
            key.publicKeyBase64,
          ),
        },
        command: mintAccept(),
        disclosedContracts: [],
        action: expect.objectContaining({
          action: "acceptMintOffer",
        }) as unknown,
      }),
    );
  });

  it("needs both to say exactly true: deny wins, and a throw refuses", async () => {
    const key = await createEd25519Key();
    const denied = await backendWith({
      synchronizerId: "s1",
      authorize: () => true,
      authorizeCommand: () => false,
    });
    await expect(prepareFor(denied.backend, key)).resolves.toMatchObject({
      body: { error: { code: -32000, data: { submitted: false } } },
    });
    const truthy = await backendWith({
      synchronizerId: "s1",
      authorize: (() => "yes") as unknown as () => boolean,
    });
    await expect(prepareFor(truthy.backend, key)).resolves.toMatchObject({
      body: { error: { code: -32000 } },
    });
    const events: CantonPrivyCip103ErrorEvent[] = [];
    const failure = new Error("policy service down");
    const throwing = await backendWith({
      synchronizerId: "s1",
      authorize: () => {
        throw failure;
      },
      onError: (event) => events.push(event),
    });
    await expect(prepareFor(throwing.backend, key)).resolves.toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32603,
          message: "The command policy failed.",
          data: { submitted: false },
        },
      },
    });
    expect(events[0]?.cause).toBe(failure);
    const allowed = await backendWith({
      synchronizerId: "s1",
      authorize: async () => true,
    });
    await expect(prepareFor(allowed.backend, key)).resolves.toMatchObject({
      status: 200,
    });
    await expect(
      backendWith({ authorize: "yes" as never, synchronizerId: "s1" }),
    ).rejects.toThrowError(/authorize must be a function/u);
  });

  it("parses the token-wallet action, and runs in front of the default policy too", async () => {
    const key = await createEd25519Key();
    const seen: unknown[] = [];
    const ledger = createTestLedger();
    const backend = await createCantonPrivyCip103Backend<string>({
      audience: AUDIENCE,
      secret: SECRET,
      ledger,
      synchronizerId: "s1",
      resolveAccount: async (_auth, claimed) => claimed,
      // No authorizeCommand: the default token-wallet policy runs after the hook.
      authorize: ({ action }) => {
        seen.push(action);
        return action?.action !== "requestBurn";
      },
    });
    await expect(
      prepareFor(backend, key, { command: burn(key.partyId) }),
    ).resolves.toMatchObject({ body: { error: { code: -32000 } } });
    expect(seen).toEqual([
      expect.objectContaining({ action: "requestBurn", amount: "3.0" }),
    ]);
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    // A command that is no token-wallet action reaches the hook as null, and the default policy still refuses it.
    const other: CantonPrivyCip103Command = {
      ExerciseCommand: {
        templateId: "#other:Mod:Tmpl",
        contractId: "00e1",
        choice: "Anything",
        choiceArgument: {},
      },
    };
    await expect(
      prepareFor(backend, key, { command: other, commandId: "cmd-2" }),
    ).resolves.toMatchObject({ body: { error: { code: -32000 } } });
    expect(seen.at(-1)).toBeNull();
    // An allowed action passes the hook and the default policy.
    await expect(
      prepareFor(backend, key, { commandId: "cmd-3" }),
    ).resolves.toMatchObject({ status: 200 });
  });
});

describe("createNodeSdkCip103Ledger connectedSynchronizers", () => {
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

  it("asks for the given party's synchronizers, encoded, and returns their unique IDs", async () => {
    const ledgerClient = client({
      connectedSynchronizers: [
        {
          synchronizerAlias: "global",
          synchronizerId: "a::1220",
          permission: "PARTICIPANT_PERMISSION_SUBMISSION",
        },
        { synchronizerAlias: "global", synchronizerId: "a::1220" },
        { synchronizerAlias: "other", synchronizerId: "b::1220" },
      ],
    });
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient,
      userId: "app-user",
      synchronizerParty: "operator::1220ab&x=1",
    });
    await expect(ledger.connectedSynchronizers()).resolves.toEqual([
      "a::1220",
      "b::1220",
    ]);
    expect(ledgerClient.gets).toEqual([
      "https://participant.example/v2/state/connected-synchronizers?party=operator%3A%3A1220ab%26x%3D1",
    ]);
  });

  it("falls back to node-sdk's configured party, and needs one", async () => {
    const configured = client(
      { connectedSynchronizers: [{ synchronizerId: "s::1220" }] },
      () => "operator::1220ab",
    );
    await expect(
      createNodeSdkCip103Ledger({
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
        createNodeSdkCip103Ledger({
          ledgerClient,
          userId: "u",
        }).connectedSynchronizers(),
      ).rejects.toThrowError(/synchronizerParty/u);
      expect(ledgerClient.gets).toEqual([]);
    }
    await expect(
      createNodeSdkCip103Ledger({
        ledgerClient: client({ unexpected: true }, () => "p::1220"),
        userId: "u",
      }).connectedSynchronizers(),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("serves a backend with no synchronizerId, which refuses several synchronizers", async () => {
    const key = await createEd25519Key();
    const ledgerClient = client(
      {
        connectedSynchronizers: [
          { synchronizerId: "a::1220" },
          { synchronizerId: "b::1220" },
        ],
      },
      () => "operator::1220ab",
    );
    const nodeSdk = createNodeSdkCip103Ledger({ ledgerClient, userId: "u" });
    const backend = await createCantonPrivyCip103Backend<string>({
      audience: AUDIENCE,
      secret: SECRET,
      ledger: nodeSdk,
      resolveAccount: async (_auth, claimed) => claimed,
      authorizeCommand: () => true,
    });
    await expect(
      backend.handle(
        envelope("prepare", accountOf(key), {
          commandId: "cmd-1",
          command: mintAccept(),
        }),
        "session",
      ),
    ).resolves.toMatchObject({
      body: { error: { code: -32603, data: { submitted: false } } },
    });
  });
});

describe("backend onError subject", () => {
  it("never hands auth to onError; subjectOf names the caller, and a throwing subjectOf leaves it out", async () => {
    const key = await createEd25519Key();
    const calls: unknown[][] = [];
    const record = (...args: unknown[]) => {
      calls.push(args);
    };
    const named = await backendWith({
      synchronizerId: "s1",
      resolveAccount: async () => null,
      onError: record as (event: CantonPrivyCip103ErrorEvent) => void,
      subjectOf: (auth) => `user:${auth.length}`,
    });
    await prepareFor(named.backend, key);
    expect(calls[0]).toHaveLength(1);
    expect(calls[0]?.[0]).toMatchObject({ code: 4100, subject: "user:7" });
    expect(JSON.stringify(calls[0]?.[0])).not.toContain("session");

    calls.length = 0;
    const throwing = await backendWith({
      synchronizerId: "s1",
      resolveAccount: async () => null,
      onError: record as (event: CantonPrivyCip103ErrorEvent) => void,
      subjectOf: () => {
        throw new Error("no subject");
      },
    });
    await prepareFor(throwing.backend, key);
    expect(calls[0]).toHaveLength(1);
    expect(calls[0]?.[0]).not.toHaveProperty("subject");
    await expect(
      backendWith({ subjectOf: "user" as never, synchronizerId: "s1" }),
    ).rejects.toThrowError(/subjectOf/u);
  });
});
