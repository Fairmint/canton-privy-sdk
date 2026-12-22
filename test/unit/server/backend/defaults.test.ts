/** The backend's defaults: synchronizer auto-resolution, the in-memory replay store and the `authorize` hook. */
import { describe, expect, it, vi } from "vitest";

import {
  type CantonPrivyPreparedOperation,
  type Cip103Account,
  type Cip103Command,
} from "../../../../src/index.js";
import { encodeCantonPublicKey } from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  tokenStandardPolicy,
  type CantonPrivyCommandDecision,
  type CantonPrivyPolicy,
  type CantonPrivyServerErrorEvent,
  type CantonPrivyServerOptions,
} from "../../../../src/server.js";
import {
  createTestLedgerPort,
  type TestLedgerApi,
} from "../../../support/ledger.js";
import {
  AUDIENCE,
  SECRET,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  type TestKey,
  backendFor,
  decide,
  NETWORK_ID,
} from "../../../support/index.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";

const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const ALLOCATION_FACTORY =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory";
const ADMIN = `registrar::1220${"1".repeat(64)}`;

function mintAccept(
  contractId = "00d100000000000000000000000000000000000000000000000000000000000000",
): Cip103Command {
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

function envelope(op: string, account: Cip103Account, params: unknown) {
  return { protocol: "canton-privy-rpc", version: 1, op, account, params };
}

function accountOf(key: TestKey): Cip103Account {
  return { partyId: key.partyId, publicKeyDer: key.publicKeyDer };
}

async function backendWith(
  options: Partial<
    Omit<
      CantonPrivyServerOptions<string>,
      "policy" | "ledgerApi" | "userId" | "identityProviderId" | "partyListing"
    >
  > & {
    readonly policy?: Partial<CantonPrivyPolicy<string>>;
  } = {},
) {
  const ledger = createTestLedger();
  const partyLedger = createTestPartyLedger();
  const { policy, ...rest } = options;
  const backend = await backendFor<string>({
    networkId: NETWORK_ID,
    audience: AUDIENCE,
    secret: SECRET,
    ledger,
    parties: partyLedger,
    ...rest,
    policy: {
      writes: () => true,
      account: async (_auth, claimed) => claimed,
      commands: decide(() => true),
      ...policy,
    },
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
      commands: [mintAccept()],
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

describe("the caller's signal", () => {
  it("reaches every read and prepare, and never an execute or an allocation", async () => {
    const key = await createEd25519Key();
    const { signal } = new AbortController();
    let policyReads = 0;
    const connectedSynchronizers = vi.fn(async () => ["s1"]);
    const ledger = { ...createTestLedger(), connectedSynchronizers };
    const { backend, partyLedger } = await backendWith({
      ledger,
      policy: {
        commands: {
          check: async ({ ledger: reader }) => {
            policyReads += 1;
            await reader.read({
              requestMethod: "get",
              resource: "/v2/state/ledger-end",
            });
            return { allow: true };
          },
        },
      },
    });
    const send = async (op: string, params: unknown) => {
      const { body } = await backend.handle(
        envelope(op, accountOf(key), params),
        "session",
        { signal },
      );
      expect(body).toHaveProperty("result");
      return (body as { result: unknown }).result;
    };
    const signed = async (operation: CantonPrivyPreparedOperation) => ({
      operationId: operation.operationId,
      requestId: operation.requestId,
      bindingToken: operation.bindingToken,
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(operation.payloadHex)),
      ),
    });

    await send("ledgerApi", {
      requestMethod: "get",
      resource: "/v2/state/ledger-end",
    });
    expect(ledger.read.mock.calls[0]?.[1]).toEqual({ signal });
    const prepared = await send("prepare", {
      commandId: "cmd-1",
      commands: [mintAccept()],
    });
    expect(policyReads).toBe(1);
    expect(ledger.read.mock.calls[1]?.[1]).toEqual({ signal });
    expect(connectedSynchronizers.mock.calls[0]).toEqual([
      { partyId: key.partyId, signal },
    ]);
    expect(ledger.prepareSubmission.mock.calls[0]?.[0].signal).toBe(signal);

    const partyHint = key.partyId.split("::")[0];
    await send("findParty", { partyHint });
    expect(partyLedger.findParty.mock.calls[0]?.[0].signal).toBe(signal);
    const topology = await send("prepareParty", {
      requestId: "party-1",
      partyHint,
    });
    expect(partyLedger.generateTopology.mock.calls[0]?.[0].signal).toBe(signal);

    // Execute asks the policy again, and its reads run to their end too.
    await send(
      "execute",
      await signed(prepared as CantonPrivyPreparedOperation),
    );
    expect(policyReads).toBe(2);
    expect(ledger.read.mock.calls[2]).toHaveLength(1);
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    expect(ledger.executeSubmissionAndWait.mock.calls[0]).toHaveLength(1);
    expect(
      ledger.executeSubmissionAndWait.mock.calls[0]?.[0],
    ).not.toHaveProperty("signal");
    await send(
      "allocateParty",
      await signed(topology as CantonPrivyPreparedOperation),
    );
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    expect(partyLedger.allocate.mock.calls[0]?.[0]).not.toHaveProperty(
      "signal",
    );
    expect(partyLedger.participantId.mock.calls[0]).toEqual([]);
  });

  it("answers category aborted when the ledger stopped because the caller went away", async () => {
    const key = await createEd25519Key();
    const controller = new AbortController();
    const aborted = new DOMException("aborted", "AbortError");
    const events: CantonPrivyServerErrorEvent[] = [];
    const { backend, ledger } = await backendWith({
      synchronizerId: "s1",
      onError: (event) => events.push(event),
    });
    ledger.prepareSubmission.mockImplementationOnce(async () => {
      controller.abort();
      throw aborted;
    });
    await expect(
      backend.handle(
        envelope("prepare", accountOf(key), {
          commandId: "cmd-1",
          commands: [mintAccept()],
        }),
        "session",
        { signal: controller.signal },
      ),
    ).resolves.toMatchObject({
      body: {
        error: {
          code: -32603,
          data: { category: "aborted", submitted: false },
        },
      },
    });
    expect(events[0]?.cause).toBe(aborted);
  });
});

describe("binding secrets", () => {
  it("names the options object and the secret when they are missing", async () => {
    for (const options of [undefined, null, "secret"]) {
      await expect(
        createCantonPrivyServer(options as never),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringMatching(
          /^createCantonPrivyServer takes an options object/u,
        ) as unknown,
      });
    }
    await expect(
      backendWith({
        secret: undefined as unknown as string,
        synchronizerId: "s1",
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message:
        "secret is required: at least 32 random bytes (a string or Uint8Array), the same on every instance.",
    });
  });

  it("executes an operation prepared before the secret was rotated, and none after previousSecrets drops it", async () => {
    const key = await createEd25519Key();
    const replayStore = createInMemoryCantonPrivyReplayStore();
    const common = { synchronizerId: "s1", replayStore };
    const before = await backendWith(common);
    const response = await prepareFor(before.backend, key);
    const operation = (
      response.body as { result: CantonPrivyPreparedOperation }
    ).result;
    const submission = {
      operationId: operation.operationId,
      requestId: operation.requestId,
      bindingToken: operation.bindingToken,
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(operation.payloadHex)),
      ),
    };
    const secret = "the-next-binding-secret-of-32-bytes!";
    const dropped = await backendWith({ ...common, secret });
    await expect(
      dropped.backend.handle(
        envelope("execute", accountOf(key), submission),
        "session",
      ),
    ).resolves.toMatchObject({
      body: { error: { code: 4100, data: { submitted: false } } },
    });
    const rotated = await backendWith({
      ...common,
      secret,
      previousSecrets: [SECRET],
    });
    await expect(
      rotated.backend.handle(
        envelope("execute", accountOf(key), submission),
        "session",
      ),
    ).resolves.toMatchObject({ status: 200 });
    expect(rotated.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    expect(dropped.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });
});

describe("backend prepare params", () => {
  it("refuses a prepare that sends a single command instead of commands, before the ledger", async () => {
    const { backend, ledger } = await backendWith({ synchronizerId: "s1" });
    const key = await createEd25519Key();
    const response = await backend.handle(
      envelope("prepare", accountOf(key), {
        commandId: "cmd-1",
        command: mintAccept(),
      }),
      "session",
    );
    expect(response.body).toMatchObject({
      error: {
        code: -32602,
        message: expect.stringMatching(
          /^prepare takes \{ commandId, commands,/u,
        ) as unknown,
        data: { submitted: false },
      },
    });
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
  });
});

describe("backend synchronizer default", () => {
  it("uses the ledger's one connected synchronizer for prepare and prepareParty, cached for 60 seconds", async () => {
    let time = 1_000_000;
    const key = await createEd25519Key();
    const ledger = createTestLedger({ now: () => time });
    const connectedSynchronizers = vi.fn(
      async (_input?: { readonly partyId?: string }) => ["s1", "s1"],
    );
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
    // Asked for the acting party, then (onboarding, before the party exists) for the participant's own.
    expect(connectedSynchronizers.mock.calls).toEqual([
      [{ partyId: key.partyId }],
      [{}],
    ]);
    await prepareFor(backend, key, { commandId: "cmd-1b" });
    expect(connectedSynchronizers).toHaveBeenCalledTimes(2);
    time += 61_000;
    await prepareFor(backend, key, { commandId: "cmd-2" });
    expect(connectedSynchronizers).toHaveBeenCalledTimes(3);
  });

  it("refuses none or several connected synchronizers with -32603, not submitted, and reports why", async () => {
    const key = await createEd25519Key();
    for (const ids of [[], ["a", "b"]]) {
      const events: CantonPrivyServerErrorEvent[] = [];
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
    const events: CantonPrivyServerErrorEvent[] = [];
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
      backendFor<string>({
        networkId: NETWORK_ID,
        audience: AUDIENCE,
        secret: SECRET,
        ledger: createTestLedger(),
        policy: {
          writes: () => true,
          account: async (_auth, claimed) => claimed,
        },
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
            contractId:
              "00d100000000000000000000000000000000000000000000000000000000000000",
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
      publicKeyDer: key.publicKeyDer,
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

describe("backend command policy", () => {
  /** node-sdk's `requestBurn` command for `holder`. */
  const burn = (holder: string): Cip103Command => ({
    ExerciseCommand: {
      templateId: ALLOCATION_FACTORY,
      contractId:
        "00a100000000000000000000000000000000000000000000000000000000000000",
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
        holdingCids: [
          "00c100000000000000000000000000000000000000000000000000000000000000",
        ],
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  });

  it("asks policy.commands once with the frozen input, and a denial reaches the ledger never", async () => {
    const key = await createEd25519Key();
    const check = vi.fn(async (): Promise<CantonPrivyCommandDecision> => ({
      allow: false,
      code: "DISCLOSED_CONTRACT_REFUSED",
      reason: "Not one of ours.",
    }));
    const { backend, ledger } = await backendWith({
      synchronizerId: "s1",
      policy: { commands: { check } },
    });
    await expect(prepareFor(backend, key)).resolves.toMatchObject({
      status: 400,
      body: {
        error: {
          code: -32000,
          message: "Command not allowed.",
          data: {
            category: "not-allowed",
            submitted: false,
            backendCode: "DISCLOSED_CONTRACT_REFUSED",
            reason: "Not one of ours.",
          },
        },
      },
    });
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(check).toHaveBeenCalledTimes(1);
    expect(check).toHaveBeenCalledWith(
      expect.objectContaining({
        operation: "prepare",
        caller: "session",
        account: {
          partyId: key.partyId,
          publicKeyDer: encodeCantonPublicKey(key.publicKeyDer),
          organization: false,
        },
        commands: [mintAccept()],
        disclosedContracts: [],
        ledger: expect.objectContaining({
          read: expect.any(Function),
        }) as unknown,
      }),
    );
  });

  it("allows only exactly { allow: true }: deny wins, and a throw refuses", async () => {
    const key = await createEd25519Key();
    for (const answer of [
      { allow: false },
      { allow: "yes" },
      true,
      null,
      undefined,
    ]) {
      const denied = await backendWith({
        synchronizerId: "s1",
        policy: { commands: { check: async () => answer as never } },
      });
      await expect(
        prepareFor(denied.backend, key),
        JSON.stringify(answer),
      ).resolves.toMatchObject({
        body: { error: { code: -32000, data: { submitted: false } } },
      });
    }
    const events: CantonPrivyServerErrorEvent[] = [];
    const failure = new Error("policy service down");
    const throwing = await backendWith({
      synchronizerId: "s1",
      policy: {
        commands: {
          check: async () => {
            throw failure;
          },
        },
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
      policy: { commands: { check: async () => ({ allow: true }) } },
    });
    await expect(prepareFor(allowed.backend, key)).resolves.toMatchObject({
      status: 200,
    });
  });

  it("hands the ledger the disclosed contracts the policy put in place of the caller's", async () => {
    const key = await createEd25519Key();
    const replacement = {
      templateId: "#pkg:Mod:Rules",
      contractId:
        "00ff00000000000000000000000000000000000000000000000000000000000000",
      createdEventBlob: "AAAA",
      synchronizerId: "s1",
    };
    const { backend, ledger } = await backendWith({
      synchronizerId: "s1",
      policy: {
        commands: {
          check: async () => ({
            allow: true,
            replaceDisclosedContracts: [replacement],
          }),
        },
      },
    });
    await expect(prepareFor(backend, key)).resolves.toMatchObject({
      status: 200,
    });
    expect(ledger.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ disclosedContracts: [replacement] }),
    );
    // A replacement that is not a list of disclosed contracts refuses the prepare.
    const broken = await backendWith({
      synchronizerId: "s1",
      policy: {
        commands: {
          check: async () =>
            ({ allow: true, replaceDisclosedContracts: [{}] }) as never,
        },
      },
    });
    await expect(prepareFor(broken.backend, key)).resolves.toMatchObject({
      status: 500,
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    expect(broken.ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("tokenStandardPolicy's authorize sees the parsed token-wallet action and the caller, after the rules", async () => {
    const key = await createEd25519Key();
    const seen: unknown[] = [];
    const { backend, ledger } = await backendWith({
      synchronizerId: "s1",
      policy: {
        commands: tokenStandardPolicy<string>({
          authorize: ({ action, caller }) => {
            seen.push([caller, action]);
            return action?.action !== "burn.request";
          },
        }),
      },
    });
    await expect(
      prepareFor(backend, key, { commands: [burn(key.partyId)] }),
    ).resolves.toMatchObject({ body: { error: { code: -32000 } } });
    expect(seen).toEqual([
      [
        "session",
        expect.objectContaining({ action: "burn.request", amount: "3.0" }),
      ],
    ]);
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    // A command that is no token-wallet action is refused by the rules before the app's check.
    const other: Cip103Command = {
      ExerciseCommand: {
        templateId: "#other:Mod:Tmpl",
        contractId:
          "00e100000000000000000000000000000000000000000000000000000000000000",
        choice: "Anything",
        choiceArgument: {},
      },
    };
    await expect(
      prepareFor(backend, key, { commands: [other], commandId: "cmd-2" }),
    ).resolves.toMatchObject({ body: { error: { code: -32000 } } });
    expect(seen).toHaveLength(1);
    // An allowed action passes the rules and the app's check.
    await expect(
      prepareFor(backend, key, { commandId: "cmd-3" }),
    ).resolves.toMatchObject({ status: 200 });
  });
});

describe("createTestLedgerPort connectedSynchronizers", () => {
  function participant(answer: unknown) {
    const gets: string[] = [];
    const ledgerApi: TestLedgerApi = (request) => {
      if (request.method === "get") gets.push(request.path);
      return request.method === "get" ? answer : {};
    };
    return { ledgerApi, gets };
  }

  it("asks for the given party's synchronizers, encoded, and returns their unique IDs", async () => {
    const { ledgerApi, gets } = participant({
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
    const ledger = createTestLedgerPort({
      ledgerApi,
      userId: "app-user",
      synchronizerParty: "operator::1220ab&x=1",
    });
    await expect(ledger.connectedSynchronizers()).resolves.toEqual([
      "a::1220",
      "b::1220",
    ]);
    expect(gets).toEqual([
      "/v2/state/connected-synchronizers?party=operator%3A%3A1220ab%26x%3D1",
    ]);
  });

  it("asks for the participant's own without a party, and refuses an answer of another shape", async () => {
    const none = participant({ connectedSynchronizers: [] });
    await expect(
      createTestLedgerPort({
        ledgerApi: none.ledgerApi,
        userId: "u",
      }).connectedSynchronizers(),
    ).resolves.toEqual([]);
    expect(none.gets).toEqual(["/v2/state/connected-synchronizers"]);
    await expect(
      createTestLedgerPort({
        ledgerApi: participant({ unexpected: true }).ledgerApi,
        userId: "u",
        synchronizerParty: "p::1220",
      }).connectedSynchronizers(),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("serves a backend with no synchronizerId, which refuses several synchronizers", async () => {
    const key = await createEd25519Key();
    const { ledgerApi } = participant({
      connectedSynchronizers: [
        { synchronizerId: "a::1220" },
        { synchronizerId: "b::1220" },
      ],
    });
    const ledger = createTestLedgerPort({
      ledgerApi,
      userId: "u",
      synchronizerParty: "operator::1220ab",
    });
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger,
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        commands: decide(() => true),
      },
    });
    await expect(
      backend.handle(
        envelope("prepare", accountOf(key), {
          commandId: "cmd-1",
          commands: [mintAccept()],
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
      policy: { account: async () => null },
      onError: record as (event: CantonPrivyServerErrorEvent) => void,
      subjectOf: (auth) => `user:${auth.length}`,
    });
    await prepareFor(named.backend, key);
    expect(calls[0]).toHaveLength(1);
    expect(calls[0]?.[0]).toMatchObject({ code: 4100, subject: "user:7" });
    expect(JSON.stringify(calls[0]?.[0])).not.toContain("session");

    calls.length = 0;
    const throwing = await backendWith({
      synchronizerId: "s1",
      policy: { account: async () => null },
      onError: record as (event: CantonPrivyServerErrorEvent) => void,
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
