import { generateKeyPairSync, sign } from "node:crypto";

import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";
import { describe, expect, it } from "vitest";

import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty,
} from "@fairmint/canton-privy-sdk/browser";

import {
  InMemoryAuthorizationKeyStore,
  InMemoryPrivyAdapter,
} from "./inMemoryPrivy.js";
import { SimulationRuntime, managedPolicy } from "./runtime.js";
import {
  SIMULATION_AUDIENCE,
  SIMULATION_SYNCHRONIZER_ID,
  decodeSimulationPathname,
  noteCommand,
} from "./simulationService.js";

/** A user Privy canton wallet over a node:crypto key, approving every request, reaching the runtime's HTTP route. */
function userSigned(runtime: SimulationRuntime) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyDer = publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const wallet = {
    kind: "user" as const,
    privyWallet: {
      address: fingerprintEd25519PublicKey(publicKeyDer),
      publicKey: `00${Buffer.from(publicKeyDer, "base64").subarray(-32).toString("hex")}`,
      chainType: "canton",
      walletClientType: "privy",
    },
    appConfirm: async () => true,
    signRawHash: async ({ hash }: { hash: `0x${string}` }) => ({
      signature: `0x${sign(null, Buffer.from(hash.slice(2), "hex"), privateKey).toString("hex")}`,
    }),
  };
  const transport = createCantonPrivyFetchTransport({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const reply = await runtime.handleCanton(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    },
  });
  return { wallet, transport };
}

describe("user wallet through the simulated backend", () => {
  it("onboards a party, records a note through the provider and answers replays", async () => {
    const runtime = new SimulationRuntime();
    const { wallet, transport } = userSigned(runtime);
    const party = await onboardCantonPrivyParty({
      wallet,
      audience: SIMULATION_AUDIENCE,
      transport,
      requestId: "browser-party-1",
      partyHint: "browser-party",
    });
    expect(party).toMatchObject({
      walletKind: "user",
      outcome: "created",
    });
    const replay = await onboardCantonPrivyParty({
      wallet,
      audience: SIMULATION_AUDIENCE,
      transport,
      requestId: "browser-party-1",
      partyHint: "browser-party",
    });
    expect(replay).toMatchObject({ outcome: "recovered", recovered: true });

    const provider = await createCantonPrivyProvider({
      wallet,
      audience: SIMULATION_AUDIENCE,
      partyId: party.partyId,
      networkId: "canton:local-simulation",
      transport,
    });
    const record = () =>
      provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: [noteCommand(party.partyId, "Signed in the browser.")],
          commandId: "browser-note-1",
        },
      });
    const first = (await record()) as { tx: { payload: { updateId: string } } };
    const again = (await record()) as { tx: { payload: { updateId: string } } };
    expect(again.tx.payload.updateId).toBe(first.tx.payload.updateId);
    expect(runtime.getState()).toMatchObject({
      parties: [{ partyId: party.partyId, controlMode: "browser" }],
      notes: [{ text: "Signed in the browser.", controlMode: "browser" }],
    });

    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: [
            {
              ExerciseCommand: {
                templateId: "#pkg:Mod:Entity",
                contractId: "00",
                choice: "Transfer",
                choiceArgument: {},
              },
            },
          ],
        },
      }),
    ).rejects.toMatchObject({ code: -32000, data: { submitted: false } });
  });

  it("recovers a party on a second onboarding without signing anything", async () => {
    const runtime = new SimulationRuntime();
    const { wallet, transport } = userSigned(runtime);
    let signatures = 0;
    const counted = {
      ...wallet,
      signRawHash: async (input: { hash: `0x${string}` }) => {
        signatures += 1;
        return wallet.signRawHash(input);
      },
    };
    const created = await onboardCantonPrivyParty({
      wallet: counted,
      audience: SIMULATION_AUDIENCE,
      transport,
      requestId: "first-onboard",
      partyHint: "recovered-party",
    });
    expect(created).toMatchObject({ outcome: "created", recovered: false });
    const signedToCreate = signatures;
    expect(signedToCreate).toBeGreaterThan(0);

    // A new request (another tab, a reload).
    const again = await onboardCantonPrivyParty({
      wallet: counted,
      audience: SIMULATION_AUDIENCE,
      transport,
      requestId: "second-onboard",
      partyHint: "recovered-party",
    });
    expect(again).toMatchObject({
      partyId: created.partyId,
      outcome: "recovered",
      recovered: true,
    });
    expect(signatures).toBe(signedToCreate);
    expect(runtime.getState().parties).toHaveLength(1);
    await expect(
      runtime.ledger.parties.allocate({
        partyId: created.partyId,
        partyHint: "recovered-party",
        publicKeyDer: created.publicKeyDer,
        publicKeyFingerprint: created.partyId.split("::")[1] ?? "",
        synchronizerId: "sync",
        multiHashHex: "1220",
        signatureBase64: "",
        topologyTransactions: [],
        submissionId: "again",
      }),
    ).resolves.toEqual({ outcome: "already-existed" });
  });

  it("deduplicates a command ID per party, not across parties", async () => {
    const runtime = new SimulationRuntime();
    const record = async (hint: string, text: string) => {
      const { wallet, transport } = userSigned(runtime);
      const party = await onboardCantonPrivyParty({
        wallet,
        audience: SIMULATION_AUDIENCE,
        transport,
        requestId: `${hint}-onboard`,
        partyHint: hint,
      });
      const provider = await createCantonPrivyProvider({
        wallet,
        audience: SIMULATION_AUDIENCE,
        partyId: party.partyId,
        networkId: "canton:local-simulation",
        transport,
      });
      return (await provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: [noteCommand(party.partyId, text)],
          commandId: "shared-command-id",
        },
      })) as { tx: { payload: { updateId: string } } };
    };
    const first = await record("first-party", "First party's note.");
    const second = await record("second-party", "Second party's note.");
    expect(second.tx.payload.updateId).not.toBe(first.tx.payload.updateId);
    expect(
      runtime
        .getState()
        .notes.map((note) => note.text)
        .sort(),
    ).toStrictEqual(["First party's note.", "Second party's note."]);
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
      displayName: "Managed wallet",
      ownerAuthorizationPublicKeyDer: authorizationKey.publicKeyDer,
      policyIds: ["policy-1"] as const,
      idempotencyKey: "create-wallet-1",
    };
    await adapter.createWallet(input);

    await expect(
      adapter.createWallet({
        ...input,
        policyIds: ["policy-2"] as const,
        idempotencyKey: "create-wallet-2",
      }),
    ).rejects.toThrow("metadata conflict");
    await expect(
      adapter.createWallet({
        ...input,
        ownerAuthorizationPublicKeyDer: "different-owner",
        idempotencyKey: "create-wallet-3",
      }),
    ).rejects.toThrow("metadata conflict");
  });
});

describe("SimulationRuntime", () => {
  it("onboards and prepares on the injected clock, so the backend accepts the transaction's preparation time", async () => {
    // Years from the real clock: a participant preparing on Date.now() would be refused outside the prepare call.
    const now = Date.parse("2031-04-05T06:07:08.000Z");
    const runtime = new SimulationRuntime({ now: () => now });
    const created = await runtime.createManagedParty({
      requestId: "managed-fixed-clock-party",
      partyHint: "managed-party",
    });
    const noted = await runtime.recordManagedNote({
      requestId: "managed-fixed-clock-note",
      partyId: created.operation.partyId,
      note: "Prepared on the runtime's clock.",
    });
    expect(runtime.getState().parties[0]?.createdAt).toBe(
      "2031-04-05T06:07:08.000Z",
    );
    expect(noted.operation).toMatchObject({
      kind: "transaction",
      outcome: "executed",
    });
  });

  it("prepares under the scheme the backend asks for, carrying its maxRecordTime under V3", async () => {
    const now = Date.parse("2031-04-05T06:07:08.000Z");
    const runtime = new SimulationRuntime({ now: () => now });
    const created = await runtime.createManagedParty({
      requestId: "managed-v3-party",
      partyHint: "managed-party",
    });
    const partyId = created.operation.partyId;
    const maxRecordTime = new Date(now + 60_000).toISOString();
    const prepared = await runtime.ledger.transactions.prepareSubmission({
      partyId,
      commandId: "v3-note",
      commands: [noteCommand(partyId, "Prepared under V3.")],
      disclosedContracts: [],
      synchronizerId: SIMULATION_SYNCHRONIZER_ID,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime,
    });
    expect(prepared.hashingSchemeVersion).toBe("HASHING_SCHEME_VERSION_V3");
    const bytes = Buffer.from(prepared.preparedTransaction, "base64");
    expect(PreparedTransaction.fromBinary(bytes).metadata?.maxRecordTime).toBe(
      BigInt(Date.parse(maxRecordTime)) * 1_000n,
    );
    const hash = await computePreparedTransactionHash(
      bytes,
      "HASHING_SCHEME_VERSION_V3",
    );
    expect(prepared.preparedTransactionHashHex).toBe(
      Buffer.from(hash).toString("hex"),
    );
  });

  it("runs the managed party and note through the policy, raw signing and the backend", async () => {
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
      partyId: created.operation.partyId,
      note: "Approved by the local managed policy.",
    });

    expect(created.operation.outcome).toBe("created");
    expect(replay.operation).toMatchObject({
      outcome: "recovered",
      reference: created.operation.partyId,
    });
    expect(replay.signer).toStrictEqual(created.signer);
    expect(noted.operation).toMatchObject({
      kind: "transaction",
      outcome: "executed",
    });
    expect(runtime.getState()).toMatchObject({
      parties: [{ controlMode: "managed" }],
      notes: [{ controlMode: "managed" }],
    });
  });

  it("refuses a managed note for a party the managed wallet does not hold", async () => {
    const runtime = new SimulationRuntime();
    const { wallet, transport } = userSigned(runtime);
    const party = await onboardCantonPrivyParty({
      wallet,
      audience: SIMULATION_AUDIENCE,
      transport,
      requestId: "browser-party",
      partyHint: "browser-party",
    });
    await runtime.createManagedParty({
      requestId: "managed-party",
      partyHint: "managed-party",
    });
    await expect(
      runtime.recordManagedNote({
        requestId: "managed-note",
        partyId: party.partyId,
        note: "Not mine.",
      }),
    ).rejects.toMatchObject({ code: "WALLET_PUBLIC_KEY_MISMATCH" });
  });

  it("has a policy that allows the demo's party and notes and denies everything else", async () => {
    const prepared = { operationId: "op" } as never;
    await expect(
      managedPolicy.authorize(
        {
          kind: "party",
          partyId: "managed-party::1220",
          partyHint: "managed-party",
          publicKeyDer: "",
          prepared,
        },
        {},
      ),
    ).resolves.toMatchObject({ allow: true });
    await expect(
      managedPolicy.authorize(
        { kind: "message", partyId: "p::1220", message: "x".repeat(80) },
        {},
      ),
    ).resolves.toMatchObject({ allow: false });
    await expect(
      managedPolicy.authorize(
        {
          kind: "transaction",
          partyId: "p::1220",
          commandId: "c",
          commands: [noteCommand("someone-else::1220", "hi")],
          disclosedContracts: [],
          prepared,
        },
        {},
      ),
    ).resolves.toMatchObject({ allow: false });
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
    expect(second.signer.address).not.toBe(first.signer.address);
  });
});

describe("SimulationLedger", () => {
  /** Two onboarded parties on one runtime, with a provider each. */
  async function twoParties() {
    const runtime = new SimulationRuntime();
    const onboard = async (hint: string) => {
      const { wallet, transport } = userSigned(runtime);
      const party = await onboardCantonPrivyParty({
        wallet,
        audience: SIMULATION_AUDIENCE,
        transport,
        requestId: `${hint}-onboard`,
        partyHint: hint,
      });
      const provider = await createCantonPrivyProvider({
        wallet,
        audience: SIMULATION_AUDIENCE,
        partyId: party.partyId,
        networkId: "canton:local-simulation",
        transport,
      });
      return { partyId: party.partyId, provider };
    };
    return {
      runtime,
      a: await onboard("party-a"),
      b: await onboard("party-b"),
    };
  }

  async function activeContracts(
    provider: Awaited<ReturnType<typeof createCantonPrivyProvider>>,
    partyId: string,
    cumulative: unknown[] = [],
  ) {
    const end = (await provider.request({
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
    })) as { offset: number };
    const entries = (await provider.request({
      method: "ledgerApi",
      params: {
        requestMethod: "post",
        resource: "/v2/state/active-contracts",
        body: {
          activeAtOffset: end.offset,
          eventFormat: { filtersByParty: { [partyId]: { cumulative } } },
        },
      },
    })) as {
      contractEntry: {
        JsActiveContract: {
          createdEvent: {
            contractId: string;
            templateId: string;
            createArgument: Record<string, unknown>;
            interfaceViews: { interfaceId: string }[];
          };
        };
      };
    }[];
    return entries.map(
      (entry) => entry.contractEntry.JsActiveContract.createdEvent,
    );
  }

  it("keeps the note checks: the party's own note, 1-280 characters", async () => {
    const { a, b } = await twoParties();
    const record = (owner: string, text: string) =>
      a.provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [noteCommand(owner, text)] },
      });
    await expect(record(b.partyId, "Not mine.")).rejects.toMatchObject({
      code: -32000,
    });
    await expect(record(a.partyId, " ")).rejects.toMatchObject({
      code: -32000,
    });
    await expect(record(a.partyId, "x".repeat(281))).rejects.toMatchObject({
      code: -32000,
    });
    await expect(record(a.partyId, "x".repeat(280))).resolves.toBeDefined();
  });

  it("shows a party only the contracts it is a stakeholder of", async () => {
    const { runtime, a, b } = await twoParties();
    runtime.faucetMintOffer(a.partyId, 10);
    await a.provider.request({
      method: "prepareExecuteAndWait",
      params: { commands: [noteCommand(a.partyId, "A's note.")] },
    });
    const seenByA = await activeContracts(a.provider, a.partyId);
    expect(
      seenByA.map((c) => c.templateId.split(":").pop()).sort(),
    ).toStrictEqual(["MintOffer", "Note"]);
    expect(await activeContracts(b.provider, b.partyId)).toStrictEqual([]);
    // The backend pins reads to the caller's party: B cannot read A's.
    await expect(activeContracts(b.provider, a.partyId)).rejects.toMatchObject({
      code: 4100,
    });
  });

  it("reads one contract by its ID, for a party that is its stakeholder only", async () => {
    const { runtime, a, b } = await twoParties();
    const { contractId } = runtime.faucetMintOffer(a.partyId, 10);
    const read = (partyId: string, id: string) =>
      runtime.ledger.transactions.read({
        requestMethod: "post",
        resource: "/v2/events/events-by-contract-id",
        body: {
          contractId: id,
          eventFormat: { filtersByParty: { [partyId]: { cumulative: [] } } },
        },
      });
    await expect(read(a.partyId, contractId)).resolves.toMatchObject({
      created: { createdEvent: { contractId } },
    });
    const unknown = { cantonError: { code: "CONTRACT_EVENTS_NOT_FOUND" } };
    await expect(read(b.partyId, contractId)).rejects.toMatchObject(unknown);
    await expect(read(a.partyId, "00ab")).rejects.toMatchObject(unknown);
  });

  it("honours template and interface filters, with interface views only when asked", async () => {
    const { runtime, a } = await twoParties();
    runtime.faucetMintOffer(a.partyId, 10);
    runtime.faucetIncomingTransfer(a.partyId, 3);
    await a.provider.request({
      method: "prepareExecuteAndWait",
      params: { commands: [noteCommand(a.partyId, "A note.")] },
    });
    const template = (templateId: string) => ({
      identifierFilter: { TemplateFilter: { value: { templateId } } },
    });
    const iface = (interfaceId: string) => ({
      identifierFilter: {
        InterfaceFilter: { value: { interfaceId, includeInterfaceView: true } },
      },
    });
    const offers = await activeContracts(a.provider, a.partyId, [
      template(
        "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
      ),
    ]);
    expect(offers).toHaveLength(1);
    expect(offers[0]?.interfaceViews).toStrictEqual([]);
    expect(
      await activeContracts(a.provider, a.partyId, [
        template("#look-alike:Utility.Registry.App.V0.Model.Mint:MintOffer"),
      ]),
    ).toStrictEqual([]);
    const instructions = await activeContracts(a.provider, a.partyId, [
      iface(
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction",
      ),
    ]);
    expect(instructions).toHaveLength(1);
    expect(instructions[0]?.interfaceViews).toHaveLength(1);
    expect(instructions[0]?.createArgument["transfer"]).toMatchObject({
      receiver: a.partyId,
    });
    expect(
      await activeContracts(a.provider, a.partyId, [
        iface(
          "#look-alike:Splice.Api.Token.TransferInstructionV1:TransferInstruction",
        ),
      ]),
    ).toStrictEqual([]);
    expect(
      await activeContracts(a.provider, a.partyId, [
        iface(
          "#splice-api-token-holding-v1:Splice.Api.Token.HoldingV1:Holding",
        ),
      ]),
    ).toStrictEqual([]);
  });

  it("refuses faucets for unknown parties and out-of-range amounts", async () => {
    const { runtime, a } = await twoParties();
    expect(() => runtime.faucetMintOffer("nobody::1220", 1)).toThrow(
      "Create the party first",
    );
    expect(() => runtime.faucetMintOffer(a.partyId, 0)).toThrow("amount");
    expect(() => runtime.faucetIncomingTransfer(a.partyId, 1001)).toThrow(
      "amount",
    );
    expect(runtime.getState().tokens).toStrictEqual({
      holdings: 0,
      mintOffers: 0,
      transferOffers: 0,
      burnRequests: 0,
      preapprovals: 0,
    });
  });
});
