import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  ed25519PublicKeyBase64ToSolanaAddress,
  describeCantonPrivySigningIntent,
} from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyCip103Provider,
  createCantonPrivyFetchClient,
  onboardCantonPrivyParty,
} from "@fairmint/canton-privy-sdk/browser";

import {
  InMemoryAuthorizationKeyStore,
  InMemoryPrivyAdapter,
} from "./inMemoryPrivy.js";
import { SimulationRuntime, managedPolicy } from "./runtime.js";
import {
  SIMULATION_AUDIENCE,
  decodeSimulationPathname,
  noteCommand,
} from "./simulationService.js";

/** A user-signed wallet over a node:crypto key, approving every prompt, reaching the runtime's HTTP route. */
function userSigned(runtime: SimulationRuntime) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyBase64 = publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const wallet = {
    kind: "user-signed" as const,
    privyWallet: {
      address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
      standardWallet: { name: "Privy" },
    },
    approval: {
      mode: "privy-prompt" as const,
      prompt: describeCantonPrivySigningIntent,
    },
    signMessage: async ({ message }: { message: Uint8Array }) => ({
      signature: new Uint8Array(sign(null, message, privateKey)),
    }),
  };
  const backend = createCantonPrivyFetchClient({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const reply = await runtime.handleCanton(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    },
  });
  return { wallet, backend };
}

describe("user-signed wallet through the simulated backend", () => {
  it("onboards a party, records a note through the provider and answers replays", async () => {
    const runtime = new SimulationRuntime();
    const { wallet, backend } = userSigned(runtime);
    const party = await onboardCantonPrivyParty({
      wallet,
      audience: SIMULATION_AUDIENCE,
      backend,
      requestId: "browser-party-1",
      partyHint: "browser-party",
    });
    expect(party).toMatchObject({
      walletKind: "user-signed",
      outcome: "created",
    });
    const replay = await onboardCantonPrivyParty({
      wallet,
      audience: SIMULATION_AUDIENCE,
      backend,
      requestId: "browser-party-1",
      partyHint: "browser-party",
    });
    expect(replay.outcome).toBe("already-existed");

    const provider = await createCantonPrivyCip103Provider({
      wallet,
      audience: SIMULATION_AUDIENCE,
      partyId: party.partyId,
      networkId: "canton:local-simulation",
      backend,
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

    // Only notes are offered.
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

  it("deduplicates a command ID per party, not across parties", async () => {
    const runtime = new SimulationRuntime();
    const record = async (hint: string, text: string) => {
      const { wallet, backend } = userSigned(runtime);
      const party = await onboardCantonPrivyParty({
        wallet,
        audience: SIMULATION_AUDIENCE,
        backend,
        requestId: `${hint}-onboard`,
        partyHint: hint,
      });
      const provider = await createCantonPrivyCip103Provider({
        wallet,
        audience: SIMULATION_AUDIENCE,
        partyId: party.partyId,
        networkId: "canton:local-simulation",
        backend,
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
      chainType: "solana" as const,
      displayName: "Managed wallet",
      ownerAuthorizationPublicKeyDerBase64: authorizationKey.publicKeyDerBase64,
      policyIds: ["policy-1"] as const,
      idempotencyKey: "create-wallet-1",
    };
    await adapter.createWallet(input);

    await expect(
      adapter.createWallet({
        ...input,
        chainType: "stellar",
        idempotencyKey: "create-wallet-2",
      }),
    ).rejects.toThrow("metadata conflict");
    await expect(
      adapter.createWallet({
        ...input,
        ownerAuthorizationPublicKeyDerBase64: "different-owner",
        idempotencyKey: "create-wallet-3",
      }),
    ).rejects.toThrow("metadata conflict");
  });
});

describe("SimulationRuntime", () => {
  it("uses the injected clock for managed onboarding", async () => {
    const now = Date.parse("2031-04-05T06:07:08.000Z");
    const runtime = new SimulationRuntime({ now: () => now });
    await runtime.createManagedParty({
      requestId: "managed-fixed-clock",
      partyHint: "managed-party",
    });
    expect(runtime.getState().parties[0]?.createdAt).toBe(
      "2031-04-05T06:07:08.000Z",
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
    expect(replay.operation.outcome).toBe("already-existed");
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
    const { wallet, backend } = userSigned(runtime);
    const party = await onboardCantonPrivyParty({
      wallet,
      audience: SIMULATION_AUDIENCE,
      backend,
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
          publicKeyBase64: "",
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
          command: noteCommand("someone-else::1220", "hi"),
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
