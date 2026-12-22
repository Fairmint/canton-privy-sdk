/** The server's `partyHosting`: the option's checks, the topology it asks for, the operation, and a party that waits. */
import { describe, expect, it, vi } from "vitest";

import type { CantonPartyHosting, Cip103Account } from "../../../src/index.js";
import { bytesToBase64 } from "../../../src/core/encoding.js";
import { parseCantonPrivyPreparedOperation } from "../../../src/internal/operation.js";
import {
  AUDIENCE,
  NETWORK_ID,
  SECRET,
  SYNCHRONIZER,
  TEST_PARTICIPANT_UID,
  createEd25519Key,
  createTestBackend,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  type TestKey,
} from "../../support/index.js";
import { generatedTopology } from "../../support/topology.js";
import {
  CantonPrivyPartyOutcomeUnknownError,
  createCantonPrivyServer,
} from "../../../src/server.js";

const SECOND = `second::1220${"cd".repeat(32)}`;
const THIRD = `third::1220${"ef".repeat(32)}`;
const HOSTING: CantonPartyHosting = {
  participants: [
    { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
    { participantUid: SECOND, permission: "CONFIRMATION" },
    { participantUid: THIRD, permission: "OBSERVATION" },
  ],
  confirmationThreshold: 2,
};
/** {@link HOSTING} as the operation and the approval state it. */
const STATED = {
  participants: HOSTING.participants,
  threshold: HOSTING.confirmationThreshold,
};
const PENDING_MESSAGE =
  "The party is signed and waiting for its other hosts to accept. Connect again once they have.";

type Backend = Awaited<ReturnType<typeof createTestBackend>>["backend"];
interface Prepared {
  readonly operationId: string;
  readonly requestId: string;
  readonly bindingToken: string;
  readonly payloadHex: string;
  readonly hosting?: unknown;
}

function call(backend: Backend, key: TestKey, op: string, params: unknown) {
  const account: Cip103Account = {
    partyId: key.partyId,
    publicKeyDer: key.publicKeyDer,
  };
  return backend.handle(
    { protocol: "canton-privy-rpc", version: 1, op, account, params },
    { type: "session" },
  );
}

const prepare = (backend: Backend, key: TestKey) =>
  call(backend, key, "prepareParty", {
    requestId: "party-1",
    partyHint: "alice",
  });

async function prepared(backend: Backend, key: TestKey): Promise<Prepared> {
  const answer = await prepare(backend, key);
  expect(answer.status).toBe(200);
  return (answer.body as { result: Prepared }).result;
}

const allocate = async (backend: Backend, key: TestKey, operation: Prepared) =>
  call(backend, key, "allocateParty", {
    operationId: operation.operationId,
    requestId: operation.requestId,
    bindingToken: operation.bindingToken,
    publicKeyDer: key.publicKeyDer,
    signatureBase64: bytesToBase64(
      await key.sign(fromHex(operation.payloadHex)),
    ),
  });

describe("the partyHosting option", () => {
  const create = (partyHosting: unknown) => () =>
    createCantonPrivyServer({
      audience: AUDIENCE,
      networkId: NETWORK_ID,
      secret: SECRET,
      ledger: createTestLedger(),
      parties: createTestPartyLedger(),
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
      },
      partyHosting: partyHosting as CantonPartyHosting,
    });
  const [own, second, third] = HOSTING.participants as [
    CantonPartyHosting["participants"][number],
    CantonPartyHosting["participants"][number],
    CantonPartyHosting["participants"][number],
  ];

  it("takes a complete list with a threshold from 1 to its confirming hosts", async () => {
    for (const confirmationThreshold of [1, 2]) {
      await expect(
        create({ ...HOSTING, confirmationThreshold })(),
      ).resolves.toBeDefined();
    }
  });

  it.each<[string, unknown]>([
    ["no participants", { participants: [], confirmationThreshold: 1 }],
    [
      "a duplicate",
      { participants: [own, second, second], confirmationThreshold: 1 },
    ],
    [
      "SUBMISSION",
      {
        participants: [own, { ...second, permission: "SUBMISSION" }],
        confirmationThreshold: 1,
      },
    ],
    [
      "an unknown permission",
      {
        participants: [own, { ...second, permission: "constructor" }],
        confirmationThreshold: 1,
      },
    ],
    [
      "a PAR:: prefix",
      {
        participants: [own, { ...second, participantUid: `PAR::${SECOND}` }],
        confirmationThreshold: 1,
      },
    ],
    [
      "a name that is not a UID",
      {
        participants: [own, { ...second, participantUid: "second" }],
        confirmationThreshold: 1,
      },
    ],
    ["no confirming host", { participants: [third], confirmationThreshold: 1 }],
    ["threshold 0", { ...HOSTING, confirmationThreshold: 0 }],
    [
      "a threshold above the confirming hosts",
      { ...HOSTING, confirmationThreshold: 3 },
    ],
    ["a fractional threshold", { ...HOSTING, confirmationThreshold: 1.5 }],
    ["no threshold", { participants: HOSTING.participants }],
    ["an unknown field", { ...HOSTING, threshold: 2 }],
    ["null", null],
    [
      "a list with a hole",
      { participants: [own, , second], confirmationThreshold: 1 },
    ],
  ])("refuses %s at construction", async (_name, value) => {
    await expect(create(value)()).rejects.toThrow(
      expect.objectContaining({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringContaining("partyHosting") as string,
      }),
    );
  });
});

describe("a party prepared under partyHosting", () => {
  it("asks for exactly these hosts and states them on the operation", async () => {
    const key = await createEd25519Key();
    const { backend, partyLedger } = await createTestBackend({
      partyHosting: HOSTING,
    });
    const operation = await prepared(backend, key);
    expect(partyLedger.generateTopology.mock.calls[0]![0].hosting).toEqual(
      HOSTING,
    );
    expect(operation.hosting).toEqual(STATED);
  });

  it("without the option neither the port nor the operation mentions hosting", async () => {
    const key = await createEd25519Key();
    const { backend, partyLedger } = await createTestBackend();
    const operation = await prepared(backend, key);
    expect(operation).not.toHaveProperty("hosting");
    expect((await allocate(backend, key, operation)).status).toBe(200);
    expect(partyLedger.generateTopology.mock.calls[0]![0]).not.toHaveProperty(
      "hosting",
    );
    expect(partyLedger.allocate.mock.calls[0]![0]).not.toHaveProperty(
      "hosting",
    );
  });

  it("without the option asks the ledger in the same order as ever", async () => {
    const key = await createEd25519Key();
    const { backend, partyLedger } = await createTestBackend();
    partyLedger.generateTopology.mockRejectedValueOnce(new Error("down"));
    expect((await prepare(backend, key)).status).not.toBe(200);
    // The participant is named only to check a topology.
    expect(partyLedger.participantId).not.toHaveBeenCalled();
    expect((await prepare(backend, key)).status).toBe(200);
    expect(partyLedger.participantId).toHaveBeenCalledTimes(1);
  });

  it("refuses to prepare when the list leaves out the server's own participant", async () => {
    const key = await createEd25519Key();
    const { backend, partyLedger } = await createTestBackend({
      partyHosting: {
        participants: HOSTING.participants.slice(1),
        confirmationThreshold: 1,
      },
    });
    expect(await prepare(backend, key)).toMatchObject({
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
  });

  it("refuses a generated topology with other hosts, permissions or threshold", async () => {
    const key = await createEd25519Key();
    const hosts = [
      { participantUid: TEST_PARTICIPANT_UID, permission: 2 },
      { participantUid: SECOND, permission: 2 },
      { participantUid: THIRD, permission: 3 },
    ];
    const other = {
      participantUid: `x::1220${"01".repeat(32)}`,
      permission: 3,
    };
    const cases: [string, typeof hosts, number][] = [
      ["an extra host", [...hosts, other], 2],
      ["a missing host", hosts.slice(0, 2), 2],
      [
        "a changed permission",
        hosts.map((host) => ({ ...host, permission: 2 })),
        2,
      ],
      ["a changed threshold", hosts, 1],
    ];
    for (const [name, participants, threshold] of cases) {
      const { backend, partyLedger } = await createTestBackend({
        partyHosting: HOSTING,
      });
      partyLedger.generateTopology.mockImplementationOnce(async (input) => {
        const partyId = `${input.partyHint}::${input.publicKeyFingerprint}`;
        return {
          partyId,
          ...(await generatedTopology({
            partyId,
            publicKeyDer: input.publicKeyDer,
            participants,
            threshold,
          })),
        };
      });
      expect(await prepare(backend, key), name).toMatchObject({
        body: {
          error: {
            code: -32603,
            data: { submitted: false, category: "integrity" },
          },
        },
      });
    }
  });

  it("is read strictly by the browser: a hosting it cannot show exactly is refused", async () => {
    const key = await createEd25519Key();
    const { backend } = await createTestBackend({ partyHosting: HOSTING });
    const operation = await prepared(backend, key);
    expect(parseCantonPrivyPreparedOperation(operation).hosting).toEqual(
      STATED,
    );
    const [own, second] = STATED.participants;
    for (const hosting of [
      { ...STATED, threshold: 0 },
      { ...STATED, threshold: 3 },
      { ...STATED, note: "x" },
      { participants: [own, own], threshold: 1 },
      {
        participants: [own, { ...second, permission: "SUBMISSION" }],
        threshold: 1,
      },
      null,
    ]) {
      expect(() =>
        parseCantonPrivyPreparedOperation({ ...operation, hosting }),
      ).toThrow();
    }
  });

  it("refuses an operation whose hosting was changed after it was issued", async () => {
    const key = await createEd25519Key();
    const { backend, partyLedger } = await createTestBackend({
      partyHosting: HOSTING,
    });
    const operation = await prepared(backend, key);
    const [version, body, mac] = operation.bindingToken.split(".") as [
      string,
      string,
      string,
    ];
    const token = JSON.parse(
      Buffer.from(body, "base64url").toString("utf8"),
    ) as { operation: { hosting: { threshold: number } } };
    expect(token.operation.hosting).toEqual(STATED);
    token.operation.hosting.threshold = 1;
    const forged = Buffer.from(JSON.stringify(token)).toString("base64url");
    expect(
      await allocate(backend, key, {
        ...operation,
        bindingToken: `${version}.${forged}.${mac}`,
      }),
    ).toMatchObject({
      status: 401,
      body: { error: { code: 4100 } },
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });
});

describe("a party that waits for its other hosts", () => {
  it.each([
    "the built-in step",
    "the allocate hook",
    "an allocate hook that throws once it sees pending",
  ])(
    "answers outcome unknown with partyPending and no onAllocated, then recovers it (%s)",
    async (step) => {
      const key = await createEd25519Key();
      const onAllocated = vi.fn();
      const seen: string[] = [];
      let signed: unknown;
      const { backend, partyLedger } = await createTestBackend({
        partyHosting: HOSTING,
        policy: {
          party: {
            onAllocated,
            ...(step !== "the built-in step"
              ? {
                  allocate: async (input) => {
                    // Before allocate(), nothing a host could submit: a throw here is "not submitted".
                    expect(Object.keys(input).sort()).toEqual([
                      "account",
                      "allocate",
                      "caller",
                      "partyHint",
                      "partyId",
                    ]);
                    const allocation = await input.allocate();
                    seen.push(allocation.outcome);
                    if (allocation.outcome === "pending") {
                      signed = allocation.signedTopology;
                    }
                    if (step !== "the allocate hook") throw new Error("no row");
                  },
                }
              : {}),
          },
        },
      });
      const operation = await prepared(backend, key);
      expect(await allocate(backend, key, operation)).toMatchObject({
        body: {
          error: {
            code: -32002,
            message: PENDING_MESSAGE,
            data: { partyPending: true, partyId: key.partyId },
          },
        },
      });
      expect(partyLedger.allocate.mock.calls[0]![0].hosting).toEqual(HOSTING);
      expect(seen).toEqual(step === "the built-in step" ? [] : ["pending"]);
      if (step !== "the built-in step") {
        // What the other hosts submit is exactly what this participant was given.
        const sent = partyLedger.allocate.mock.calls[0]![0];
        expect(signed).toEqual({
          synchronizerId: sent.synchronizerId,
          topologyTransactions: sent.topologyTransactions,
          signatureBase64: sent.signatureBase64,
          publicKeyFingerprint: sent.publicKeyFingerprint,
        });
      }
      expect(onAllocated).not.toHaveBeenCalled();

      partyLedger.parties.add(key.partyId);
      expect(
        await call(backend, key, "findParty", { partyHint: "alice" }),
      ).toMatchObject({ status: 200, body: { result: { exists: true } } });
      expect(onAllocated).toHaveBeenCalledTimes(1);
      expect(onAllocated.mock.calls[0]![0]).toMatchObject({
        partyId: key.partyId,
        outcome: "recovered",
      });
    },
  );

  it("gives the hook the signed topology when the ledger's answer is not known", async () => {
    const key = await createEd25519Key();
    const seen: unknown[] = [];
    const { backend, partyLedger } = await createTestBackend({
      partyHosting: HOSTING,
      policy: {
        party: {
          allocate: async ({ allocate: run }) => {
            await run().catch((error: unknown) => {
              seen.push(error);
              throw error;
            });
          },
        },
      },
    });
    const operation = await prepared(backend, key);
    const lost = new Error("socket hang up");
    partyLedger.allocate.mockRejectedValueOnce(lost);
    expect(await allocate(backend, key, operation)).toMatchObject({
      body: {
        error: {
          code: -32002,
          message: "The party allocation outcome is unknown.",
        },
      },
    });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toBeInstanceOf(CantonPrivyPartyOutcomeUnknownError);
    expect(seen[0]).toMatchObject({
      cause: lost,
      signedTopology: {
        signatureBase64: partyLedger.allocate.mock.calls[0]![0].signatureBase64,
      },
    });
  });

  it("is not reported as waiting when the lookup after the submission failed", async () => {
    const key = await createEd25519Key();
    const { backend, partyLedger } = await createTestBackend({
      partyHosting: HOSTING,
    });
    const operation = await prepared(backend, key);
    partyLedger.allocate.mockRejectedValueOnce(new Error("lookup failed"));
    const answer = await allocate(backend, key, operation);
    expect(answer).toMatchObject({ body: { error: { code: -32002 } } });
    expect(JSON.stringify(answer.body)).not.toContain("partyPending");
    expect(JSON.stringify(answer.body)).not.toContain('"submitted":false');
  });
});

describe("an operation prepared under another partyHosting", () => {
  const lowered = { ...HOSTING, confirmationThreshold: 1 };

  it.each<
    [string, CantonPartyHosting | undefined, CantonPartyHosting | undefined]
  >([
    ["the threshold changed", HOSTING, lowered],
    ["the option was set", undefined, HOSTING],
    ["the option was removed", HOSTING, undefined],
  ])(
    "is refused at allocate, never as not submitted: %s",
    async (_name, before, after) => {
      const key = await createEd25519Key();
      const make = (partyHosting: CantonPartyHosting | undefined) =>
        createTestBackend(partyHosting === undefined ? {} : { partyHosting });
      const operation = await prepared((await make(before)).backend, key);
      const now = await make(after);
      const answer = await allocate(now.backend, key, operation);
      expect(answer).toMatchObject({ body: { error: { code: -32002 } } });
      expect(JSON.stringify(answer.body)).not.toContain('"submitted":false');
      expect(JSON.stringify(answer.body)).not.toContain("partyPending");
      expect(now.partyLedger.allocate).not.toHaveBeenCalled();
    },
  );

  it("is allocated when only the order of the list changed", async () => {
    const key = await createEd25519Key();
    const operation = await prepared(
      (await createTestBackend({ partyHosting: HOSTING })).backend,
      key,
    );
    const { backend } = await createTestBackend({
      partyLedger: createTestPartyLedger({ pending: false }),
      partyHosting: {
        ...HOSTING,
        participants: [...HOSTING.participants].reverse(),
      },
    });
    expect(await allocate(backend, key, operation)).toMatchObject({
      status: 200,
      body: { result: { outcome: "created" } },
    });
  });
});
