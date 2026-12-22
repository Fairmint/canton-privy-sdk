/** The backend recomputes the party-onboarding multi-hash and binds the topology to the request before anything is signed. */
import { randomBytes } from "node:crypto";

import { decodeTopologyTransaction } from "@canton-network/core-tx-visualizer";
import {
  computeTopologyMultiHash,
  isCantonProtocolError,
  verifyPartyOnboardingTopology,
  type PartyOnboardingTopologyExpectation,
} from "@fairmint/canton-protocol/topology";
import { describe, expect, it, vi } from "vitest";

import { PROTOCOL_VERSION } from "../../../src/index.js";
import { createCantonPrivyOperationIssuer } from "../../../src/internal/issuer.js";
import {
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyServerErrorEvent,
  type CantonPartyPort,
} from "../../../src/server.js";
import {
  checkPartyTopology,
  type ExpectedPartyTopology,
} from "../../../src/server/party-topology.js";
import {
  GENERATED_TOPOLOGY,
  GENERATED_TOPOLOGY_PARTICIPANT_UID,
  GENERATED_TOPOLOGY_PARTY_ID,
  GENERATED_TOPOLOGY_PUBLIC_KEY,
  LEGACY_THREE_TRANSACTION_TOPOLOGY,
} from "../../vectors/topology.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  TEST_PARTICIPANT_UID,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  type TestKey,
  backendFor,
  NETWORK_ID,
} from "../../support/index.js";
import {
  derKey,
  encodePartyTopology,
  encodePartyTopologyTransaction,
  generatedTopology,
  message,
  oracleMultiHashHex,
  wrapTopologyTransaction,
  type PartyTopologyInput,
  type ProtoField,
} from "../../support/topology.js";
import { singleHosting } from "../../../src/internal/party-hosting.js";
import { RPC_PROTOCOL } from "../../../src/core/wire.js";
import { base64ToBytes, bytesToBase64 } from "../../../src/core/encoding.js";

const hex = (base64: string) => Buffer.from(base64, "base64").toString("hex");
const EXPECTED: ExpectedPartyTopology = {
  partyId: GENERATED_TOPOLOGY_PARTY_ID,
  publicKeyDer: GENERATED_TOPOLOGY_PUBLIC_KEY,
  hosting: singleHosting(GENERATED_TOPOLOGY_PARTICIPANT_UID),
};
const BASE: PartyTopologyInput = {
  partyId: EXPECTED.partyId,
  participants: [{ participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID }],
  keys: [{ publicKeyDer: EXPECTED.publicKeyDer }],
};

/** The check of `transactions` with the oracle's own hash of them, so only the binding can refuse. */
async function check(
  transactions: readonly string[],
  expected: ExpectedPartyTopology = EXPECTED,
) {
  const distinct = [...new Set(transactions)];
  const hash =
    distinct.length > 0 &&
    distinct.every((transaction) => /^[A-Za-z0-9+/]+={0,2}$/u.test(transaction))
      ? await oracleMultiHashHex(distinct)
      : `1220${"00".repeat(32)}`;
  return checkPartyTopology(transactions, hash, expected);
}

/** A v31 transaction around hand-written `PartyToParticipant` fields. */
function v31WithPartyToParticipant(fields: readonly ProtoField[]): string {
  const p2p = message(fields);
  const transaction = message([
    [1, 0, 1],
    [2, 0, 1],
    [3, 2, message([[9, 2, p2p]])],
  ]);
  return bytesToBase64(wrapTopologyTransaction(transaction, 31));
}

const utf8 = (value: string) => new TextEncoder().encode(value);
const keysField = (): ProtoField => [
  4,
  2,
  message([
    [
      1,
      2,
      message([
        [2, 0, 4],
        [3, 2, base64ToBytes(EXPECTED.publicKeyDer)],
        [5, 2, Uint8Array.of(1, 5, 4)],
        [6, 0, 1],
      ]),
    ],
    [2, 0, 1],
  ]),
];
const participantField = (): ProtoField => [
  3,
  2,
  message([
    [1, 2, utf8(GENERATED_TOPOLOGY_PARTICIPANT_UID)],
    [2, 0, 2],
    [3, 0, 4],
  ]),
];
const P2P_FIELDS: readonly ProtoField[] = [
  [1, 2, utf8(EXPECTED.partyId)],
  [2, 0, 1],
  participantField(),
  keysField(),
];

describe("computeTopologyMultiHash", () => {
  it("reproduces the participant's multi-hash of real generate-topology answers (v31 and v30)", () => {
    for (const vector of [GENERATED_TOPOLOGY.v31, GENERATED_TOPOLOGY.v30]) {
      expect(computeTopologyMultiHash(vector.topologyTransactions)).toBe(
        hex(vector.multiHash),
      );
    }
  });

  it("reproduces the three-transaction vector in any order", () => {
    const transactions = LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions;
    const expected = hex(LEGACY_THREE_TRANSACTION_TOPOLOGY.multiHash);
    expect(computeTopologyMultiHash(transactions)).toBe(expected);
    expect(computeTopologyMultiHash([...transactions].reverse())).toBe(
      expected,
    );
  });

  it("counts a repeated transaction once, as Canton's set of hashes does", () => {
    const [transaction] = GENERATED_TOPOLOGY.v30.topologyTransactions;
    expect(computeTopologyMultiHash([transaction!, transaction!])).toBe(
      hex(GENERATED_TOPOLOGY.v30.multiHash),
    );
  });

  it("agrees with the visualizer oracle on the vectors and on 200 random distinct sets", async () => {
    const sets: string[][] = [
      [...GENERATED_TOPOLOGY.v31.topologyTransactions],
      [...GENERATED_TOPOLOGY.v30.topologyTransactions],
      [...LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions],
    ];
    for (let index = 0; index < 200; index += 1) {
      const count = 1 + (index % 5);
      const set = new Set<string>();
      while (set.size < count) {
        set.add(
          randomBytes(1 + Math.floor(Math.random() * 300)).toString("base64"),
        );
      }
      sets.push([...set]);
    }
    for (const set of sets) {
      expect(computeTopologyMultiHash(set)).toBe(await oracleMultiHashHex(set));
    }
  });

  it("refuses an empty list and non-canonical base64, and takes any number of transactions (Canton has no cap)", async () => {
    const refused = { name: "CantonProtocolError", code: "INVALID_INPUT" };
    expect(() => computeTopologyMultiHash([])).toThrow(
      expect.objectContaining(refused),
    );
    const many = Array.from({ length: 65 }, (_, index) =>
      Buffer.from([index]).toString("base64"),
    );
    expect(computeTopologyMultiHash(many)).toBe(await oracleMultiHashHex(many));
    for (const bad of ["AA", "A-==", " AA==", "AB==", "@@@@"]) {
      expect(() => computeTopologyMultiHash([bad])).toThrow(
        expect.objectContaining({ ...refused, field: "transactions[0]" }),
      );
    }
  });
});

describe("verifyPartyOnboardingTopology reads what the visualizer reads", () => {
  const PERMISSIONS = ["", "SUBMISSION", "CONFIRMATION", "OBSERVATION"];
  const USAGES = [
    "",
    "NAMESPACE",
    "",
    "SEQUENCER_AUTHENTICATION",
    "PROTOCOL",
    "PROOF_OF_OWNERSHIP",
  ];
  const visualized = (transaction: string) => {
    const { version, transaction: decoded } = decodeTopologyTransaction(
      transaction,
      { readUnknownField: "throw" },
    );
    const mapping = decoded.mapping?.mapping;
    if (mapping?.oneofKind !== "partyToParticipant") {
      throw new Error("not a PartyToParticipant");
    }
    const p2p = mapping.partyToParticipant;
    return {
      protoVersion: version,
      operation: decoded.operation,
      serial: decoded.serial,
      party: p2p.party,
      threshold: p2p.threshold,
      participants: p2p.participants.map((participant) => ({
        participantUid: participant.participantUid,
        permission: participant.permission,
        state: "state" in participant ? participant.state : undefined,
      })),
      partySigningKeys:
        p2p.partySigningKeys === undefined
          ? undefined
          : {
              keys: p2p.partySigningKeys.keys.map((key) => ({
                format: key.format,
                publicKey: Buffer.from(key.publicKey).toString("hex"),
                scheme: key.scheme,
                usage: key.usage,
                keySpec: key.keySpec,
              })),
              threshold: p2p.partySigningKeys.threshold,
            },
    };
  };
  type Visualized = ReturnType<typeof visualized>;

  /**
   * The expectation the visualizer's reading states, where it can be stated (party threshold, hosting participants
   * and their permissions, the first key's usages); this package's policy for the rest.
   */
  const expectationOf = (
    theirs: Visualized,
  ): PartyOnboardingTopologyExpectation => {
    const participants = theirs.participants.map(
      ({ participantUid, permission }) => ({
        participantUid,
        permission: PERMISSIONS[permission] as "CONFIRMATION",
      }),
    );
    const usages = (theirs.partySigningKeys?.keys[0]?.usage ?? []).map(
      (usage) => USAGES[usage] as "NAMESPACE",
    );
    return {
      partyId: EXPECTED.partyId,
      publicKey: EXPECTED.publicKeyDer,
      threshold: theirs.threshold > 0 ? theirs.threshold : 1,
      participants:
        participants.length > 0 &&
        participants.every(({ permission }) => permission) &&
        new Set(participants.map(({ participantUid }) => participantUid))
          .size === participants.length
          ? participants
          : [
              {
                participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID,
                permission: "CONFIRMATION",
              },
            ],
      keyUsages:
        usages.length > 0 &&
        usages.every(Boolean) &&
        new Set(usages).size === usages.length
          ? usages
          : ["NAMESPACE", "PROTOCOL", "PROOF_OF_OWNERSHIP"],
    };
  };

  /** canton-protocol's documented comparison, on the visualizer's reading: the first field that differs, or none. */
  const differingField = (
    theirs: Visualized,
    expected: PartyOnboardingTopologyExpectation,
  ): string | undefined => {
    if (theirs.operation !== 1) return "operation";
    if (theirs.serial !== 1) return "serial";
    if (theirs.party !== expected.partyId) return "party";
    if (theirs.threshold !== expected.threshold) return "threshold";
    if (theirs.participants.length !== expected.participants.length) {
      return "participants";
    }
    const seen = new Set<string>();
    for (const [index, participant] of theirs.participants.entries()) {
      const wanted = expected.participants.find(
        ({ participantUid }) => participantUid === participant.participantUid,
      );
      if (wanted === undefined || seen.has(participant.participantUid)) {
        return `participants[${String(index)}].participantUid`;
      }
      seen.add(participant.participantUid);
      if (PERMISSIONS[participant.permission] !== wanted.permission) {
        return `participants[${String(index)}].permission`;
      }
      if (theirs.protoVersion === 31 && participant.state !== 4) {
        return `participants[${String(index)}].state`;
      }
    }
    const keys = theirs.partySigningKeys;
    if (keys === undefined) return "partySigningKeys";
    if (keys.threshold !== 1) return "partySigningKeys.threshold";
    if (keys.keys.length !== 1) return "partySigningKeys.keys";
    const [key] = keys.keys;
    if (key!.format !== 4) return "partySigningKeys.keys[0].format";
    if (key!.keySpec !== 1) return "partySigningKeys.keys[0].keySpec";
    if (
      key!.publicKey !==
      Buffer.from(derKey(EXPECTED.publicKeyDer), "base64").toString("hex")
    ) {
      return "partySigningKeys.keys[0].publicKey";
    }
    const usage = key!.usage.map((value) => USAGES[value]).sort();
    if (usage.join() !== [...expected.keyUsages].sort().join()) {
      return "partySigningKeys.keys[0].usage";
    }
    return undefined;
  };

  it("accepts or refuses, at the field the visualizer reads differently, the real vectors and generated variants", async () => {
    const variants: PartyTopologyInput[] = [
      { ...BASE, protoVersion: 31 },
      { ...BASE, protoVersion: 30 },
      {
        ...BASE,
        protoVersion: 31,
        threshold: 2,
        participants: [
          {
            participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID,
            permission: 3,
            state: 3,
          },
          { participantUid: "other::1220" + "cd".repeat(32), permission: 1 },
        ],
        keys: [
          { publicKeyDer: EXPECTED.publicKeyDer, usage: [4] },
          { publicKeyDer: EXPECTED.publicKeyDer, format: 1, keySpec: 2 },
        ],
        keysThreshold: 2,
        operation: 2,
        serial: 7,
      },
      // Accepted for what it states: two hosting participants, threshold 2, the key for PROTOCOL alone.
      {
        ...BASE,
        protoVersion: 31,
        threshold: 2,
        participants: [
          { participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID, permission: 3 },
          { participantUid: "other::1220" + "cd".repeat(32), permission: 1 },
        ],
        keys: [{ publicKeyDer: EXPECTED.publicKeyDer, usage: [4] }],
      },
      {
        ...BASE,
        protoVersion: 31,
        participants: [{ ...BASE.participants[0]!, state: 3 }],
      },
      { ...BASE, protoVersion: 31, keysThreshold: 2 },
      {
        ...BASE,
        protoVersion: 30,
        keys: [{ ...BASE.keys[0]!, keySpec: 2 }],
      },
      { ...BASE, protoVersion: 30, serial: 300, threshold: 129 },
    ];
    const verdicts = new Set<string>();
    for (const transaction of [
      ...GENERATED_TOPOLOGY.v31.topologyTransactions,
      ...GENERATED_TOPOLOGY.v30.topologyTransactions,
      LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions[2]!,
      ...variants.map(encodePartyTopology),
    ]) {
      const theirs = visualized(transaction);
      const expected = expectationOf(theirs);
      const field = differingField(theirs, expected);
      const multiHash = await oracleMultiHashHex([transaction]);
      const verify = () =>
        verifyPartyOnboardingTopology({
          transactions: [transaction],
          multiHash,
          expected,
        });
      if (field === undefined) {
        expect(verify()).toEqual({ multiHash });
      } else {
        expect(verify, field).toThrow(
          expect.objectContaining({ code: "UNEXPECTED", field }),
        );
      }
      verdicts.add(field ?? "accepted");
    }
    // Both verdicts, and refusals at several fields, are exercised.
    expect([...verdicts].sort()).toEqual([
      "accepted",
      "operation",
      "participants[0].state",
      "partySigningKeys",
      "partySigningKeys.keys[0].keySpec",
      "partySigningKeys.threshold",
      "serial",
    ]);
  });

  it("encodes exactly as Canton does: the test encoder reproduces the real vectors", () => {
    expect(encodePartyTopology({ ...BASE, protoVersion: 31 })).toBe(
      GENERATED_TOPOLOGY.v31.topologyTransactions[0],
    );
    expect(encodePartyTopology({ ...BASE, protoVersion: 30 })).toBe(
      GENERATED_TOPOLOGY.v30.topologyTransactions[0],
    );
  });
});

describe("checkPartyTopology", () => {
  it("accepts the real v31 and v30 answers for their party, key and participant", () => {
    for (const vector of [GENERATED_TOPOLOGY.v31, GENERATED_TOPOLOGY.v30]) {
      expect(
        checkPartyTopology(
          vector.topologyTransactions,
          hex(vector.multiHash),
          EXPECTED,
        ),
      ).toEqual({
        ok: true,
        multiHashHex: hex(vector.multiHash),
        hosting: EXPECTED.hosting,
      });
    }
  });

  it("accepts exactly the expected hosts, permissions and threshold, in any order", async () => {
    const [second, third] = ["cd", "ef"].map(
      (byte) => `other-${byte}::1220${byte.repeat(32)}`,
    ) as [string, string];
    const own = GENERATED_TOPOLOGY_PARTICIPANT_UID;
    const expected: ExpectedPartyTopology = {
      ...EXPECTED,
      hosting: {
        participants: [
          { participantUid: third, permission: "OBSERVATION" },
          { participantUid: own, permission: "CONFIRMATION" },
          { participantUid: second, permission: "CONFIRMATION" },
        ],
        threshold: 2,
      },
    };
    const participants = [
      { participantUid: own, permission: 2 },
      { participantUid: second, permission: 2 },
      { participantUid: third, permission: 3 },
    ];
    for (const protoVersion of [30, 31] as const) {
      const checkHosts = (input: Partial<PartyTopologyInput>) =>
        check(
          [
            encodePartyTopology({
              ...BASE,
              protoVersion,
              participants,
              threshold: 2,
              ...input,
            }),
          ],
          expected,
        );
      // The hosting returned is the bytes', in their order.
      expect(await checkHosts({})).toMatchObject({
        ok: true,
        hosting: {
          participants: [
            { participantUid: own, permission: "CONFIRMATION" },
            { participantUid: second, permission: "CONFIRMATION" },
            { participantUid: third, permission: "OBSERVATION" },
          ],
          threshold: 2,
        },
      });
      const refused: [string, Partial<PartyTopologyInput>][] = [
        [
          "an extra host",
          {
            participants: [
              ...participants,
              { participantUid: `evil::1220${"01".repeat(32)}`, permission: 3 },
            ],
          },
        ],
        ["a missing host", { participants: participants.slice(0, 2) }],
        [
          "another host",
          {
            participants: [
              ...participants.slice(0, 2),
              { participantUid: `evil::1220${"01".repeat(32)}`, permission: 3 },
            ],
          },
        ],
        [
          "a changed permission",
          {
            participants: participants.map((host) => ({
              ...host,
              permission: 2,
            })),
          },
        ],
        [
          "a host that may submit",
          {
            participants: participants.map((host) =>
              host.participantUid === second
                ? { ...host, permission: 1 }
                : host,
            ),
          },
        ],
        ["a lower threshold", { threshold: 1 }],
        ["the default hosting", { ...BASE, protoVersion }],
      ];
      for (const [name, input] of refused) {
        expect(await checkHosts(input), name).toMatchObject({
          ok: false,
          reason: "unexpected",
        });
      }
    }
  });

  it("accepts the expected key given raw instead of DER", () => {
    const raw = bytesToBase64(
      base64ToBytes(EXPECTED.publicKeyDer).subarray(12),
    );
    const vector = GENERATED_TOPOLOGY.v31;
    expect(
      checkPartyTopology(vector.topologyTransactions, hex(vector.multiHash), {
        ...EXPECTED,
        publicKeyDer: raw,
      }).ok,
    ).toBe(true);
  });

  it("refuses a participant multi-hash that is not the hash of its transactions", () => {
    const vector = GENERATED_TOPOLOGY.v31;
    for (const hash of [
      hex(GENERATED_TOPOLOGY.v30.multiHash),
      `1220${"00".repeat(32)}`,
      hex(vector.multiHash).toUpperCase(),
      hex(vector.multiHash).slice(4),
      "",
    ]) {
      const result = checkPartyTopology(
        vector.topologyTransactions,
        hash,
        EXPECTED,
      );
      expect(result).toMatchObject({ ok: false, reason: "mismatch" });
    }
    // canton-protocol's own refusal names the multi-hash, never a value.
    const refused = checkPartyTopology(
      vector.topologyTransactions,
      hex(GENERATED_TOPOLOGY.v30.multiHash),
      EXPECTED,
    );
    expect(refused).toMatchObject({
      ok: false,
      reason: "mismatch",
      cause: { code: "HASH_MISMATCH", field: "multiHash" },
    });
    expect(!refused.ok && refused.cause.message).not.toContain(
      hex(vector.multiHash),
    );
    // The topology is bound to the request before a malformed hash is refused, as before.
    for (const hash of [hex(vector.multiHash).toUpperCase(), "", "zz"]) {
      expect(
        checkPartyTopology(
          [encodePartyTopology({ ...BASE, threshold: 2 })],
          hash,
          EXPECTED,
        ),
      ).toMatchObject({
        ok: false,
        reason: "unexpected",
        cause: { code: "UNEXPECTED", field: "threshold" },
      });
    }
  });

  it("refuses any number of transactions but one, a repeat and the three-transaction shape", async () => {
    const [transaction] = GENERATED_TOPOLOGY.v31.topologyTransactions;
    for (const transactions of [
      [],
      [transaction!, transaction!],
      [transaction!, GENERATED_TOPOLOGY.v30.topologyTransactions[0]!],
      [...LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions],
    ]) {
      expect(await check(transactions)).toMatchObject({
        ok: false,
        reason: "unexpected",
      });
    }
    // The three-transaction shape's PartyToParticipant alone names no key.
    expect(
      await check(
        [LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions[2]!],
        {
          ...EXPECTED,
          hosting: singleHosting(
            "participant::12202e95d2f61efe7b232b6d163fe006188af3b6b05885bd59d47e52e176501b56cd",
          ),
        },
      ),
    ).toMatchObject({ ok: false, reason: "unexpected" });
    // Its other mappings are not a PartyToParticipant at all.
    for (const other of LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions.slice(
      0,
      2,
    )) {
      expect(await check([other])).toMatchObject({
        ok: false,
        reason: "undecodable",
      });
    }
  });

  it("refuses a topology for another party, key or participant", async () => {
    const otherKey = derKey((await createEd25519Key()).publicKeyDer);
    const fingerprint = EXPECTED.partyId.split("::")[1]!;
    const cases: [PartyTopologyInput, string][] = [
      [{ ...BASE, partyId: `bob::${fingerprint}` }, "party"],
      [{ ...BASE, partyId: `alice::1220${"ef".repeat(32)}` }, "party"],
      [
        { ...BASE, keys: [{ publicKeyDer: otherKey }] },
        "partySigningKeys.keys[0].publicKey",
      ],
      [
        {
          ...BASE,
          participants: [
            { participantUid: `participant2::1220${"cd".repeat(32)}` },
          ],
        },
        "participants[0].participantUid",
      ],
    ];
    for (const [input, field] of cases) {
      for (const protoVersion of [30, 31] as const) {
        const result = await check([
          encodePartyTopology({ ...input, protoVersion }),
        ]);
        expect(result, field).toMatchObject({
          ok: false,
          reason: "unexpected",
          cause: { code: "UNEXPECTED", field },
        });
      }
    }
    // The request itself must be consistent: the party's namespace is the key's fingerprint.
    expect(
      await check(
        [
          encodePartyTopology({
            ...BASE,
            keys: [{ publicKeyDer: otherKey }],
          }),
        ],
        {
          ...EXPECTED,
          publicKeyDer: otherKey,
        },
      ),
    ).toMatchObject({
      ok: false,
      reason: "unexpected",
      cause: { code: "INVALID_INPUT", field: "expected.partyId" },
    });
  });

  it("refuses anything more or other than the request: keys, thresholds, hosting, operation and serial", async () => {
    const extraParticipant = { participantUid: `evil::1220${"cd".repeat(32)}` };
    const key = BASE.keys[0]!;
    const rawKey = bytesToBase64(base64ToBytes(key.publicKeyDer).subarray(12));
    const cases: [PartyTopologyInput, string][] = [
      [
        { ...BASE, keys: [{ ...key, format: 3, publicKeyDer: rawKey }] },
        "partySigningKeys.keys[0].format",
      ],
      [
        {
          ...BASE,
          keys: [
            key,
            {
              publicKeyDer: derKey((await createEd25519Key()).publicKeyDer),
            },
          ],
        },
        "partySigningKeys.keys",
      ],
      [{ ...BASE, keys: [] }, "partySigningKeys.keys"],
      [{ ...BASE, keysThreshold: 2 }, "partySigningKeys.threshold"],
      [
        { ...BASE, keys: [{ ...key, usage: [1, 4] }] },
        "partySigningKeys.keys[0].usage",
      ],
      [
        { ...BASE, keys: [{ ...key, usage: [1, 5, 4, 2] }] },
        "partySigningKeys.keys[0].usage",
      ],
      [
        { ...BASE, keys: [{ ...key, usage: [1, 5, 4, 4] }] },
        "partySigningKeys.keys[0].usage",
      ],
      [
        { ...BASE, keys: [{ ...key, keySpec: 2 }] },
        "partySigningKeys.keys[0].keySpec",
      ],
      [{ ...BASE, threshold: 2 }, "threshold"],
      [
        { ...BASE, participants: [...BASE.participants, extraParticipant] },
        "participants",
      ],
      [
        { ...BASE, participants: [extraParticipant, ...BASE.participants] },
        "participants",
      ],
      [{ ...BASE, participants: [] }, "participants"],
      [
        {
          ...BASE,
          participants: [{ ...BASE.participants[0]!, permission: 3 }],
        },
        "participants[0].permission",
      ],
      [
        {
          ...BASE,
          participants: [{ ...BASE.participants[0]!, permission: 1 }],
        },
        "participants[0].permission",
      ],
      [{ ...BASE, operation: 2 }, "operation"],
      [{ ...BASE, serial: 2 }, "serial"],
    ];
    for (const [input, field] of cases) {
      for (const protoVersion of [30, 31] as const) {
        const result = await check([
          encodePartyTopology({ ...input, protoVersion }),
        ]);
        expect(result, field).toMatchObject({
          ok: false,
          reason: "unexpected",
          cause: { code: "UNEXPECTED", field },
        });
      }
    }
    for (const state of [1, 2, 3]) {
      const result = await check([
        encodePartyTopology({
          ...BASE,
          protoVersion: 31,
          participants: [{ ...BASE.participants[0]!, state }],
        }),
      ]);
      expect(result).toMatchObject({
        ok: false,
        reason: "unexpected",
        cause: { code: "UNEXPECTED", field: "participants[0].state" },
      });
    }
    // v30's onboarding flag is not a field this check reads.
    expect(
      await check([
        encodePartyTopology({
          ...BASE,
          protoVersion: 30,
          participants: [{ ...BASE.participants[0]!, onboarding: true }],
        }),
      ]),
    ).toMatchObject({ ok: false, reason: "undecodable" });
    // A v31 participant with no state (UNSPECIFIED).
    expect(
      await check([
        encodePartyTopology({
          ...BASE,
          protoVersion: 31,
          participants: [{ ...BASE.participants[0]!, state: 0 }],
        }),
      ]),
    ).toMatchObject({
      ok: false,
      reason: "unexpected",
      cause: { code: "UNEXPECTED", field: "participants[0].state" },
    });
  });

  it("refuses another mapping and an unsupported protocol version", async () => {
    // A NamespaceDelegation (mapping field 2) in an otherwise valid v31 transaction.
    const delegation = bytesToBase64(
      wrapTopologyTransaction(
        message([
          [1, 0, 1],
          [2, 0, 1],
          [3, 2, message([[2, 2, message([[1, 2, utf8("1220ab")]])]])],
        ]),
        31,
      ),
    );
    expect(await check([delegation])).toMatchObject({
      ok: false,
      reason: "undecodable",
    });
    for (const wrapperVersion of [29, 32, 0]) {
      expect(
        await check([
          encodePartyTopology({ ...BASE, protoVersion: 31, wrapperVersion }),
        ]),
      ).toMatchObject({ ok: false, reason: "undecodable" });
    }
    // v30 bytes labeled v31 (party_signing_keys in field 6) and v31 bytes labeled v30.
    expect(
      await check([
        bytesToBase64(
          wrapTopologyTransaction(
            encodePartyTopologyTransaction({ ...BASE, protoVersion: 30 }),
            31,
          ),
        ),
      ]),
    ).toMatchObject({ ok: false, reason: "undecodable" });
    expect(
      await check([
        bytesToBase64(
          wrapTopologyTransaction(
            encodePartyTopologyTransaction({ ...BASE, protoVersion: 31 }),
            30,
          ),
        ),
      ]),
    ).toMatchObject({ ok: false, reason: "undecodable" });
  });

  it("refuses non-canonical encodings", async () => {
    // The hand-written baseline is the canonical v31 vector.
    expect(v31WithPartyToParticipant(P2P_FIELDS)).toBe(
      GENERATED_TOPOLOGY.v31.topologyTransactions[0],
    );
    const [party, threshold, participant, keys] = P2P_FIELDS as [
      ProtoField,
      ProtoField,
      ProtoField,
      ProtoField,
    ];
    const undecodable: [string, string][] = [
      ["unknown field", v31WithPartyToParticipant([...P2P_FIELDS, [5, 0, 1]])],
      [
        "duplicate singular",
        v31WithPartyToParticipant([
          party,
          threshold,
          threshold,
          participant,
          keys,
        ]),
      ],
      [
        "duplicate keys",
        v31WithPartyToParticipant([party, threshold, participant, keys, keys]),
      ],
      [
        "out of order",
        v31WithPartyToParticipant([threshold, party, participant, keys]),
      ],
      [
        "repeat not consecutive",
        v31WithPartyToParticipant([
          party,
          threshold,
          participant,
          keys,
          participant,
        ]),
      ],
      [
        "encoded default",
        v31WithPartyToParticipant([party, [2, 0, 0], participant, keys]),
      ],
      [
        "empty string",
        v31WithPartyToParticipant([
          [1, 2, new Uint8Array()],
          threshold,
          participant,
          keys,
        ]),
      ],
      [
        "wrong wire type",
        v31WithPartyToParticipant([
          party,
          [2, 2, Uint8Array.of(1)],
          participant,
          keys,
        ]),
      ],
      [
        "unpacked usage",
        v31WithPartyToParticipant([
          party,
          threshold,
          participant,
          [
            4,
            2,
            message([
              [
                1,
                2,
                message([
                  [2, 0, 4],
                  [3, 2, base64ToBytes(EXPECTED.publicKeyDer)],
                  [5, 0, 1],
                  [5, 0, 5],
                  [5, 0, 4],
                  [6, 0, 1],
                ]),
              ],
              [2, 0, 1],
            ]),
          ],
        ]),
      ],
      [
        "deprecated scheme",
        v31WithPartyToParticipant([
          party,
          threshold,
          participant,
          [
            4,
            2,
            message([
              [
                1,
                2,
                message([
                  [2, 0, 4],
                  [3, 2, base64ToBytes(EXPECTED.publicKeyDer)],
                  [4, 0, 2],
                  [5, 2, Uint8Array.of(1, 5, 4)],
                  [6, 0, 1],
                ]),
              ],
              [2, 0, 1],
            ]),
          ],
        ]),
      ],
      [
        "invalid UTF-8",
        v31WithPartyToParticipant([
          [1, 2, Uint8Array.of(0xc3, 0x28)],
          threshold,
          participant,
          keys,
        ]),
      ],
    ];
    const vector = base64ToBytes(
      GENERATED_TOPOLOGY.v31.topologyTransactions[0]!,
    );
    // The wrapper's data length is 0xf0 0x01 (240): rewrite it as the three-byte 0xf0 0x81 0x00.
    const nonMinimalLength = Uint8Array.from([
      vector[0]!,
      0xf0,
      0x81,
      0x00,
      ...vector.subarray(3),
    ]);
    // Bytes edited by hand from the real vector: the operation `08 01` as the non-minimal `08 81 00`.
    const operation = vector.indexOf(0x08, 3);
    const nonMinimalOperation = Uint8Array.from([
      ...vector.subarray(0, operation + 1),
      0x81,
      0x00,
      ...vector.subarray(operation + 2),
    ]);
    undecodable.push(
      ["non-minimal length", bytesToBase64(nonMinimalLength)],
      ["non-minimal varint", bytesToBase64(nonMinimalOperation)],
      ["truncated", bytesToBase64(vector.subarray(0, vector.length - 5))],
      ["trailing bytes", bytesToBase64(Uint8Array.from([...vector, 0x00]))],
      [
        "trailing field",
        bytesToBase64(Uint8Array.from([...vector, 0x18, 0x01])),
      ],
      ["empty", ""],
      ["not base64", "%%%%"],
      [
        "url-safe base64",
        GENERATED_TOPOLOGY.v31.topologyTransactions[0]!.replace(/\//gu, "_"),
      ],
    );
    expect(undecodable.at(-1)?.[1]).not.toBe(
      GENERATED_TOPOLOGY.v31.topologyTransactions[0],
    );
    for (const [why, transaction] of undecodable) {
      const result = await check([transaction]);
      expect(result, why).toMatchObject({
        ok: false,
        reason: "undecodable",
        cause: { code: "UNDECODABLE" },
      });
    }
  });

  it("refuses a party or participant that is not printable ASCII: a byte order mark, another character, a control", async () => {
    const [party, threshold, participant, keys] = P2P_FIELDS as [
      ProtoField,
      ProtoField,
      ProtoField,
      ProtoField,
    ];
    const bom = "\uFEFF";
    expect(utf8(bom)).toEqual(Uint8Array.of(0xef, 0xbb, 0xbf));
    const bomParty = v31WithPartyToParticipant([
      [1, 2, utf8(`${bom}${EXPECTED.partyId}`)],
      threshold,
      participant,
      keys,
    ]);
    const bomParticipant = v31WithPartyToParticipant([
      party,
      threshold,
      [
        3,
        2,
        message([
          [1, 2, utf8(`${bom}${GENERATED_TOPOLOGY_PARTICIPANT_UID}`)],
          [2, 0, 2],
          [3, 0, 4],
        ]),
      ],
      keys,
    ]);
    // The visualizer oracle reads the mark as part of the string: another party, never normalized to the expected one.
    expect(decodeTopologyTransaction(bomParty)).toMatchObject({
      transaction: {
        mapping: {
          mapping: {
            oneofKind: "partyToParticipant",
            partyToParticipant: { party: `${bom}${EXPECTED.partyId}` },
          },
        },
      },
    });
    const otherCharacter = v31WithPartyToParticipant([
      [1, 2, utf8(EXPECTED.partyId.replace("alice", "alicé"))],
      threshold,
      participant,
      keys,
    ]);
    const control = v31WithPartyToParticipant([
      party,
      threshold,
      [
        3,
        2,
        message([
          [1, 2, utf8(`${GENERATED_TOPOLOGY_PARTICIPANT_UID}\n`)],
          [2, 0, 2],
          [3, 0, 4],
        ]),
      ],
      keys,
    ]);
    // canton-protocol reads Canton identifiers as printable ASCII and refuses anything else as undecodable (this check
    // refused them as another party or participant before 0.1.0-rc.17).
    for (const transaction of [
      bomParty,
      bomParticipant,
      otherCharacter,
      control,
    ]) {
      expect(await check([transaction])).toMatchObject({
        ok: false,
        reason: "undecodable",
        cause: { code: "UNDECODABLE" },
      });
    }
  });

  it("refuses a transaction longer than 4096 characters before reading it", async () => {
    const long = encodePartyTopology({
      ...BASE,
      partyId: `${"a".repeat(3200)}::x`,
    });
    expect(long.length).toBeGreaterThan(4096);
    expect(await check([long])).toMatchObject({
      ok: false,
      reason: "too-large",
    });
  });

  it("refuses a participant id that is not a participant unique identifier", async () => {
    const vector = GENERATED_TOPOLOGY.v31;
    for (const participantUid of [
      `PAR::${GENERATED_TOPOLOGY_PARTICIPANT_UID}`,
      "participant1",
      `participant1::1220${"AB".repeat(32)}`,
      "",
    ]) {
      expect(
        checkPartyTopology(vector.topologyTransactions, hex(vector.multiHash), {
          ...EXPECTED,
          hosting: singleHosting(participantUid),
        }),
      ).toMatchObject({
        ok: false,
        reason: "unexpected",
        cause: {
          code: "INVALID_INPUT",
          field: "expected.participants[0].participantUid",
        },
      });
    }
  });

  it("never throws on hostile input", () => {
    for (const transactions of [
      undefined,
      null,
      "x",
      [1],
      [null],
      [{}],
    ] as unknown as string[][]) {
      expect(checkPartyTopology(transactions, "", EXPECTED).ok).toBe(false);
    }
    expect(
      checkPartyTopology(
        GENERATED_TOPOLOGY.v31.topologyTransactions,
        undefined as unknown as string,
        EXPECTED,
      ).ok,
    ).toBe(false);
    for (let index = 0; index < 500; index += 1) {
      const bytes = randomBytes(1 + Math.floor(Math.random() * 400));
      expect(
        checkPartyTopology([bytes.toString("base64")], "", EXPECTED).ok,
      ).toBe(false);
    }
  });
});

describe("the backend's party onboarding", () => {
  function envelope(op: string, key: TestKey, params: unknown) {
    return {
      protocol: RPC_PROTOCOL,
      version: PROTOCOL_VERSION,
      op,
      account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
      params,
    };
  }

  async function setup(
    partyLedger: ReturnType<
      typeof createTestPartyLedger
    > = createTestPartyLedger(),
  ) {
    const key = await createEd25519Key();
    const authorizeParty = vi.fn(() => true);
    const allocateHook = vi.fn(
      async (input: { readonly allocate: () => Promise<unknown> }) => {
        await input.allocate();
      },
    );
    const errors: CantonPrivyServerErrorEvent[] = [];
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger: createTestLedger(),
      synchronizerId: SYNCHRONIZER,
      onError: (event) => errors.push(event),
      parties: partyLedger,
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        party: {
          allow: authorizeParty,
          allocate: allocateHook,
        },
      },
    });
    const prepare = (requestId = "party-1") =>
      backend.handle(
        envelope("prepareParty", key, { requestId, partyHint: "alice" }),
        "session",
      );
    return {
      key,
      backend,
      partyLedger,
      authorizeParty,
      allocateHook,
      errors,
      prepare,
    };
  }

  /** A binding token minted with the backend's own secret (a leaked secret, or a bug). */
  async function forge(
    key: TestKey,
    payloadHex: string,
    topologyTransactions: readonly string[],
    partyHint: string = "alice",
  ) {
    const forger = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const forged = await forger.issue({
      requestId: "party-1",
      purpose: "external-party-topology",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex,
      context: { partyHint },
      state: {
        topologyTransactions: [...topologyTransactions],
        partyHint,
      },
    });
    return {
      operationId: forged.operationId,
      requestId: forged.requestId,
      bindingToken: forged.bindingToken,
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(await key.sign(fromHex(payloadHex))),
    };
  }

  it("issues its own multi-hash of a bound topology, v31 and v30, and allocates it", async () => {
    for (const protoVersion of [31, 30] as const) {
      const { key, backend, partyLedger, prepare } = await setup(
        createTestPartyLedger({ protoVersion }),
      );
      const prepared = await prepare();
      const generated = await (partyLedger.generateTopology.mock.results[0]
        ?.value as ReturnType<CantonPartyPort["generateTopology"]>);
      expect(generated.multiHashHex).toBe(
        computeTopologyMultiHash(generated.topologyTransactions),
      );
      expect(prepared).toMatchObject({
        status: 200,
        body: { result: { payloadHex: generated.multiHashHex } },
      });
      const result = (prepared.body as { result: Record<string, string> })
        .result;
      const allocated = await backend.handle(
        envelope("allocateParty", key, {
          operationId: result["operationId"],
          requestId: result["requestId"],
          bindingToken: result["bindingToken"],
          publicKeyDer: key.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(fromHex(generated.multiHashHex)),
          ),
        }),
        "session",
      );
      expect(allocated).toMatchObject({
        status: 200,
        body: { result: { partyId: key.partyId, outcome: "created" } },
      });
      expect(partyLedger.allocate).toHaveBeenCalledWith(
        expect.objectContaining({
          multiHashHex: generated.multiHashHex,
          topologyTransactions: generated.topologyTransactions,
        }),
      );
    }
  });

  it("refuses a participant hash or binding mismatch before issuing anything", async () => {
    const { partyLedger, prepare, errors } = await setup();
    const real = partyLedger.generateTopology.getMockImplementation()!;
    partyLedger.generateTopology.mockImplementation(async (input) => ({
      ...(await real(input)),
      multiHashHex: `1220${"00".repeat(32)}`,
    }));
    await expect(prepare()).resolves.toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32603,
          message:
            "The party topology could not be verified against the request; nothing was signed.",
          data: { submitted: false },
        },
      },
    });
    expect(errors[0]?.cause).toMatchObject({
      code: "HASH_MISMATCH",
      field: "multiHash",
    });
    expect(isCantonProtocolError(errors[0]?.cause)).toBe(true);
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses when the participant cannot name itself, or names itself otherwise", async () => {
    for (const answer of [
      async () => {
        throw new Error("unavailable");
      },
      async () => `PAR::${TEST_PARTICIPANT_UID}`,
      async () => `participant2::1220${"cd".repeat(32)}`,
      async () => 42 as unknown as string,
    ]) {
      const { partyLedger, prepare } = await setup();
      partyLedger.participantId.mockImplementation(answer);
      const response = await prepare();
      expect(response).toMatchObject({
        status: 500,
        body: { error: { code: -32603, data: { submitted: false } } },
      });
      expect(partyLedger.allocate).not.toHaveBeenCalled();
    }
  });

  it("refuses to allocate a binding token whose topology is not the one its hash covers", async () => {
    const { key, backend, partyLedger, allocateHook, errors } = await setup();
    const signed = await generatedTopology({
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
    });
    const elsewhere = await generatedTopology({
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      participantUid: `mallory::1220${"cd".repeat(32)}`,
    });
    const v30 = await generatedTopology({
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      protoVersion: 30,
    });
    for (const [payloadHex, transactions, why] of [
      // Hash A, topology B.
      [
        signed.multiHashHex,
        v30.topologyTransactions,
        { code: "HASH_MISMATCH", field: "multiHash" },
      ],
      // A topology and its own hash, hosting the party on another participant.
      [
        elsewhere.multiHashHex,
        elsewhere.topologyTransactions,
        { code: "UNEXPECTED", field: "participants[0].participantUid" },
      ],
      // Two transactions.
      [
        signed.multiHashHex,
        [...signed.topologyTransactions, ...v30.topologyTransactions],
        { message: expect.stringMatching(/exactly one/u) as string },
      ],
    ] as const) {
      errors.length = 0;
      const response = await backend.handle(
        envelope(
          "allocateParty",
          key,
          await forge(key, payloadHex, transactions),
        ),
        "session",
      );
      expect(response).toMatchObject({
        status: 500,
        body: {
          error: {
            code: -32603,
            message:
              "The prepared party operation does not match its topology.",
            data: { submitted: false },
          },
        },
      });
      expect(errors[0]?.cause).toMatchObject(why);
    }
    expect(allocateHook).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
    // The same forger's honest token is allocated: the refusals above are the topology's.
    await expect(
      backend.handle(
        envelope(
          "allocateParty",
          key,
          await forge(key, signed.multiHashHex, signed.topologyTransactions),
        ),
        "session",
      ),
    ).resolves.toMatchObject({ status: 200 });
  });

  it("refuses to allocate a binding token whose party hint is not the hint of its party", async () => {
    const { key, backend, partyLedger, allocateHook, errors } = await setup();
    expect(key.partyId.startsWith("alice::")).toBe(true);
    const signed = await generatedTopology({
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
    });
    const fingerprint = key.partyId.split("::")[1]!;
    for (const partyHint of [
      "bob",
      "alic",
      `alice::${fingerprint}`,
      `alice::x`,
      "",
    ]) {
      errors.length = 0;
      const response = await backend.handle(
        envelope(
          "allocateParty",
          key,
          await forge(
            key,
            signed.multiHashHex,
            signed.topologyTransactions,
            partyHint,
          ),
        ),
        "session",
      );
      expect(response, partyHint).toMatchObject({
        status: 500,
        body: {
          error: {
            code: -32603,
            message:
              "The prepared party operation does not match its topology.",
            data: { submitted: false },
          },
        },
      });
      expect((errors[0]?.cause as Error).message, partyHint).toMatch(
        /party hint/u,
      );
    }
    expect(allocateHook).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
    // The genuine hint goes to the hook and the ledger.
    await expect(
      backend.handle(
        envelope(
          "allocateParty",
          key,
          await forge(key, signed.multiHashHex, signed.topologyTransactions),
        ),
        "session",
      ),
    ).resolves.toMatchObject({ status: 200 });
    expect(allocateHook).toHaveBeenCalledWith(
      expect.objectContaining({ partyHint: "alice" }),
    );
    expect(partyLedger.allocate).toHaveBeenCalledWith(
      expect.objectContaining({ partyHint: "alice" }),
    );
  });

  it("answers every prepareParty failure as not submitted, a port failure and a refusal of its own included", async () => {
    const partyLedger = createTestPartyLedger();
    partyLedger.generateTopology.mockRejectedValueOnce(new Error("down"));
    const { prepare } = await setup(partyLedger);
    await expect(prepare("party-1")).resolves.toMatchObject({
      body: { error: { data: { submitted: false } } },
    });
    // The participant's topology is refused by the backend's own check.
    partyLedger.generateTopology.mockImplementationOnce(async () => ({
      partyId: "other::1220" + "ab".repeat(32),
      publicKeyFingerprint: "1220" + "ab".repeat(32),
      topologyTransactions: ["dA=="],
      multiHashHex: "1220" + "ab".repeat(32),
    }));
    await expect(prepare("party-2")).resolves.toMatchObject({
      body: { error: { code: -32603, data: { submitted: false } } },
    });
  });

  it("refuses a binding token that carries no topology as not submitted, before the hook and the ledger", async () => {
    const { key, backend, partyLedger, allocateHook } = await setup();
    const forger = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const payloadHex = `1220${"ab".repeat(32)}`;
    const forged = await forger.issue({
      requestId: "party-1",
      purpose: "external-party-topology",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex,
      context: { partyHint: "alice" },
      state: { partyHint: "alice" },
    });
    const response = await backend.handle(
      envelope("allocateParty", key, {
        operationId: forged.operationId,
        requestId: forged.requestId,
        bindingToken: forged.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(await key.sign(fromHex(payloadHex))),
      }),
      "session",
    );
    expect(response).toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32603,
          message: "The prepared operation carries no party topology.",
          data: { submitted: false },
        },
      },
    });
    expect(allocateHook).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses a party port without participantId at construction", async () => {
    const { participantId: _omitted, ...partyLedger } = createTestPartyLedger();
    await expect(
      backendFor<string>({
        networkId: NETWORK_ID,
        audience: AUDIENCE,
        secret: SECRET,
        ledger: createTestLedger(),
        synchronizerId: SYNCHRONIZER,
        parties: partyLedger as unknown as CantonPartyPort,
        policy: {
          writes: () => true,
          account: async (_auth, claimed) => claimed,
          party: {
            allow: () => true,
          },
        },
      }),
    ).rejects.toThrow(/parties must implement CantonPartyPort/u);
  });
});
