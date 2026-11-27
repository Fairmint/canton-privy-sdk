/** The backend recomputes the party-onboarding multi-hash and binds the topology to the request before anything is signed. */
import { randomBytes } from "node:crypto";

import { decodeTopologyTransaction } from "@canton-network/core-tx-visualizer";
import { describe, expect, it, vi } from "vitest";

import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  base64ToBytes,
  bytesToBase64,
} from "../src/index.js";
import { createCantonPrivyOperationIssuer } from "../src/internal/issuer.js";
import {
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCip103ErrorEvent,
  type CantonPrivyPartyLedger,
} from "../src/server.js";
import {
  checkPartyTopology,
  computeCantonTopologyMultiHashHex,
  decodePartyToParticipantTransaction,
  type ExpectedPartyTopology,
} from "../src/server/party-topology.js";
import {
  GENERATED_TOPOLOGY,
  GENERATED_TOPOLOGY_PARTICIPANT_UID,
  GENERATED_TOPOLOGY_PARTY_ID,
  GENERATED_TOPOLOGY_PUBLIC_KEY,
  LEGACY_THREE_TRANSACTION_TOPOLOGY,
} from "./fixtures/topology-vectors.js";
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
} from "./support.js";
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
} from "./topology.js";

const hex = (base64: string) => Buffer.from(base64, "base64").toString("hex");
const EXPECTED: ExpectedPartyTopology = {
  partyId: GENERATED_TOPOLOGY_PARTY_ID,
  publicKeyBase64: GENERATED_TOPOLOGY_PUBLIC_KEY,
  participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID,
};
const BASE: PartyTopologyInput = {
  partyId: EXPECTED.partyId,
  participants: [{ participantUid: EXPECTED.participantUid }],
  keys: [{ publicKeyBase64: EXPECTED.publicKeyBase64 }],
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
        [3, 2, base64ToBytes(EXPECTED.publicKeyBase64)],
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
    [1, 2, utf8(EXPECTED.participantUid)],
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

describe("computeCantonTopologyMultiHashHex", () => {
  it("reproduces the participant's multi-hash of real generate-topology answers (v31 and v30)", () => {
    for (const vector of [GENERATED_TOPOLOGY.v31, GENERATED_TOPOLOGY.v30]) {
      expect(
        computeCantonTopologyMultiHashHex(vector.topologyTransactions),
      ).toBe(hex(vector.multiHash));
    }
  });

  it("reproduces the three-transaction vector in any order", () => {
    const transactions = LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions;
    const expected = hex(LEGACY_THREE_TRANSACTION_TOPOLOGY.multiHash);
    expect(computeCantonTopologyMultiHashHex(transactions)).toBe(expected);
    expect(computeCantonTopologyMultiHashHex([...transactions].reverse())).toBe(
      expected,
    );
  });

  it("counts a repeated transaction once, as Canton's set of hashes does", () => {
    const [transaction] = GENERATED_TOPOLOGY.v30.topologyTransactions;
    expect(
      computeCantonTopologyMultiHashHex([transaction!, transaction!]),
    ).toBe(hex(GENERATED_TOPOLOGY.v30.multiHash));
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
      expect(computeCantonTopologyMultiHashHex(set)).toBe(
        await oracleMultiHashHex(set),
      );
    }
  });

  it("refuses an empty list, too many transactions and non-canonical base64", () => {
    expect(() => computeCantonTopologyMultiHashHex([])).toThrow();
    expect(() =>
      computeCantonTopologyMultiHashHex(
        Array.from({ length: 65 }, () => "AA=="),
      ),
    ).toThrow();
    for (const bad of ["AA", "A-==", " AA==", "AB==", "@@@@"]) {
      expect(() => computeCantonTopologyMultiHashHex([bad])).toThrow();
    }
  });
});

describe("decodePartyToParticipantTransaction", () => {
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
        ...("state" in participant ? { state: participant.state } : {}),
      })),
      partySigningKeys: {
        keys: (p2p.partySigningKeys?.keys ?? []).map((key) => ({
          format: key.format,
          publicKey: Buffer.from(key.publicKey).toString("hex"),
          scheme: key.scheme,
          usage: key.usage,
          keySpec: key.keySpec,
        })),
        threshold: p2p.partySigningKeys?.threshold,
      },
    };
  };
  const ours = (transaction: string) => {
    const decoded = decodePartyToParticipantTransaction(
      base64ToBytes(transaction),
    );
    return {
      ...decoded,
      partySigningKeys: {
        keys: (decoded.partySigningKeys?.keys ?? []).map((key) => ({
          ...key,
          publicKey: Buffer.from(key.publicKey).toString("hex"),
        })),
        threshold: decoded.partySigningKeys?.threshold,
      },
    };
  };

  it("reads what the visualizer reads, on the real vectors and generated variants", () => {
    const variants: PartyTopologyInput[] = [
      { ...BASE, protoVersion: 31 },
      { ...BASE, protoVersion: 30 },
      {
        ...BASE,
        protoVersion: 31,
        threshold: 2,
        participants: [
          { participantUid: EXPECTED.participantUid, permission: 3, state: 3 },
          { participantUid: "other::1220" + "cd".repeat(32), permission: 1 },
        ],
        keys: [
          { publicKeyBase64: EXPECTED.publicKeyBase64, usage: [4] },
          { publicKeyBase64: EXPECTED.publicKeyBase64, format: 1, keySpec: 2 },
        ],
        keysThreshold: 2,
        operation: 2,
        serial: 7,
      },
      { ...BASE, protoVersion: 30, serial: 300, threshold: 129 },
    ];
    for (const transaction of [
      ...GENERATED_TOPOLOGY.v31.topologyTransactions,
      ...GENERATED_TOPOLOGY.v30.topologyTransactions,
      LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions[2]!,
      ...variants.map(encodePartyTopology),
    ]) {
      const theirs = visualized(transaction);
      const mine = ours(transaction);
      if (theirs.partySigningKeys.threshold === 0) {
        // The legacy PartyToParticipant names no keys.
        expect(mine.partySigningKeys.keys).toEqual([]);
        expect({ ...mine, partySigningKeys: undefined }).toEqual({
          ...theirs,
          partySigningKeys: undefined,
        });
      } else {
        expect(mine).toEqual(theirs);
      }
    }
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
    for (const [version, vector] of [
      [31, GENERATED_TOPOLOGY.v31],
      [30, GENERATED_TOPOLOGY.v30],
    ] as const) {
      expect(
        checkPartyTopology(
          vector.topologyTransactions,
          hex(vector.multiHash),
          EXPECTED,
        ),
      ).toEqual({
        ok: true,
        multiHashHex: hex(vector.multiHash),
        protoVersion: version,
      });
    }
  });

  it("accepts the expected key given raw instead of DER", () => {
    const raw = bytesToBase64(
      base64ToBytes(EXPECTED.publicKeyBase64).subarray(12),
    );
    const vector = GENERATED_TOPOLOGY.v31;
    expect(
      checkPartyTopology(vector.topologyTransactions, hex(vector.multiHash), {
        ...EXPECTED,
        publicKeyBase64: raw,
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
          participantUid:
            "participant::12202e95d2f61efe7b232b6d163fe006188af3b6b05885bd59d47e52e176501b56cd",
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
    const otherKey = derKey((await createEd25519Key()).publicKeyBase64);
    const fingerprint = EXPECTED.partyId.split("::")[1]!;
    const cases: [PartyTopologyInput, string][] = [
      [{ ...BASE, partyId: `bob::${fingerprint}` }, "party differs"],
      [{ ...BASE, partyId: `alice::1220${"ef".repeat(32)}` }, "party differs"],
      [
        { ...BASE, keys: [{ publicKeyBase64: otherKey }] },
        "public key differs",
      ],
      [
        {
          ...BASE,
          participants: [
            { participantUid: `participant2::1220${"cd".repeat(32)}` },
          ],
        },
        "participant_uid differs",
      ],
    ];
    for (const [input, why] of cases) {
      for (const protoVersion of [30, 31] as const) {
        const result = await check([
          encodePartyTopology({ ...input, protoVersion }),
        ]);
        expect(result).toMatchObject({ ok: false, reason: "unexpected" });
        if (!result.ok) expect(result.cause.message).toContain(why);
      }
    }
    // The request itself must be consistent: the party's namespace is the key's fingerprint.
    expect(
      await check(
        [
          encodePartyTopology({
            ...BASE,
            keys: [{ publicKeyBase64: otherKey }],
          }),
        ],
        {
          ...EXPECTED,
          publicKeyBase64: otherKey,
        },
      ),
    ).toMatchObject({ ok: false, reason: "unexpected" });
  });

  it("refuses anything more or other than the request: keys, thresholds, hosting, operation and serial", async () => {
    const extraParticipant = { participantUid: `evil::1220${"cd".repeat(32)}` };
    const key = BASE.keys[0]!;
    const rawKey = bytesToBase64(
      base64ToBytes(key.publicKeyBase64).subarray(12),
    );
    const cases: [PartyTopologyInput, string][] = [
      [
        { ...BASE, keys: [{ ...key, format: 3, publicKeyBase64: rawKey }] },
        "key format",
      ],
      [
        {
          ...BASE,
          keys: [
            key,
            {
              publicKeyBase64: derKey(
                (await createEd25519Key()).publicKeyBase64,
              ),
            },
          ],
        },
        "signing keys are not exactly one",
      ],
      [{ ...BASE, keys: [] }, "signing keys are not exactly one"],
      [{ ...BASE, keysThreshold: 2 }, "signing key threshold"],
      [{ ...BASE, keys: [{ ...key, usage: [1, 4] }] }, "key usage"],
      [{ ...BASE, keys: [{ ...key, usage: [1, 5, 4, 2] }] }, "key usage"],
      [{ ...BASE, keys: [{ ...key, usage: [1, 5, 4, 4] }] }, "key usage"],
      [{ ...BASE, keys: [{ ...key, keySpec: 2 }] }, "key spec"],
      [{ ...BASE, threshold: 2 }, "party threshold"],
      [
        { ...BASE, participants: [...BASE.participants, extraParticipant] },
        "hosting participants",
      ],
      [
        { ...BASE, participants: [extraParticipant, ...BASE.participants] },
        "hosting participants",
      ],
      [{ ...BASE, participants: [] }, "hosting participants"],
      [
        {
          ...BASE,
          participants: [{ ...BASE.participants[0]!, permission: 3 }],
        },
        "permission",
      ],
      [
        {
          ...BASE,
          participants: [{ ...BASE.participants[0]!, permission: 1 }],
        },
        "permission",
      ],
      [{ ...BASE, operation: 2 }, "operation"],
      [{ ...BASE, serial: 2 }, "serial"],
    ];
    for (const [input, why] of cases) {
      for (const protoVersion of [30, 31] as const) {
        const result = await check([
          encodePartyTopology({ ...input, protoVersion }),
        ]);
        expect(result, why).toMatchObject({ ok: false, reason: "unexpected" });
        if (!result.ok) expect(result.cause.message).toContain(why);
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
      expect(result).toMatchObject({ ok: false, reason: "unexpected" });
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
    ).toMatchObject({ ok: false, reason: "unexpected" });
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
                  [3, 2, base64ToBytes(EXPECTED.publicKeyBase64)],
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
                  [3, 2, base64ToBytes(EXPECTED.publicKeyBase64)],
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
      expect(result, why).toMatchObject({ ok: false, reason: "undecodable" });
    }
  });

  it("reads strings byte for byte: a leading byte order mark is part of the party or participant", async () => {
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
          [1, 2, utf8(`${bom}${EXPECTED.participantUid}`)],
          [2, 0, 2],
          [3, 0, 4],
        ]),
      ],
      keys,
    ]);
    expect(
      decodePartyToParticipantTransaction(base64ToBytes(bomParty)).party,
    ).toBe(`${bom}${EXPECTED.partyId}`);
    expect(
      decodePartyToParticipantTransaction(base64ToBytes(bomParticipant))
        .participants[0]?.participantUid,
    ).toBe(`${bom}${EXPECTED.participantUid}`);
    // The visualizer oracle reads the same strings, mark included.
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
    for (const [transaction, why] of [
      [bomParty, /party differs/u],
      [bomParticipant, /participant_uid differs/u],
    ] as const) {
      const result = await check([transaction]);
      expect(result).toMatchObject({ ok: false, reason: "unexpected" });
      expect(!result.ok && result.cause.message).toMatch(why);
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
      `PAR::${EXPECTED.participantUid}`,
      "participant1",
      `participant1::1220${"AB".repeat(32)}`,
      "",
    ]) {
      expect(
        checkPartyTopology(vector.topologyTransactions, hex(vector.multiHash), {
          ...EXPECTED,
          participantUid,
        }),
      ).toMatchObject({ ok: false, reason: "unexpected" });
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
      protocol: CANTON_PRIVY_CIP103_PROTOCOL,
      version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
      op,
      account: { partyId: key.partyId, publicKeyBase64: key.publicKeyBase64 },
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
    const errors: CantonPrivyCip103ErrorEvent[] = [];
    const backend = await createCantonPrivyCip103Backend<string>({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger: createTestLedger(),
      resolveAccount: async (_auth, claimed) => claimed,
      synchronizerId: SYNCHRONIZER,
      onError: (event) => errors.push(event),
      onboarding: {
        ledger: partyLedger,
        authorizeParty,
        allocate: allocateHook,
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
      publicKeyBase64: key.publicKeyBase64,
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
      publicKeyBase64: key.publicKeyBase64,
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
        ?.value as ReturnType<CantonPrivyPartyLedger["generateTopology"]>);
      expect(generated.multiHashHex).toBe(
        computeCantonTopologyMultiHashHex(generated.topologyTransactions),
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
          publicKeyBase64: key.publicKeyBase64,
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
    expect((errors[0]?.cause as Error).message).toMatch(/multi-hash/u);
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
      publicKeyBase64: key.publicKeyBase64,
    });
    const elsewhere = await generatedTopology({
      partyId: key.partyId,
      publicKeyBase64: key.publicKeyBase64,
      participantUid: `mallory::1220${"cd".repeat(32)}`,
    });
    const v30 = await generatedTopology({
      partyId: key.partyId,
      publicKeyBase64: key.publicKeyBase64,
      protoVersion: 30,
    });
    for (const [payloadHex, transactions, why] of [
      // Hash A, topology B.
      [signed.multiHashHex, v30.topologyTransactions, /multi-hash/u],
      // A topology and its own hash, hosting the party on another participant.
      [
        elsewhere.multiHashHex,
        elsewhere.topologyTransactions,
        /participant_uid/u,
      ],
      // Two transactions.
      [
        signed.multiHashHex,
        [...signed.topologyTransactions, ...v30.topologyTransactions],
        /exactly one/u,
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
      expect((errors[0]?.cause as Error).message).toMatch(why);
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
      publicKeyBase64: key.publicKeyBase64,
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
      publicKeyBase64: key.publicKeyBase64,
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
        publicKeyBase64: key.publicKeyBase64,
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
      createCantonPrivyCip103Backend<string>({
        audience: AUDIENCE,
        secret: SECRET,
        ledger: createTestLedger(),
        resolveAccount: async (_auth, claimed) => claimed,
        synchronizerId: SYNCHRONIZER,
        onboarding: {
          ledger: partyLedger as unknown as CantonPrivyPartyLedger,
          authorizeParty: () => true,
        },
      }),
    ).rejects.toThrow(/onboarding must be/u);
  });
});
