/**
 * The onboarding half of the conformance fixtures: what a participant answers for party onboarding, for the throwaway
 * test key `carol`. Written to `docs/vectors/ledger-fixtures/parties.json` by `docs-vectors.mjs` and served by
 * `conformance-ts-server.mjs`. The topologies are encoded with Digital Asset's own protobuf code
 * (`@canton-network/core-ledger-proto`) and hashed with `@canton-network/core-tx-hashing`, never with the code under
 * test. Test data only.
 */
import {
  CryptoKeyFormat,
  SigningKeySpec,
  SigningKeyUsage,
  UntypedVersionedMessage,
  v30_topology,
  v31_topology,
} from "@canton-network/core-ledger-proto";
import { computeTopologyMultiHash } from "@canton-network/core-tx-hashing";

import { KEYS } from "./conformance-fixtures.mjs";

const {
  Enums_ParticipantPermission: Permission,
  Enums_TopologyChangeOp: ChangeOp,
} = v30_topology;
const { PartyToParticipant_HostingParticipant_HostingState: HostingState } =
  v31_topology;

/** The participant every conformance server hosts its parties on. */
export const PARTICIPANT_UID = `conformance-participant::1220${"6b".repeat(32)}`;
const OTHER_PARTICIPANT_UID = `other-participant::1220${"7c".repeat(32)}`;

const { carol, mallory } = KEYS;
const partyOf = (hint, key = carol) => `${hint}::${key.fingerprint}`;

const signingKey = (key) => ({
  format: CryptoKeyFormat.DER_X509_SUBJECT_PUBLIC_KEY_INFO,
  publicKey: new Uint8Array(Buffer.from(key.publicKeyDer, "base64")),
  usage: [
    SigningKeyUsage.NAMESPACE,
    SigningKeyUsage.PROOF_OF_OWNERSHIP,
    SigningKeyUsage.PROTOCOL,
  ],
  keySpec: SigningKeySpec.EC_CURVE25519,
});

/** The inner `TopologyTransaction` bytes of a `PartyToParticipant` mapping: carol's, unless `input` says otherwise. */
function partyToParticipant({
  version = 31,
  operation = ChangeOp.ADD_REPLACE,
  serial = 1,
  party,
  threshold = 1,
  participants = [{ participantUid: PARTICIPANT_UID }],
  keys = [signingKey(carol)],
  keysThreshold = 1,
}) {
  const { TopologyTransaction } = version === 31 ? v31_topology : v30_topology;
  return TopologyTransaction.toBinary(
    TopologyTransaction.create({
      operation,
      serial,
      mapping: {
        mapping: {
          oneofKind: "partyToParticipant",
          partyToParticipant: {
            party,
            threshold,
            participants: participants.map((host) => ({
              permission: Permission.CONFIRMATION,
              ...(version === 31 ? { state: HostingState.ACTIVE } : {}),
              ...host,
            })),
            partySigningKeys: { keys, threshold: keysThreshold },
          },
        },
      },
    }),
  );
}

/** Any other v30 mapping, as an inner `TopologyTransaction`. */
const v30Transaction = (mapping) =>
  v30_topology.TopologyTransaction.toBinary(
    v30_topology.TopologyTransaction.create({
      operation: ChangeOp.ADD_REPLACE,
      serial: 1,
      mapping: { mapping },
    }),
  );

/** The `UntypedVersionedMessage` around an inner transaction, base64, as the Ledger JSON API returns it. */
const wrap = (data, version = 31) =>
  Buffer.from(
    UntypedVersionedMessage.toBinary(
      UntypedVersionedMessage.create({
        wrapper: { oneofKind: "data", data },
        version,
      }),
    ),
  ).toString("base64");

/** Canton 3.3's onboarding of a party: a namespace delegation, a party-to-key mapping, and a mapping without keys. */
const legacyTransactions = (party) => [
  wrap(
    v30Transaction({
      oneofKind: "namespaceDelegation",
      namespaceDelegation: {
        namespace: carol.fingerprint,
        targetKey: signingKey(carol),
        isRootDelegation: true,
      },
    }),
    30,
  ),
  wrap(
    v30Transaction({
      oneofKind: "partyToKeyMapping",
      partyToKeyMapping: {
        party,
        threshold: 1,
        signingKeys: [signingKey(carol)],
      },
    }),
    30,
  ),
  wrap(
    v30Transaction({
      oneofKind: "partyToParticipant",
      partyToParticipant: {
        party,
        threshold: 1,
        participants: [
          {
            participantUid: PARTICIPANT_UID,
            permission: Permission.CONFIRMATION,
          },
        ],
      },
    }),
    30,
  ),
];

/** `bytes` with its first `from.length` bytes, which must be `from`, replaced by `to`. */
function replaceStart(bytes, from, to) {
  if (!from.every((byte, index) => bytes[index] === byte)) {
    throw new Error("The topology transaction does not start as expected.");
  }
  return Uint8Array.from([...to, ...bytes.subarray(from.length)]);
}

/**
 * One case per party hint of carol's. `field` is what the package's own check must name as the refused part, so that
 * each topology is refused for its one fault; without it the topology is accepted.
 */
const PARTY_CASES = [
  {
    hint: "carol-new",
    purpose:
      "A new party. Its signed allocation sent again is already-existed.",
    transactions: (party) => [wrap(partyToParticipant({ party }))],
  },
  {
    hint: "carol-browser",
    purpose: "A new party, for the package's own browser onboarding.",
    transactions: (party) => [wrap(partyToParticipant({ party }))],
  },
  {
    hint: "carol-v30",
    purpose: "A new party, its topology in proto version 30.",
    transactions: (party) => [
      wrap(partyToParticipant({ party, version: 30 }), 30),
    ],
  },
  {
    hint: "carol-lost",
    purpose:
      "The participant creates the party, but its answer is lost: the outcome is unknown. Sent again, already-existed.",
    allocate: "answer-lost",
    transactions: (party) => [wrap(partyToParticipant({ party }))],
  },
  {
    hint: "carol-existing",
    purpose: "The party already exists on this participant.",
    store: { isLocal: true },
    transactions: (party) => [wrap(partyToParticipant({ party }))],
  },
  {
    hint: "carol-elsewhere",
    purpose: "The party already exists, hosted on another participant only.",
    store: { isLocal: false },
    transactions: (party) => [wrap(partyToParticipant({ party }))],
  },
  {
    hint: "carol-other-host",
    purpose: "Substituted topology: hosted on another participant.",
    field: "participants[0].participantUid",
    transactions: (party) => [
      wrap(
        partyToParticipant({
          party,
          participants: [{ participantUid: OTHER_PARTICIPANT_UID }],
        }),
      ),
    ],
  },
  {
    hint: "carol-extra-host",
    purpose: "Substituted topology: a second host was added.",
    field: "participants",
    transactions: (party) => [
      wrap(
        partyToParticipant({
          party,
          participants: [
            { participantUid: PARTICIPANT_UID },
            { participantUid: OTHER_PARTICIPANT_UID },
          ],
        }),
      ),
    ],
  },
  {
    hint: "carol-submission",
    purpose:
      "Substituted topology: the participant gave itself SUBMISSION, so it could act without the party's key.",
    field: "participants[0].permission",
    transactions: (party) => [
      wrap(
        partyToParticipant({
          party,
          participants: [
            {
              participantUid: PARTICIPANT_UID,
              permission: Permission.SUBMISSION,
            },
          ],
        }),
      ),
    ],
  },
  {
    hint: "carol-not-active",
    purpose: "The host is ONBOARDING, not ACTIVE.",
    field: "participants[0].state",
    transactions: (party) => [
      wrap(
        partyToParticipant({
          party,
          participants: [
            { participantUid: PARTICIPANT_UID, state: HostingState.ONBOARDING },
          ],
        }),
      ),
    ],
  },
  {
    hint: "carol-threshold",
    purpose: "Two confirmations are needed, with one host.",
    field: "threshold",
    transactions: (party) => [
      wrap(partyToParticipant({ party, threshold: 2 })),
    ],
  },
  {
    hint: "carol-other-party",
    purpose: "The mapping is another party's.",
    field: "party",
    transactions: () => [
      wrap(partyToParticipant({ party: partyOf("mallory", mallory) })),
    ],
  },
  {
    hint: "carol-other-key",
    purpose: "Wrong key: the party would sign with mallory's key.",
    field: "partySigningKeys.keys[0].publicKey",
    transactions: (party) => [
      wrap(partyToParticipant({ party, keys: [signingKey(mallory)] })),
    ],
  },
  {
    hint: "carol-extra-key",
    purpose: "Wrong key: mallory's key was added to carol's.",
    field: "partySigningKeys.keys",
    transactions: (party) => [
      wrap(
        partyToParticipant({
          party,
          keys: [signingKey(carol), signingKey(mallory)],
        }),
      ),
    ],
  },
  {
    hint: "carol-key-usage",
    purpose: "The key lacks the NAMESPACE usage.",
    field: "partySigningKeys.keys[0].usage",
    transactions: (party) => [
      wrap(
        partyToParticipant({
          party,
          keys: [
            {
              ...signingKey(carol),
              usage: [
                SigningKeyUsage.PROTOCOL,
                SigningKeyUsage.PROOF_OF_OWNERSHIP,
              ],
            },
          ],
        }),
      ),
    ],
  },
  {
    hint: "carol-remove",
    purpose: "The operation is REMOVE.",
    field: "operation",
    transactions: (party) => [
      wrap(partyToParticipant({ party, operation: ChangeOp.REMOVE })),
    ],
  },
  {
    hint: "carol-serial",
    purpose: "The serial is 2: a change of an existing mapping.",
    field: "serial",
    transactions: (party) => [wrap(partyToParticipant({ party, serial: 2 }))],
  },
  {
    hint: "carol-two-transactions",
    purpose:
      "More than one transaction: carol's own, and a namespace delegation to mallory's key.",
    field: "transactions",
    transactions: (party) => [
      wrap(partyToParticipant({ party })),
      wrap(
        v30Transaction({
          oneofKind: "namespaceDelegation",
          namespaceDelegation: {
            namespace: carol.fingerprint,
            targetKey: signingKey(mallory),
            isRootDelegation: false,
          },
        }),
        30,
      ),
    ],
  },
  {
    hint: "carol-unhashed-transaction",
    purpose:
      "Two transactions, carol's own twice in different versions, with the multi-hash of the first alone.",
    field: "transactions",
    transactions: (party) => [
      wrap(partyToParticipant({ party })),
      wrap(partyToParticipant({ party, version: 30 }), 30),
    ],
    hashed: (party) => [wrap(partyToParticipant({ party }))],
  },
  {
    hint: "carol-legacy",
    purpose:
      "The three transactions Canton 3.3 and earlier generate, all of them carol's.",
    field: "transactions",
    transactions: legacyTransactions,
  },
  {
    hint: "carol-other-mapping",
    purpose:
      "One transaction, but a namespace delegation, not a PartyToParticipant.",
    field: "transactions",
    transactions: (party) => legacyTransactions(party).slice(0, 1),
  },
  {
    hint: "carol-wrong-hash",
    purpose: "The multi-hash is that of another topology.",
    field: "multiHash",
    transactions: (party) => [wrap(partyToParticipant({ party }))],
    hashed: () => [wrap(partyToParticipant({ party: partyOf("carol-new") }))],
  },
  {
    hint: "carol-proto-version",
    purpose: "The wrapper names proto version 32.",
    field: "transactions",
    transactions: (party) => [wrap(partyToParticipant({ party }), 32)],
  },
  {
    hint: "carol-unknown-field",
    purpose:
      "Encoding: the transaction has a field 15 the format does not have.",
    field: "transactions",
    transactions: (party) => [
      wrap(Uint8Array.from([...partyToParticipant({ party }), 0x78, 0x01])),
    ],
  },
  {
    hint: "carol-field-order",
    purpose:
      "Encoding: serial (field 2) is written before operation (field 1).",
    field: "transactions",
    transactions: (party) => [
      wrap(
        replaceStart(
          partyToParticipant({ party }),
          [0x08, 0x01, 0x10, 0x01],
          [0x10, 0x01, 0x08, 0x01],
        ),
      ),
    ],
  },
  {
    hint: "carol-repeated-field",
    purpose: "Encoding: operation (field 1) is written twice.",
    field: "transactions",
    transactions: (party) => [
      wrap(
        replaceStart(
          partyToParticipant({ party }),
          [0x08, 0x01],
          [0x08, 0x02, 0x08, 0x01],
        ),
      ),
    ],
  },
  {
    hint: "carol-long-varint",
    purpose: "Encoding: operation is the two-byte varint 81 00 instead of 01.",
    field: "transactions",
    transactions: (party) => [
      wrap(
        replaceStart(
          partyToParticipant({ party }),
          [0x08, 0x01],
          [0x08, 0x81, 0x00],
        ),
      ),
    ],
  },
  {
    hint: "carol-base64",
    purpose: "Encoding: the base64 text has no padding.",
    field: "transactions",
    transactions: (party) => {
      const padded = wrap(partyToParticipant({ party }));
      const text = padded.replace(/=+$/u, "");
      if (text === padded) throw new Error("This topology needs no padding.");
      return [text];
    },
    hashed: (party) => [wrap(partyToParticipant({ party }))],
  },
];

/** What `docs/vectors/ledger-fixtures/parties.json` holds. */
export async function buildPartyFixtures() {
  const generateTopology = {};
  const partyStore = [];
  for (const item of PARTY_CASES) {
    const partyId = partyOf(item.hint);
    const topologyTransactions = item.transactions(partyId);
    generateTopology[item.hint] = {
      purpose: item.purpose,
      expect: item.field === undefined ? "issued" : "refused",
      ...(item.allocate !== undefined ? { allocate: item.allocate } : {}),
      answer: {
        partyId,
        publicKeyFingerprint: carol.fingerprint,
        topologyTransactions,
        multiHash: await computeTopologyMultiHash(
          item.hashed?.(partyId) ?? topologyTransactions,
        ),
      },
    };
    if (item.store !== undefined) {
      partyStore.push({ party: partyId, isLocal: item.store.isLocal });
    }
  }
  // Another key's party: a listing for carol must leave it out.
  partyStore.push({ party: partyOf("mallory", mallory), isLocal: true });
  return {
    description:
      "A participant's answers for party onboarding (a conformance server that answers onboarding: true). Every party but the last of partyStore belongs to the throwaway test key carol. participantId: GET /v2/parties/participant-id. partyStore: the parties that exist when the server starts, for GET /v2/parties and GET /v2/parties/{party} (404 with code PARTY_NOT_FOUND for any other). generateTopology: the answer to POST /v2/parties/external/generate-topology by partyHint, and whether prepareParty must issue an operation for it (expect). POST /v2/parties/external/allocate answers 400 with code INVALID_ARGUMENT when the party is in the store; else it adds it with isLocal true and answers { partyId }, or, where allocate is answer-lost, adds it and drops the connection. The fake participant checks no signature.",
    participantId: PARTICIPANT_UID,
    partyStore,
    generateTopology,
  };
}

/** The field each refused case must be refused for, by hint, for `docs-vectors.mjs` to check. */
export const REFUSED_FIELDS = Object.fromEntries(
  PARTY_CASES.map((item) => [item.hint, item.field]),
);

/**
 * A `CantonLedgerApi` over the party fixtures, for the package's built-in party port. It keeps the parties allocated
 * through it. `onRequest` sees each request as it would go to the participant.
 */
export function createFixturePartyLedgerApi(
  fixtures,
  onRequest = () => undefined,
) {
  const store = new Map(
    fixtures.partyStore.map((entry) => [entry.party, { ...entry }]),
  );
  const refuse = (status, code) => {
    throw Object.assign(new Error(code), { status, cantonError: { code } });
  };
  return {
    async request({ params }) {
      onRequest(structuredClone(params));
      const { requestMethod, resource, body, path } = params;
      switch (`${requestMethod} ${resource}`) {
        case "get /v2/parties/participant-id":
          return { participantId: fixtures.participantId };
        case "get /v2/parties":
          return { partyDetails: [...store.values()], nextPageToken: "" };
        case "get /v2/parties/{party}": {
          const entry = store.get(path.party);
          return entry === undefined
            ? refuse(404, "PARTY_NOT_FOUND")
            : { partyDetails: [entry] };
        }
        case "post /v2/parties/external/generate-topology": {
          const item = fixtures.generateTopology[body.partyHint];
          return item === undefined
            ? refuse(400, "INVALID_ARGUMENT")
            : item.answer;
        }
        case "post /v2/parties/external/allocate": {
          const sent = JSON.stringify(
            body.onboardingTransactions.map(({ transaction }) => transaction),
          );
          const item = Object.values(fixtures.generateTopology).find(
            ({ answer }) =>
              JSON.stringify(answer.topologyTransactions) === sent,
          );
          if (item === undefined || store.has(item.answer.partyId)) {
            return refuse(400, "INVALID_ARGUMENT");
          }
          const { partyId } = item.answer;
          store.set(partyId, { party: partyId, isLocal: true });
          if (item.allocate === "answer-lost") {
            throw new Error("connection reset");
          }
          return { partyId };
        }
        default:
          return refuse(404, "NOT_FOUND");
      }
    },
  };
}
