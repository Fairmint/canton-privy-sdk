#!/usr/bin/env node
/**
 * Generates `docs/vectors/*.json` and the generated tables of `docs/errors.md` and `docs/wire-spec.md` from real
 * computation: the built package's server (`dist/server.js`) answering real requests over the fixture ledger,
 * `@canton-network/core-tx-hashing` for prepared-transaction hashes, and `node:crypto` as an independent check of every
 * HMAC, stable ID and fingerprint the package computes.
 *
 *   npm run docs:vectors          # build, then write
 *   npm run docs:vectors:check    # build, then fail on any difference from the files on disk
 */
import { createHash, createHmac } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  UntypedVersionedMessage,
  v30_topology,
  v31_topology,
} from "@canton-network/core-ledger-proto";
import {
  computeSha256CantonHash,
  computeTopologyMultiHash,
} from "@canton-network/core-tx-hashing";
import {
  computeTopologyMultiHash as packageMultiHash,
  decodePartyToParticipantTransaction,
} from "@fairmint/canton-protocol/topology";
import * as prettier from "prettier";

import {
  AUDIENCE,
  BEARER,
  EPOCH,
  EPOCH_MS,
  KEYS,
  NETWORK_ID,
  SECRET,
  SYNCHRONIZER_ID,
  TTL_MS,
  buildLedgerFixtures,
  describePreparedTransaction,
} from "./conformance-fixtures.mjs";
import {
  PARTICIPANT_UID,
  REFUSED_FIELDS,
  buildPartyFixtures,
} from "./conformance-party-fixtures.mjs";
import { createConformanceRpc } from "./conformance-ts-server.mjs";
import { ERROR_MEANINGS } from "./docs-error-meanings.mjs";

const ROOT = new URL("../", import.meta.url);
const dist = (path) => import(new URL(`dist/${path}`, ROOT).href);
const {
  CANTON_PRIVY_ERROR_CODES,
  CantonPrivyError,
  CantonProviderError,
  CIP103_ERROR_CODES,
  deriveCantonPrivyStableId,
} = await dist("index.js");
const { cantonPrivyRpcHttpStatus } = await dist("server.js");
const { toCantonPrivyError } = await dist("core/rpc-errors.js");
const { checkPartyTopology } = await dist("server/party-topology.js");
const { CAPTURED_PREPARED_TRANSACTIONS } = await import(
  new URL("test/vectors/prepared-transactions.ts", ROOT).href
);

const { GENERATED_TOPOLOGY, LEGACY_THREE_TRANSACTION_TOPOLOGY } = await import(
  new URL("test/vectors/topology.ts", ROOT).href
);

const mode = process.argv[2] ?? "write";
if (mode !== "write" && mode !== "check") {
  console.error("Usage: node scripts/docs-vectors.mjs [write|check]");
  process.exit(2);
}

function assertSame(label, actual, expected) {
  if (canonical(actual) !== canonical(expected)) {
    throw new Error(
      `${label}: ${JSON.stringify(actual)} !== ${JSON.stringify(expected)}`,
    );
  }
}

/** JSON with object keys sorted, for comparing values whose key order does not matter. */
function canonical(value) {
  return JSON.stringify(value, (_key, item) =>
    item !== null && typeof item === "object" && !Array.isArray(item)
      ? Object.fromEntries(
          Object.entries(item).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
        )
      : item,
  );
}

const base64Url = (bytes) =>
  Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");

/**
 * The stable ID, computed independently of the package: the prefix (trimmed, each run of characters outside
 * `[A-Za-z0-9_-]` replaced by `_`, cut to 20 characters), `_`, and base64url(sha256(u32be(len) || utf8, ...)).
 */
function stableId(rawPrefix, parts) {
  const prefix = rawPrefix
    .trim()
    .replace(/[^A-Za-z0-9_-]+/gu, "_")
    .slice(0, 20);
  const hash = createHash("sha256");
  for (const part of parts) {
    const bytes = Buffer.from(part, "utf8");
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length, 0);
    hash.update(length).update(bytes);
  }
  return `${prefix}_${base64Url(hash.digest())}`;
}

const outputs = new Map();
const json = (path, value) =>
  outputs.set(path, {
    parser: "json",
    text: `${JSON.stringify(value, null, 2)}\n`,
  });

const keys = Object.fromEntries(
  Object.entries(KEYS).map(([name, key]) => [
    name,
    {
      seedHex: key.seedHex,
      rawPublicKeyHex: key.rawPublicKeyHex,
      publicKeyDer: key.publicKeyDer,
      fingerprint: key.fingerprint,
      partyId: key.partyId,
    },
  ]),
);
json("docs/vectors/conformance.json", {
  description:
    "The configuration every canton-privy-rpc v1 conformance server uses, and the test keys (public seeds: test only). Start the server with its clock at `epoch`; the fixture transactions were prepared then.",
  epoch: EPOCH,
  audience: AUDIENCE,
  networkId: NETWORK_ID,
  secretUtf8: SECRET,
  ttlMs: TTL_MS,
  synchronizerId: SYNCHRONIZER_ID,
  authorization: `Bearer ${BEARER}`,
  keys,
});

const { fixtures, transactions } = await buildLedgerFixtures();
json("docs/vectors/ledger-fixtures/conformance.json", fixtures);
const captured = [];
for (const vector of CAPTURED_PREPARED_TRANSACTIONS) {
  const described = await describePreparedTransaction(
    vector.preparedTransaction,
    vector.scheme,
  );
  assertSame(`hash of ${vector.id}`, described.hashHex, vector.expected.hash);
  captured.push({
    id: vector.id,
    source: `Digital Asset wallet tx-hashing vectors (Apache-2.0), Canton ${vector.source.canton}, protocol version ${String(vector.source.protocolVersion)}; hash as the participant returned it`,
    ...described,
  });
}
json("docs/vectors/prepared-transactions.json", {
  description:
    "Prepared transactions (the Ledger JSON API's base64 preparedTransaction) with the Canton hash recomputed by @canton-network/core-tx-hashing and the metadata a backend binds. A backend recomputes hashHex from the bytes with its language's Canton hashing library; a conformance stub may look it up here.",
  transactions: [...captured, ...transactions],
});

const partyFixtures = await buildPartyFixtures();
json("docs/vectors/ledger-fixtures/parties.json", partyFixtures);
for (const [hint, item] of Object.entries(partyFixtures.generateTopology)) {
  // Each refused topology is refused for its one fault, and each other one is accepted.
  const checked = checkPartyTopology(
    item.answer.topologyTransactions,
    Buffer.from(item.answer.multiHash, "base64").toString("hex"),
    {
      partyId: item.answer.partyId,
      publicKeyDer: KEYS.carol.publicKeyDer,
      hosting: {
        participants: [
          { participantUid: PARTICIPANT_UID, permission: "CONFIRMATION" },
        ],
        threshold: 1,
      },
    },
  );
  assertSame(
    `refused field of ${hint}`,
    checked.ok ? "none" : (checked.cause.field ?? "transactions"),
    REFUSED_FIELDS[hint] ?? "none",
  );
}
json("docs/vectors/topology.json", await topologyVectors());

/** Topologies with their fields and hashes, read by DA's own protobuf and hashing code, and encodings to refuse. */
async function topologyVectors() {
  const source =
    "Digital Asset wallet tx-visualizer vectors (Apache-2.0), Canton 3.7.2";
  const hex = (base64) => Buffer.from(base64, "base64").toString("hex");
  const transactionHash = async (base64) =>
    Buffer.from(
      await computeSha256CantonHash(11, Buffer.from(base64, "base64")),
    ).toString("hex");
  const multiHash = async (transactions) => {
    const value = hex(await computeTopologyMultiHash(transactions));
    assertSame("multi-hash", packageMultiHash(transactions), value);
    return value;
  };
  const cases = [
    ...Object.entries(GENERATED_TOPOLOGY).map(([version, topology]) => ({
      id: `digital-asset-${version}`,
      source: `${source}, a generate-topology answer; multi-hash as the participant returned it`,
      transactions: topology.topologyTransactions,
      expected: topology.multiHash,
    })),
    ...["carol-new", "carol-v30"].map((hint) => ({
      id: hint,
      source: "ledger-fixtures/parties.json",
      transactions:
        partyFixtures.generateTopology[hint].answer.topologyTransactions,
      expected: partyFixtures.generateTopology[hint].answer.multiHash,
    })),
  ];
  const decoded = [];
  for (const { id, source: from, transactions, expected } of cases) {
    const [transaction] = transactions;
    const multiHashHex = await multiHash(transactions);
    assertSame(`multi-hash of ${id}`, multiHashHex, hex(expected));
    // Fails on an encoding the backend refuses.
    decodePartyToParticipantTransaction(transaction);
    decoded.push({
      id,
      source: from,
      transactionBase64: transaction,
      fields: topologyFields(transaction),
      transactionHashHex: await transactionHash(transaction),
      multiHashHex,
    });
  }
  const legacy = LEGACY_THREE_TRANSACTION_TOPOLOGY.topologyTransactions;
  assertSame(
    "multi-hash of the legacy topology",
    await multiHash(legacy),
    hex(LEGACY_THREE_TRANSACTION_TOPOLOGY.multiHash),
  );
  return {
    description:
      "Topology transactions of a new external party (docs/wire-spec.md, 'Party topology checks'). decoded: the fields of one transaction, enums as numbers, its hash (purpose 11) and the multi-hash of it alone (purpose 55). multiHashes: the multi-hash of several, in any order and with a repeat; prepareParty refuses these lists. refusedEncodings: a protobuf library may read some of them, and a backend refuses them all; each is the transaction of carol-new with the one change named. Fields and hashes are computed with Digital Asset's protobuf and hashing code.",
    decoded,
    multiHashes: [
      {
        id: "digital-asset-legacy",
        source: `Digital Asset wallet tx-visualizer vectors (Apache-2.0); the three transactions of an earlier Canton; multi-hash as the participant returned it`,
        transactionsBase64: legacy,
        multiHashHex: await multiHash(legacy),
      },
      {
        id: "digital-asset-legacy-reordered-and-repeated",
        source: "The same three, reversed, the first one twice",
        transactionsBase64: [...legacy].reverse().concat(legacy[0]),
        multiHashHex: await multiHash([...legacy].reverse().concat(legacy[0])),
      },
    ],
    refusedEncodings: refusedEncodings(),
  };
}

/** A transaction's fields as DA's generated protobuf code reads them. */
function topologyFields(base64) {
  const wrapper = UntypedVersionedMessage.fromBinary(
    Buffer.from(base64, "base64"),
  );
  const { TopologyTransaction } =
    wrapper.version === 31 ? v31_topology : v30_topology;
  const transaction = TopologyTransaction.fromBinary(wrapper.wrapper.data);
  const mapping = transaction.mapping.mapping.partyToParticipant;
  return {
    version: wrapper.version,
    operation: transaction.operation,
    serial: transaction.serial,
    party: mapping.party,
    threshold: mapping.threshold,
    participants: mapping.participants.map((host) => ({
      participantUid: host.participantUid,
      permission: host.permission,
      ...(wrapper.version === 31 ? { state: host.state } : {}),
    })),
    partySigningKeys: {
      keys: mapping.partySigningKeys.keys.map((key) => ({
        format: key.format,
        publicKeyBase64: Buffer.from(key.publicKey).toString("base64"),
        usage: [...key.usage],
        keySpec: key.keySpec,
      })),
      threshold: mapping.partySigningKeys.threshold,
    },
  };
}

function varint(value) {
  const bytes = [];
  for (let rest = value; ; rest = Math.floor(rest / 128)) {
    bytes.push(rest < 128 ? rest : (rest % 128) + 128);
    if (rest < 128) return Buffer.from(bytes);
  }
}
/** One protobuf field: a number as a varint, a string or bytes with its length. */
function field(number, value) {
  if (typeof value === "number") {
    return Buffer.concat([varint(number * 8), varint(value)]);
  }
  const content = Buffer.from(value);
  return Buffer.concat([
    varint(number * 8 + 2),
    varint(content.length),
    content,
  ]);
}

/** The transaction of `carol-new`, by hand, with each non-canonical encoding a backend must refuse. */
function refusedEncodings() {
  const party = `carol-new::${KEYS.carol.fingerprint}`;
  const parts = {
    version: 31,
    party: field(1, party),
    hostUid: field(1, PARTICIPANT_UID),
    hostExtra: Buffer.alloc(0),
    usage: field(5, [1, 5, 4]),
    keyExtra: Buffer.alloc(0),
    operation: field(1, 1),
    serial: field(2, 1),
    mapping: 9,
    end: Buffer.alloc(0),
  };
  const encode = (changes) => {
    const p = { ...parts, ...changes };
    const v31 = p.version !== 30;
    const host = Buffer.concat([
      p.hostUid,
      field(2, 2),
      v31 ? field(3, 4) : Buffer.alloc(0),
      p.hostExtra,
    ]);
    const key = Buffer.concat([
      field(2, 4),
      field(3, Buffer.from(KEYS.carol.publicKeyDer, "base64")),
      p.keyExtra,
      p.usage,
      field(6, 1),
    ]);
    const keys = Buffer.concat([field(1, key), field(2, 1)]);
    const mapping = Buffer.concat([
      p.party,
      field(2, 1),
      field(3, host),
      field(v31 ? 4 : 6, keys),
    ]);
    const transaction = Buffer.concat([
      p.operation,
      p.serial,
      field(3, field(p.mapping, mapping)),
      p.end,
    ]);
    return Buffer.concat([field(1, transaction), field(2, p.version)]).toString(
      "base64",
    );
  };
  const genuine =
    partyFixtures.generateTopology["carol-new"].answer.topologyTransactions[0];
  assertSame("the hand-made encoding of carol-new", encode({}), genuine);
  const refused = [
    ["version-32", "Version 32.", encode({ version: 32 })],
    [
      "unknown-field",
      "Field 15 in the TopologyTransaction.",
      encode({ end: field(15, 1) }),
    ],
    [
      "deprecated-key-scheme",
      "The deprecated scheme (4) in the SigningPublicKey.",
      encode({ keyExtra: field(4, 1) }),
    ],
    [
      "version-30-onboarding-host",
      "Version 30, with onboarding (3) in the HostingParticipant.",
      encode({ version: 30, hostExtra: field(3, "") }),
    ],
    [
      "other-mapping",
      "The mapping's field is 1, not 9.",
      encode({ mapping: 1 }),
    ],
    [
      "wire-type",
      "The tag of serial (2) with wire type 5, not 0.",
      encode({ serial: Buffer.from([0x15, 0x01]) }),
    ],
    [
      "field-order",
      "serial (2) before operation (1).",
      encode({ operation: parts.serial, serial: parts.operation }),
    ],
    [
      "repeated-field",
      "operation (1) twice.",
      encode({
        operation: Buffer.concat([parts.operation, parts.operation]),
      }),
    ],
    [
      "encoded-default",
      "serial (2) written as 0.",
      encode({ serial: field(2, 0) }),
    ],
    [
      "encoded-empty-string",
      "participant_uid (1) written empty.",
      encode({ hostUid: field(1, "") }),
    ],
    [
      "long-varint-value",
      "operation as 81 00.",
      encode({ operation: Buffer.from([0x08, 0x81, 0x00]) }),
    ],
    [
      "long-varint-tag",
      "The tag of operation as 88 00.",
      encode({ operation: Buffer.from([0x88, 0x00, 0x01]) }),
    ],
    [
      "varint-out-of-range",
      "serial 2,147,483,648.",
      encode({ serial: field(2, 2 ** 31) }),
    ],
    [
      "packed-usage-long-varint",
      "The first usage as 81 00.",
      encode({ usage: field(5, [0x81, 0x00, 5, 4]) }),
    ],
    [
      "not-ascii",
      "A byte order mark (ef bb bf) before the party.",
      encode({ party: field(1, `\uFEFF${party}`) }),
    ],
    [
      "truncated",
      "The last byte is missing.",
      Buffer.from(genuine, "base64").subarray(0, -1).toString("base64"),
    ],
    [
      "trailing-byte",
      "A byte 00 after the wrapper.",
      Buffer.concat([Buffer.from(genuine, "base64"), Buffer.alloc(1)]).toString(
        "base64",
      ),
    ],
    [
      "base64-without-padding",
      "The base64 text without its padding.",
      genuine.replace(/=+$/u, ""),
    ],
    [
      "base64-unused-bits",
      "The base64 text ends in 9=, not 8=: the same bytes, with an unused bit set.",
      genuine.replace(/8=$/u, "9="),
    ],
    [
      "base64-line-break",
      "A line break after the base64 text.",
      `${genuine}\n`,
    ],
  ];
  return refused.map(([name, note, transactionBase64]) => {
    let error;
    try {
      decodePartyToParticipantTransaction(transactionBase64);
    } catch (caught) {
      error = caught;
    }
    if (error === undefined) throw new Error(`${name} is not refused.`);
    return { name, note, transactionBase64 };
  });
}

let clock = EPOCH_MS + 1_000;
const rpc = await createConformanceRpc({ fixtures, now: () => clock });
const URL_PATH = "https://app.example/api/canton";
const AUTH = { authorization: `Bearer ${BEARER}` };
const JSON_TYPE = { "content-type": "application/json" };

async function exchange(
  name,
  { method = "POST", headers = { ...AUTH, ...JSON_TYPE }, body, note } = {},
  server = rpc,
) {
  const raw =
    body === undefined || typeof body === "string"
      ? body
      : JSON.stringify(body);
  const response = await server.handle(
    new Request(URL_PATH, {
      method,
      headers,
      ...(raw === undefined ? {} : { body: raw }),
    }),
  );
  const answer = await response.json();
  return {
    name,
    ...(note !== undefined ? { note } : {}),
    request: { method, headers, ...(body === undefined ? {} : { body }) },
    response: {
      status: response.status,
      ...(response.headers.get("allow")
        ? { headers: { allow: response.headers.get("allow") } }
        : {}),
      body: answer,
    },
  };
}

const account = (key) => ({
  partyId: key.partyId,
  publicKeyDer: key.publicKeyDer,
});
const envelope = (op, key, params) => ({
  protocol: "canton-privy-rpc",
  version: 1,
  op,
  account: account(key),
  params,
});
const command = (note) => ({
  CreateCommand: {
    templateId: "#conformance:Conformance:Note",
    createArguments: { owner: KEYS.alice.partyId, note },
  },
});
const prepareBody = (commandId, key = KEYS.alice) =>
  envelope("prepare", key, { commandId, commands: [command(commandId)] });
/** A submission of `prepared`: signed by `key`, over its payload unless `payloadHex` says otherwise. */
const signedSubmission = (
  prepared,
  key = KEYS.alice,
  payloadHex = prepared.payloadHex,
) => ({
  operationId: prepared.operationId,
  requestId: prepared.requestId,
  bindingToken: prepared.bindingToken,
  publicKeyDer: key.publicKeyDer,
  signatureBase64: Buffer.from(
    key.sign(Buffer.from(payloadHex, "hex")),
  ).toString("base64"),
});

const envelopes = [];
const step = async (name, options) => {
  const result = await exchange(name, options);
  envelopes.push(result);
  clock += 1_000;
  return result;
};

await step("config", {
  method: "GET",
  headers: AUTH,
  note: "GET answers the configuration a browser needs.",
});
await step("config-unauthenticated", { method: "GET", headers: {} });
const prepared1 = (
  await step("prepare", { body: prepareBody("conformance-ok-1") })
).response.body.result;
const submission1 = signedSubmission(prepared1);
await step("execute", { body: envelope("execute", KEYS.alice, submission1) });
await step("execute-replayed", {
  body: envelope("execute", KEYS.alice, submission1),
  note: "The same signed submission again: claimed once, so -32002 (the first may have executed).",
});
const prepared1b = (
  await step("prepare-same-command-id", {
    body: prepareBody("conformance-ok-1"),
    note: "The same commandId (idempotency key) prepares the same payload: the same operationId, a new binding token.",
  })
).response.body.result;
assertSame(
  "operationId of a repeated prepare",
  prepared1b.operationId,
  prepared1.operationId,
);
await step("execute-same-operation", {
  body: envelope("execute", KEYS.alice, signedSubmission(prepared1b)),
  note: "Another token for an operation already executed: -32002.",
});
await step("ledgerApi-ledger-end", {
  body: envelope("ledgerApi", KEYS.alice, {
    requestMethod: "get",
    resource: "/v2/state/ledger-end",
  }),
});
await step("ledgerApi-not-offered", {
  body: envelope("ledgerApi", KEYS.alice, {
    requestMethod: "post",
    resource: "/v2/commands/submit-and-wait",
  }),
});
for (const [op, params] of [
  ["findParty", { partyHint: "alice" }],
  ["listParties", { hints: ["alice"] }],
  ["prepareParty", { requestId: "onboard-alice", partyHint: "alice" }],
]) {
  await step(`${op}-not-offered`, {
    body: envelope(op, KEYS.alice, params),
    note: "This server has no party port (onboarding: false): every party op is -32601.",
  });
}
await step("organizationAction-over-http", {
  body: envelope("organizationAction", KEYS.alice, {}),
  note: "organizationAction is in-process only: over HTTP it is an unknown operation.",
});
await step("version-2", {
  body: { ...prepareBody("conformance-ok-2"), version: 2 },
});
await step("other-protocol", {
  body: { ...prepareBody("conformance-ok-2"), protocol: "canton-privy" },
});
await step("unknown-envelope-field", {
  body: { ...prepareBody("conformance-ok-2"), id: 1 },
});
await step("unknown-op", {
  body: { ...prepareBody("conformance-ok-2"), op: "submit" },
});
await step("unknown-params-field", {
  body: envelope("prepare", KEYS.alice, {
    commandId: "conformance-ok-2",
    commands: [command("x")],
    actAs: [KEYS.alice.partyId],
  }),
});
await step("command-id-too-long", { body: prepareBody("c".repeat(256)) });
await step("not-json", { body: "{" });
await step("not-application-json", {
  headers: { ...AUTH, "content-type": "text/plain" },
  body: "{}",
});
await step("method-not-allowed", { method: "PUT", body: "{}" });
await step("unauthenticated", {
  headers: JSON_TYPE,
  body: prepareBody("conformance-ok-2"),
});
await step("party-fingerprint-mismatch", {
  body: {
    ...prepareBody("conformance-ok-2"),
    account: {
      partyId: KEYS.alice.partyId,
      publicKeyDer: KEYS.bob.publicKeyDer,
    },
  },
  note: "The account's party namespace is not its key's fingerprint.",
});
await step("payload-substitution", {
  body: prepareBody("conformance-substitution"),
  note: "The participant's hash is not the hash of the transaction it returned: refused before anything is signed.",
});
await step("transaction-of-another-party", {
  body: prepareBody("conformance-wrong-party"),
});
await step("preparation-time-too-old", {
  body: prepareBody("conformance-stale"),
});
await step("preparation-time-too-new", {
  body: prepareBody("conformance-future"),
});
const rejected = (
  await step("prepare-rejected", { body: prepareBody("conformance-rejected") })
).response.body.result;
await step("execute-ledger-rejected", {
  body: envelope("execute", KEYS.alice, signedSubmission(rejected)),
});
const lost = (
  await step("prepare-unknown", { body: prepareBody("conformance-unknown") })
).response.body.result;
await step("execute-outcome-unknown", {
  body: envelope("execute", KEYS.alice, signedSubmission(lost)),
});
const expiring = (
  await step("prepare-to-expire", { body: prepareBody("conformance-ok-3") })
).response.body.result;
clock = Date.parse(expiring.expiresAt);
await step("execute-expired", {
  body: envelope("execute", KEYS.alice, signedSubmission(expiring)),
  note: "Executed at its expiresAt: -32002, never not-submitted (the operation may have executed earlier).",
});

clock = EPOCH_MS + 120_000;
const tamperTarget = (
  await exchange("prepare", { body: prepareBody("conformance-ok-2") })
).response.body.result;
const [prefix, bodyPart, macPart] = tamperTarget.bindingToken.split(".");
const signingInput = `${prefix}.${bodyPart}`;
assertSame(
  "binding token MAC",
  macPart,
  base64Url(
    createHmac("sha256", Buffer.from(SECRET, "utf8"))
      .update(signingInput, "utf8")
      .digest(),
  ),
);
const decoded = JSON.parse(Buffer.from(bodyPart, "base64url").toString("utf8"));
const { bindingToken: _token, ...unsigned } = tamperTarget;
assertSame("binding token operation", decoded.operation, unsigned);
assertSame(
  "operationId derivation",
  tamperTarget.operationId,
  stableId("op", [
    AUDIENCE,
    tamperTarget.purpose,
    tamperTarget.partyId,
    tamperTarget.payloadHex,
  ]),
);
const remac = (body, secret = SECRET) =>
  `cpb1.${body}.${base64Url(createHmac("sha256", Buffer.from(secret, "utf8")).update(`cpb1.${body}`, "utf8").digest())}`;
const alteredBody = base64Url(
  Buffer.from(
    JSON.stringify({
      ...decoded,
      operation: {
        ...decoded.operation,
        expiresAt: new Date(EPOCH_MS + 3_600_000).toISOString(),
      },
    }),
    "utf8",
  ),
);
const flipped = `${macPart.startsWith("A") ? "B" : "A"}${macPart.slice(1)}`;
const tamperCases = [
  {
    name: "mac-altered",
    note: "The MAC's last character changed.",
    submission: {
      ...signedSubmission(tamperTarget),
      bindingToken: `${signingInput}.${flipped}`,
    },
  },
  {
    name: "body-altered",
    note: "expiresAt moved an hour later; the original MAC kept.",
    submission: {
      ...signedSubmission(tamperTarget),
      bindingToken: `cpb1.${alteredBody}.${macPart}`,
    },
  },
  {
    name: "other-secret",
    note: "A well-formed token MACed with another secret.",
    submission: {
      ...signedSubmission(tamperTarget),
      bindingToken: remac(bodyPart, `${SECRET} (another)`),
    },
  },
  {
    name: "operation-id-mismatch",
    note: "The submission names another operationId than the token.",
    submission: {
      ...signedSubmission(tamperTarget),
      operationId: `op_${"A".repeat(43)}`,
    },
  },
  {
    name: "other-prefix",
    note: "Another token format.",
    submission: {
      ...signedSubmission(tamperTarget),
      bindingToken: `cpb2.${bodyPart}.${macPart}`,
    },
  },
  {
    name: "signature-of-other-payload",
    note: "Signed over 32 zero bytes, not the payload.",
    submission: signedSubmission(tamperTarget, KEYS.alice, "00".repeat(32)),
  },
  {
    name: "signature-by-other-key",
    note: "Signed by bob's key, submitted under alice's account and key.",
    submission: {
      ...signedSubmission(tamperTarget, KEYS.bob),
      publicKeyDer: KEYS.alice.publicKeyDer,
    },
  },
];
const bobPrepared = (
  await exchange("prepare", {
    body: prepareBody("conformance-bob-1", KEYS.bob),
  })
).response.body.result;
tamperCases.push({
  name: "operation-of-another-account",
  note: "bob's operation, signed by alice, submitted under alice's account.",
  submission: {
    ...signedSubmission(bobPrepared, KEYS.alice),
    publicKeyDer: KEYS.alice.publicKeyDer,
  },
});
const tamperResults = [];
for (const item of tamperCases) {
  const answer = await exchange(item.name, {
    body: envelope("execute", KEYS.alice, item.submission),
  });
  tamperResults.push({
    name: item.name,
    note: item.note,
    submission: item.submission,
    response: answer.response,
  });
}
const untampered = await exchange("untampered", {
  body: envelope("execute", KEYS.alice, signedSubmission(tamperTarget)),
});
json("docs/vectors/binding-token.json", {
  description:
    "A binding token as issued, its MAC inputs, and how a backend answers each tampered submission. bindingToken = 'cpb1.' + base64url(UTF-8 JSON { operation, state? }) + '.' + base64url(HMAC-SHA256(secret, 'cpb1.' + body)), base64url without padding. The MAC covers the ASCII bytes of the first two parts exactly as sent.",
  secretUtf8: SECRET,
  prepared: tamperTarget,
  bindingToken: {
    prefix,
    body: bodyPart,
    mac: macPart,
    signingInput,
    decodedBody: decoded,
  },
  operationId: {
    prefix: "op",
    parts: [
      AUDIENCE,
      tamperTarget.purpose,
      tamperTarget.partyId,
      tamperTarget.payloadHex,
    ],
    value: tamperTarget.operationId,
  },
  tamperCases: tamperResults,
  untamperedAfterwards: {
    note: "Every tampered submission was refused before the replay claim, so the genuine one still executes once.",
    response: untampered.response,
  },
});
json("docs/vectors/envelopes.json", {
  description:
    "Real requests to the built TypeScript server (fixture ledger, clock at the epoch plus one second per step) and its exact answers. Party ops are not offered by this server (onboarding: false); party-envelopes.json has them.",
  url: URL_PATH,
  exchanges: envelopes,
});
json("docs/vectors/party-envelopes.json", {
  description:
    "Real requests to the built TypeScript server with onboarding on, and its exact answers: the participant is ledger-fixtures/parties.json, and the clock starts at the epoch and moves one second per step. participantRequests: the Ledger JSON API calls the server made for the step (it asks for the participant's UID once and keeps it, and keeps its party list for 30 seconds). Every signature is a real one by the throwaway test key carol, unless a note says otherwise.",
  url: URL_PATH,
  exchanges: await partyExchanges(),
});

async function partyExchanges() {
  const exchanges = [];
  let requests = [];
  let at = EPOCH_MS + 1_000;
  const server = await createConformanceRpc({
    fixtures,
    now: () => at,
    partyFixtures,
    onPartyRequest: (request) => requests.push(request),
  });
  const partyStep = async (name, options) => {
    requests = [];
    const { note, ...result } = await exchange(name, options, server);
    exchanges.push({
      name,
      ...(note !== undefined ? { note } : {}),
      request: result.request,
      participantRequests: requests,
      response: result.response,
    });
    at += 1_000;
    return result.response.body.result;
  };
  const body = (op, hint, params) =>
    envelope(
      op,
      { ...KEYS.carol, partyId: `${hint}::${KEYS.carol.fingerprint}` },
      params,
    );
  const find = (hint) => ({
    body: body("findParty", hint, { partyHint: hint }),
  });
  const prepare = (hint) => ({
    body: body("prepareParty", hint, {
      requestId: `onboard-${hint}`,
      partyHint: hint,
    }),
  });
  const allocate = (hint, submission) => ({
    body: body("allocateParty", hint, submission),
  });

  await partyStep("config", { method: "GET", headers: AUTH });
  await partyStep("findParty-not-found", find("carol-new"));
  await partyStep("findParty-found", find("carol-existing"));
  await partyStep("findParty-hosted-elsewhere", find("carol-elsewhere"));
  await partyStep("listParties", {
    body: body("listParties", "carol-new", { hints: ["carol-new"] }),
    note: "carol-new does not exist yet, so its exact lookup adds nothing. mallory's party is in the participant's list, not in the answer.",
  });
  const prepared = await partyStep("prepareParty", prepare("carol-new"));
  await partyStep("allocateParty-signature-by-other-key", {
    ...allocate("carol-new", {
      ...signedSubmission(prepared, KEYS.mallory),
      publicKeyDer: KEYS.carol.publicKeyDer,
    }),
    note: "Signed by mallory's key, submitted under carol's account and key.",
  });
  await partyStep(
    "allocateParty-created",
    allocate("carol-new", signedSubmission(prepared, KEYS.carol)),
  );
  await partyStep("allocateParty-already-existed", {
    ...allocate("carol-new", signedSubmission(prepared, KEYS.carol)),
    note: "The same signed submission again: an allocation is not claimed. The participant answers INVALID_ARGUMENT, and the lookup shows the party.",
  });
  await partyStep("findParty-after-allocate", find("carol-new"));
  const lost = await partyStep("prepareParty-lost", prepare("carol-lost"));
  await partyStep("allocateParty-outcome-unknown", {
    ...allocate("carol-lost", signedSubmission(lost, KEYS.carol)),
    note: "The participant created the party, but its answer was lost.",
  });
  await partyStep("allocateParty-after-outcome-unknown", {
    ...allocate("carol-lost", signedSubmission(lost, KEYS.carol)),
    note: "The same signed submission again learns the outcome.",
  });
  const elsewhere = await partyStep(
    "prepareParty-hosted-elsewhere",
    prepare("carol-elsewhere"),
  );
  await partyStep("allocateParty-hosted-elsewhere", {
    ...allocate("carol-elsewhere", signedSubmission(elsewhere, KEYS.carol)),
    note: "INVALID_ARGUMENT, but the party is not hosted here: not already-existed.",
  });
  for (const [hint, item] of Object.entries(partyFixtures.generateTopology)) {
    if (item.expect !== "refused") continue;
    const { purpose } = item;
    await partyStep(`prepareParty-refused-${hint}`, {
      ...prepare(hint),
      note: purpose,
    });
    assertSame(
      `category of ${hint}`,
      exchanges.at(-1).response.body.error?.data,
      { submitted: false, category: "integrity" },
    );
  }
  await partyStep("prepareParty-hint-mismatch", {
    body: body("prepareParty", "carol-new", {
      requestId: "onboard-carol-new",
      partyHint: "carol-v30",
    }),
    note: "partyHint is not the hint of the account's party.",
  });
  return exchanges;
}

const stableIdCases = [
  {
    name: "operationId",
    prefix: "op",
    parts: [
      AUDIENCE,
      "interactive-submission",
      KEYS.alice.partyId,
      "ab".repeat(32),
    ],
  },
  {
    name: "privy raw sign (server wallet, transaction)",
    prefix: "privy_raw_sign",
    parts: [
      "wallet-id",
      "op_example",
      "interactive-submission",
      KEYS.alice.partyId,
      KEYS.alice.fingerprint,
      SYNCHRONIZER_ID,
      "policy-id",
      "ab".repeat(32),
      "2026-01-01T00:05:00.000Z",
    ],
  },
  {
    name: "privy raw sign (server wallet, message)",
    prefix: "privy_raw_sign_message",
    parts: ["wallet-id", "policy-id", "48656c6c6f", "2026-01-01T00:05:00.000Z"],
  },
  {
    name: "privy raw sign intent (organization transaction)",
    prefix: "privy_raw_sign_intent",
    parts: [
      "wallet-id",
      "op_example",
      "policy-id",
      "ab".repeat(32),
      "2026-01-01T00:05:00.000Z",
    ],
  },
  {
    name: "privy raw sign intent (organization party)",
    prefix: "privy_raw_sign_party_intent",
    parts: [
      "wallet-id",
      "op_example",
      "onboard-alice",
      "policy-id",
      `1220${"ab".repeat(32)}`,
      "2026-01-01T00:05:00.000Z",
    ],
  },
  {
    name: "privy wallet create",
    prefix: "privy_wallet",
    parts: ["resource-key", "external-id"],
  },
  {
    name: "privy user wallet create",
    prefix: "privy_user_wallet",
    parts: ["user-id", "signer-id", "policy-id"],
  },
  { name: "empty part", prefix: "op", parts: [""] },
  { name: "non-ASCII part", prefix: "op", parts: ["ünïcødé", "∑"] },
];
json("docs/vectors/stable-ids.json", {
  description:
    "deriveCantonPrivyStableId(prefix, parts) = normalized prefix (trimmed, every run of characters outside [A-Za-z0-9_-] replaced by '_', cut to its first 20 characters) + '_' + base64url(SHA-256(for each part: uint32 big-endian byte length || UTF-8 bytes)), no padding. Used for operation IDs and Privy idempotency keys.",
  cases: stableIdCases.map((item) => {
    const value = deriveCantonPrivyStableId(item.prefix, item.parts);
    assertSame(
      `stable id ${item.name}`,
      value,
      stableId(item.prefix, item.parts),
    );
    return { ...item, value };
  }),
});

// The tests own these files (`test/vectors/`); the docs carry an exact copy, each derivation recomputed here.
const derivations = JSON.parse(
  await readFile(
    new URL("test/vectors/derivations/stable-ids.json", ROOT),
    "utf8",
  ),
);
json("docs/vectors/derivations/stable-ids.json", {
  description:
    "Wallet external IDs, Privy idempotency keys and other internal IDs the SDK derives with deriveCantonPrivyStableId (see stable-ids.json for the rule). Frozen: a change orphans every wallet and intent created before it. Copied from test/vectors/derivations/.",
  cases: derivations.map((item) => {
    assertSame(
      `derivation ${item.name}`,
      deriveCantonPrivyStableId(item.prefix, item.parts),
      item.id,
    );
    assertSame(
      `derivation ${item.name}`,
      stableId(item.prefix, item.parts),
      item.id,
    );
    return item;
  }),
});

const rpcCodes = Object.entries(CIP103_ERROR_CODES).map(([name, code]) => {
  const error = new CantonProviderError(code, "example");
  return {
    name,
    code,
    httpStatus: cantonPrivyRpcHttpStatus(code),
    outcome: error.outcome,
    category: error.category,
    sdkCode: toCantonPrivyError(error).code,
  };
});
json("docs/vectors/rpc-codes.json", {
  description:
    "Every wire error code (CIP-0103): the HTTP status a backend answers it with, and the outcome, category and CantonPrivyError code a client reads from it when data names no category, no backendCode and no submitted flag.",
  codes: rpcCodes,
});
const missing = CANTON_PRIVY_ERROR_CODES.filter(
  (code) => !(code in ERROR_MEANINGS),
);
const extra = Object.keys(ERROR_MEANINGS).filter(
  (code) => !CANTON_PRIVY_ERROR_CODES.includes(code),
);
if (missing.length > 0 || extra.length > 0) {
  throw new Error(
    `docs-error-meanings.mjs is out of step: missing ${missing.join(", ") || "none"}; extra ${extra.join(", ") || "none"}.`,
  );
}
const sdkCodes = CANTON_PRIVY_ERROR_CODES.map((code) => {
  const error = new CantonPrivyError(code, "input", "example");
  const meta = ERROR_MEANINGS[code];
  if (meta.rpc !== undefined) {
    const read = toCantonPrivyError(
      new CantonProviderError(meta.rpc.code, "example", meta.rpc.data),
    );
    assertSame(`wire code of ${code}`, read.code, code);
  }
  return {
    code,
    outcome: error.outcome,
    category: error.category,
    ...(meta.outcome !== undefined ? { outcomePerCall: meta.outcome } : {}),
    ...(meta.category !== undefined ? { categoryPerCall: meta.category } : {}),
    ...(meta.rpc !== undefined ? { rpc: meta.rpc } : {}),
    retryable: meta.retryable,
    meaning: meta.meaning,
  };
});
json("docs/vectors/error-codes.json", {
  description:
    "Every CantonPrivyError code (frozen for 1.0; append-only): its default outcome and category (and, for a code whose throw sites set them per call, outcomePerCall and categoryPerCall saying how), the wire code (and data) a backend answers it with when it has one, when it is retryable, and what it means.",
  codes: sdkCodes,
});

const cell = (value) => String(value).replace(/\|/gu, "\\|");
const rpcText = (rpc) =>
  rpc === undefined
    ? "none"
    : `\`${String(rpc.code)}\`${rpc.data?.backendCode !== undefined ? ` + \`backendCode\`` : ""}${rpc.data?.category !== undefined && rpc.data?.backendCode === undefined ? ` + \`category: "${rpc.data.category}"\`` : ""}`;
const sdkTable = [
  "| Code | Outcome | Category | rpcCode | Retryable | Meaning |",
  "| --- | --- | --- | --- | --- | --- |",
  ...sdkCodes.map(
    (item) =>
      `| \`${item.code}\` | ${item.outcomePerCall ?? `\`${item.outcome}\``} | ${item.categoryPerCall ?? `\`${item.category}\``} | ${rpcText(item.rpc)} | ${cell(item.retryable)} | ${cell(item.meaning)} |`,
  ),
].join("\n");
const rpcTable = [
  "| Code | Name | HTTP | Outcome | Category | Client code |",
  "| --- | --- | --- | --- | --- | --- |",
  ...rpcCodes.map(
    (item) =>
      `| \`${String(item.code)}\` | ${item.name} | ${String(item.httpStatus)} | \`${item.outcome}\` | \`${item.category}\` | \`${item.sdkCode}\` |`,
  ),
].join("\n");

async function withGenerated(path, blocks) {
  let text = await readFile(new URL(path, ROOT), "utf8");
  for (const [name, content] of Object.entries(blocks)) {
    const begin = `<!-- generated:${name} (npm run docs:vectors) -->`;
    const end = `<!-- /generated:${name} -->`;
    const from = text.indexOf(begin);
    const to = text.indexOf(end);
    if (from === -1 || to === -1 || to < from)
      throw new Error(`${path} has no ${name} block.`);
    text = `${text.slice(0, from + begin.length)}\n\n${content}\n\n${text.slice(to)}`;
  }
  outputs.set(path, { parser: "markdown", text });
}
await withGenerated("docs/errors.md", {
  "sdk-codes": sdkTable,
  "rpc-codes": rpcTable,
});
await withGenerated("docs/wire-spec.md", { "rpc-codes": rpcTable });

const drift = [];
for (const [path, { parser, text }] of outputs) {
  const formatted = await prettier.format(text, { parser });
  const url = new URL(path, ROOT);
  let current = null;
  try {
    current = await readFile(url, "utf8");
  } catch {
    current = null;
  }
  if (current === formatted) continue;
  if (mode === "check") {
    drift.push(path);
  } else {
    await mkdir(dirname(fileURLToPath(url)), { recursive: true });
    await writeFile(url, formatted);
    console.log(`wrote ${path}`);
  }
}
if (drift.length > 0) {
  console.error(
    `docs vectors are out of date (run npm run docs:vectors):\n  ${drift.join("\n  ")}`,
  );
  process.exit(1);
}
if (mode === "check")
  console.log(`docs vectors up to date (${String(outputs.size)} files).`);
