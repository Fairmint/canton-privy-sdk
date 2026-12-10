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
const { CAPTURED_PREPARED_TRANSACTIONS } = await import(
  new URL("test/vectors/prepared-transactions.ts", ROOT).href
);

const mode = process.argv[2] ?? "write";
if (mode !== "write" && mode !== "check") {
  console.error("Usage: node scripts/docs-vectors.mjs [write|check]");
  process.exit(2);
}

/** Fails the generation: a vector the package computes differs from the independent computation. */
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

// ---- Keys and the conformance configuration -------------------------------------------------------------------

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

// ---- Prepared transactions and the fixture ledger -------------------------------------------------------------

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

// ---- Envelopes: real requests to the built server -------------------------------------------------------------

let clock = EPOCH_MS + 1_000;
const rpc = await createConformanceRpc({ fixtures, now: () => clock });
const URL_PATH = "https://app.example/api/canton";
const AUTH = { authorization: `Bearer ${BEARER}` };
const JSON_TYPE = { "content-type": "application/json" };

async function exchange(
  name,
  { method = "POST", headers = { ...AUTH, ...JSON_TYPE }, body, note } = {},
) {
  const raw =
    body === undefined || typeof body === "string"
      ? body
      : JSON.stringify(body);
  const response = await rpc.handle(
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

// ---- Binding token ---------------------------------------------------------------------------------------------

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
    "Real requests to the built TypeScript server (fixture ledger, clock at the epoch plus one second per step) and its exact answers. Party ops are not offered by this server (onboarding: false); their params and results are in docs/wire-spec.md.",
  url: URL_PATH,
  exchanges: envelopes,
});

// ---- Stable IDs (operation IDs and Privy idempotency keys) ----------------------------------------------------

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

// ---- Golden vectors kept with the tests ------------------------------------------------------------------------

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

// ---- Error codes ----------------------------------------------------------------------------------------------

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

// ---- Write or check -------------------------------------------------------------------------------------------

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
