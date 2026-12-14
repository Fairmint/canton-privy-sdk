#!/usr/bin/env node
/**
 * The canton-privy-rpc v1 conformance runner. Drives the built package's browser provider and transport
 * (`dist/browser.js`) and raw HTTP against any backend URL, and checks what `docs/wire-spec.md` requires.
 *
 *   npm run build && node scripts/conformance.mjs <url>
 *
 * The server under test runs with the conformance configuration (`docs/vectors/conformance.json`: audience, network,
 * secret, 4-second lifetime, its clock starting at the epoch) over the canned ledger of
 * `docs/vectors/ledger-fixtures/conformance.json`, and must be started less than 5 minutes before the run. Each check
 * reports its basis: `real` when the server must compute the answer (configuration, envelope validation, binding-token
 * issue and verify, expiry, replay claims, signature checks), `fixture` when the ledger answer or the Canton hash comes
 * from the vectors. A stub that replays canned responses fails: tokens are MAC-checked here, tampered tokens must be
 * refused, a random account must be refused, and every operation's times must follow the server's clock.
 */
import {
  createHash,
  createHmac,
  generateKeyPairSync,
  sign as signBytes,
} from "node:crypto";
import { readFile } from "node:fs/promises";

import { ed25519Key } from "./conformance-fixtures.mjs";

const ROOT = new URL("../", import.meta.url);
const url = process.argv[2];
if (!url) {
  console.error("Usage: node scripts/conformance.mjs <url>");
  process.exit(2);
}
const readJson = async (path) =>
  JSON.parse(await readFile(new URL(path, ROOT), "utf8"));
const config = await readJson("docs/vectors/conformance.json");
const fixtures = await readJson(
  "docs/vectors/ledger-fixtures/conformance.json",
);
const table = await readJson("docs/vectors/prepared-transactions.json");
const { CantonProviderError } = await import(
  new URL("dist/index.js", ROOT).href
);
// userWallet builds the wallet the way an app does. The provider is built with the lower-level constructor so the
// runner can record every transport call and follow the server's clock.
const {
  createCantonPrivyFetchTransport,
  createCantonPrivyProvider,
  userWallet,
} = await import(new URL("dist/browser.js", ROOT).href);

const alice = ed25519Key("alice", config.keys.alice.seedHex);
const bob = ed25519Key("bob", config.keys.bob.seedHex);
const AUTH = { authorization: config.authorization };
const HTTP_STATUS = {
  4001: 500,
  4100: 401,
  4200: 500,
  4900: 500,
  4901: 500,
  [-32700]: 400,
  [-32600]: 400,
  [-32601]: 404,
  [-32602]: 400,
  [-32603]: 500,
  [-32000]: 400,
  [-32001]: 500,
  [-32002]: 500,
  [-32003]: 500,
  [-32004]: 500,
  [-32005]: 429,
};

const results = [];
async function check(id, basis, title, run) {
  try {
    const detail = await run();
    results.push({
      id,
      basis,
      title,
      status: detail === "skipped" ? "skipped" : "pass",
    });
  } catch (error) {
    results.push({
      id,
      basis,
      title,
      status: "FAIL",
      detail: error instanceof Error ? error.message : String(error),
    });
  }
}
function expect(condition, message) {
  if (!condition) throw new Error(message);
}

async function http(
  body,
  {
    method = "POST",
    headers = { ...AUTH, "content-type": "application/json" },
  } = {},
) {
  const response = await fetch(url, {
    method,
    headers,
    ...(body === undefined
      ? {}
      : { body: typeof body === "string" ? body : JSON.stringify(body) }),
  });
  let json;
  try {
    json = await response.json();
  } catch {
    json = undefined;
  }
  return { status: response.status, headers: response.headers, json };
}

/** A wire error as the SDK's client reads it: the code, HTTP status and the outcome and category it derives. */
function expectError(
  answer,
  { code, outcome, category, status = HTTP_STATUS[code] },
) {
  const error = answer.json?.error;
  expect(
    error !== undefined && typeof error.code === "number",
    `expected an error body, got HTTP ${String(answer.status)} ${JSON.stringify(answer.json)}`,
  );
  expect(
    error.code === code,
    `expected code ${String(code)}, got ${String(error.code)} (${String(error.message)})`,
  );
  expect(
    typeof error.message === "string" && error.message.length > 0,
    "error.message must be a non-empty string",
  );
  expect(
    answer.status === status,
    `expected HTTP ${String(status)} for ${String(code)}, got ${String(answer.status)}`,
  );
  const read = new CantonProviderError(error.code, error.message, error.data);
  if (outcome !== undefined)
    expect(
      read.outcome === outcome,
      `expected outcome ${outcome}, got ${read.outcome}`,
    );
  if (category !== undefined)
    expect(
      read.category === category,
      `expected category ${category}, got ${read.category}`,
    );
  return error;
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
    createArguments: { note },
  },
});
const prepareBody = (commandId, key = alice) =>
  envelope("prepare", key, { commandId, commands: [command(commandId)] });
const signHex = (key, hex) =>
  Buffer.from(key.sign(Buffer.from(hex, "hex"))).toString("base64");
const submission = (
  prepared,
  key = alice,
  payloadHex = prepared.payloadHex,
) => ({
  operationId: prepared.operationId,
  requestId: prepared.requestId,
  bindingToken: prepared.bindingToken,
  publicKeyDer: key.publicKeyDer,
  signatureBase64: signHex(key, payloadHex),
});
const base64Url = (bytes) =>
  Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");
function stableId(prefix, parts) {
  const hash = createHash("sha256");
  for (const part of parts) {
    const bytes = Buffer.from(part, "utf8");
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length, 0);
    hash.update(length).update(bytes);
  }
  return `${prefix}_${base64Url(hash.digest())}`;
}
const tableHash = (commandId) =>
  table.transactions.find(
    (item) =>
      item.preparedTransaction ===
      fixtures.prepare[commandId].preparedTransaction,
  ).hashHex;

/** The server's clock minus ours, learned from each prepared operation's issuedAt. */
let clockOffsetMs = 0;
const serverNow = () => Date.now() + clockOffsetMs;
const sleep = (ms) =>
  new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));

/** Checks one prepared operation the server issued, as only the binding secret's holder could have made it. */
function checkIssued(prepared, { commandId, key }) {
  clockOffsetMs = Date.parse(prepared.issuedAt) - Date.now();
  const parts = prepared.bindingToken.split(".");
  expect(
    parts.length === 3 && parts[0] === "cpb1",
    "the binding token is not cpb1.<body>.<mac>",
  );
  const mac = base64Url(
    createHmac("sha256", Buffer.from(config.secretUtf8, "utf8"))
      .update(`cpb1.${parts[1]}`, "utf8")
      .digest(),
  );
  expect(
    mac === parts[2],
    "the binding token's MAC is not HMAC-SHA256(secret, 'cpb1.' + body)",
  );
  const body = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  const { bindingToken: _token, ...unsigned } = prepared;
  for (const [name, value] of Object.entries(unsigned)) {
    expect(
      JSON.stringify(body.operation?.[name]) === JSON.stringify(value),
      `the token's operation.${name} differs from the prepared operation's`,
    );
  }
  expect(
    Object.keys(body.operation ?? {}).length === Object.keys(unsigned).length,
    "the token's operation has other fields than the prepared operation",
  );
  expect(
    prepared.audience === config.audience && prepared.requestId === commandId,
    "audience or requestId is not the request's",
  );
  expect(
    prepared.partyId === key.partyId &&
      prepared.publicKeyFingerprint === key.fingerprint,
    "partyId or fingerprint is not the account's",
  );
  expect(
    prepared.payloadHex === tableHash(commandId),
    "payloadHex is not the transaction's hash from the vector table (the participant's claim was trusted)",
  );
  expect(
    Buffer.from(prepared.payloadBase64, "base64").toString("hex") ===
      prepared.payloadHex,
    "payloadBase64 and payloadHex differ",
  );
  expect(
    prepared.operationId ===
      stableId("op", [
        prepared.audience,
        prepared.purpose,
        prepared.partyId,
        prepared.payloadHex,
      ]),
    "operationId is not stableId('op', [audience, purpose, partyId, payloadHex])",
  );
  const lifetime =
    Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt);
  // Measured from the start of the prepare call, so the time the participant took is already spent.
  expect(
    lifetime >= 1_000 && lifetime <= config.ttlMs,
    `the lifetime is ${String(lifetime)} ms, outside 1 s to the conformance ttlMs ${String(config.ttlMs)}`,
  );
  expect(
    JSON.stringify(prepared.context) ===
      JSON.stringify({
        commandId,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
    "context is not { commandId, hashingSchemeVersion }",
  );
}

// ---- Configuration ------------------------------------------------------------------------------------------

let serverConfig;
await check(
  "config.get",
  "real",
  "GET answers { protocol, version, audience, networkId, onboarding } to an authenticated caller",
  async () => {
    const answer = await http(undefined, { method: "GET", headers: AUTH });
    expect(answer.status === 200, `HTTP ${String(answer.status)}`);
    serverConfig = answer.json;
    expect(
      JSON.stringify(Object.keys(serverConfig ?? {}).sort()) ===
        JSON.stringify([
          "audience",
          "networkId",
          "onboarding",
          "protocol",
          "version",
        ]),
      `keys ${JSON.stringify(Object.keys(serverConfig ?? {}))}`,
    );
    expect(
      serverConfig.protocol === "canton-privy-rpc" &&
        serverConfig.version === 1,
      "protocol or version",
    );
    expect(
      serverConfig.audience === config.audience &&
        serverConfig.networkId === config.networkId,
      "not the conformance audience and network",
    );
    expect(
      typeof serverConfig.onboarding === "boolean",
      "onboarding is not a boolean",
    );
  },
);
await check(
  "config.unauthenticated",
  "real",
  "GET without credentials is 401 / 4100",
  async () => {
    expectError(await http(undefined, { method: "GET", headers: {} }), {
      code: 4100,
      outcome: "not-submitted",
      category: "not-allowed",
    });
  },
);
await check(
  "http.method",
  "real",
  "PUT is 405 / -32600 with Allow: GET, POST",
  async () => {
    const answer = await http("{}", { method: "PUT" });
    expectError(answer, {
      code: -32600,
      status: 405,
      outcome: "not-submitted",
    });
    expect(
      /GET/u.test(answer.headers.get("allow") ?? "") &&
        /POST/u.test(answer.headers.get("allow") ?? ""),
      "Allow header",
    );
  },
);

// ---- Envelope validation ------------------------------------------------------------------------------------

const envelopeCases = [
  [
    "envelope.not-json",
    "a body that is not JSON is 400 / -32700",
    "{",
    {},
    { code: -32700 },
  ],
  [
    "envelope.content-type",
    "a body that is not application/json is 415 / -32600",
    "{}",
    { headers: { ...AUTH, "content-type": "text/plain" } },
    { code: -32600, status: 415 },
  ],
  [
    "envelope.too-large",
    "a body over 4 MiB is 413 / -32600",
    `{"pad":"${"x".repeat(4 * 1024 * 1024)}"}`,
    {},
    { code: -32600, status: 413 },
  ],
  [
    "envelope.unknown-op",
    "an unknown op is 404 / -32601",
    { ...prepareBody("conformance-ok-2"), op: "submit" },
    {},
    { code: -32601 },
  ],
  [
    "envelope.organization-action",
    "organizationAction over HTTP is 404 / -32601",
    envelope("organizationAction", alice, {}),
    {},
    { code: -32601 },
  ],
  [
    "envelope.version",
    "version 2 is 400 / -32600",
    { ...prepareBody("conformance-ok-2"), version: 2 },
    {},
    { code: -32600 },
  ],
  [
    "envelope.protocol",
    "another protocol is 400 / -32600",
    { ...prepareBody("conformance-ok-2"), protocol: "canton-privy" },
    {},
    { code: -32600 },
  ],
  [
    "envelope.unknown-field",
    "an unknown envelope field is 400 / -32600",
    { ...prepareBody("conformance-ok-2"), id: 1 },
    {},
    { code: -32600 },
  ],
  [
    "envelope.unknown-param",
    "an unknown prepare param is 400 / -32602",
    envelope("prepare", alice, {
      commandId: "conformance-ok-2",
      commands: [command("x")],
      actAs: [alice.partyId],
    }),
    {},
    { code: -32602 },
  ],
  [
    "envelope.command-id-size",
    "a 256-character commandId is 400 / -32602",
    prepareBody("c".repeat(256)),
    {},
    { code: -32602 },
  ],
  [
    "envelope.unauthenticated",
    "a POST without credentials is 401 / 4100",
    prepareBody("conformance-ok-2"),
    { headers: { "content-type": "application/json" } },
    { code: 4100 },
  ],
  [
    "envelope.fingerprint-mismatch",
    "an account whose party namespace is not its key's fingerprint is 401 / 4100 (negative test: party fingerprint mismatch)",
    {
      ...prepareBody("conformance-ok-2"),
      account: { partyId: alice.partyId, publicKeyDer: bob.publicKeyDer },
    },
    {},
    { code: 4100 },
  ],
];
for (const [id, title, body, options, expected] of envelopeCases) {
  await check(id, "real", title, async () => {
    expectError(await http(body, options), {
      outcome: "not-submitted",
      ...expected,
    });
  });
}

// ---- The browser provider over the server -------------------------------------------------------------------

const calls = [];
const transport = createCantonPrivyFetchTransport({
  url,
  getHeaders: async () => AUTH,
  timeoutMs: 30_000,
});
const recording = {
  async call(op, accountValue, params, options) {
    const result = await transport.call(op, accountValue, params, options);
    calls.push({ op, params, result, receivedAt: Date.now() });
    if (op === "prepare")
      clockOffsetMs = Date.parse(result.issuedAt) - Date.now();
    return result;
  },
};
let signatures = 0;
const provider = await createCantonPrivyProvider({
  wallet: userWallet({
    user: {
      linkedAccounts: [
        {
          type: "wallet",
          address: alice.fingerprint,
          publicKey: `00${alice.rawPublicKeyHex}`,
          chainType: "canton",
          walletClientType: "privy",
        },
      ],
    },
    signRawHash: async ({ hash }) => {
      signatures += 1;
      return {
        signature: `0x${Buffer.from(alice.sign(Buffer.from(hash.slice(2), "hex"))).toString("hex")}`,
      };
    },
    confirm: async () => true,
  }),
  audience: config.audience,
  partyId: alice.partyId,
  networkId: config.networkId,
  transport: recording,
  now: serverNow,
});
const transact = (commandId) =>
  provider.request({
    method: "prepareExecuteAndWait",
    params: { commands: [command(commandId)], commandId },
  });
const rejection = async (promise) => {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected a rejection, got a result");
};

let firstPrepared;
let firstExecute;
await check(
  "flow.prepare-execute",
  "fixture",
  "the provider prepares, signs and executes conformance-ok-1 (ledger answer from the fixtures)",
  async () => {
    const answer = await transact("conformance-ok-1");
    const expected = fixtures.execute["conformance-ok-1"].result;
    expect(
      answer?.tx?.status === "executed" &&
        answer.tx.commandId === "conformance-ok-1",
      JSON.stringify(answer),
    );
    expect(
      answer.tx.payload.updateId === expected.updateId &&
        answer.tx.payload.completionOffset === expected.completionOffset,
      "updateId or completionOffset is not the ledger's",
    );
    firstPrepared = calls.find((call) => call.op === "prepare")?.result;
    firstExecute = calls.find((call) => call.op === "execute")?.params;
  },
);
await check(
  "token.issue",
  "real",
  "the prepared operation's binding token is HMAC-SHA256 over its body with the conformance secret, and its fields are the spec's",
  async () => {
    expect(firstPrepared !== undefined, "no prepared operation");
    checkIssued(firstPrepared, { commandId: "conformance-ok-1", key: alice });
  },
);
await check(
  "replay.claim-once",
  "real",
  "the same signed submission again is -32002 (claimed once; outcome unknown)",
  async () => {
    expect(firstExecute !== undefined, "no execute to replay");
    expectError(await http(envelope("execute", alice, firstExecute)), {
      code: -32002,
      outcome: "unknown",
    });
  },
);
await check(
  "replay.idempotency-key",
  "real",
  "the same commandId prepares the same operationId with a new token, and its execute is -32002",
  async () => {
    // A random pause the server cannot predict: its issuedAt must move by the same time (no canned transcript).
    await sleep(200 + Math.floor(Math.random() * 1_000));
    const before = calls.length;
    const error = await rejection(transact("conformance-ok-1"));
    expect(
      error instanceof CantonProviderError &&
        error.code === -32002 &&
        error.outcome === "unknown",
      `got ${String(error?.code)} ${String(error?.message)}`,
    );
    const again = calls
      .slice(before)
      .find((call) => call.op === "prepare")?.result;
    expect(
      again?.operationId === firstPrepared.operationId,
      "another operationId for the same payload",
    );
    expect(
      again.bindingToken !== firstPrepared.bindingToken &&
        Date.parse(again.issuedAt) > Date.parse(firstPrepared.issuedAt),
      "the token was not issued anew at the server's clock",
    );
    const first = calls.find((call) => call.op === "prepare");
    const second = calls.slice(before).find((call) => call.op === "prepare");
    const drift =
      Date.parse(again.issuedAt) -
      Date.parse(firstPrepared.issuedAt) -
      (second.receivedAt - first.receivedAt);
    expect(
      Math.abs(drift) < 500,
      `issuedAt moved ${String(drift)} ms more or less than real time`,
    );
  },
);

// ---- Binding-token tamper cases -----------------------------------------------------------------------------

let target;
await check(
  "token.tamper",
  "real",
  "every tampered submission is refused before the claim, and the genuine one then executes",
  async () => {
    const prepared = (await http(prepareBody("conformance-ok-2"))).json?.result;
    expect(prepared !== undefined, "prepare failed");
    checkIssued(prepared, { commandId: "conformance-ok-2", key: alice });
    target = prepared;
    const [, body, mac] = prepared.bindingToken.split(".");
    const decoded = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    const altered = base64Url(
      Buffer.from(
        JSON.stringify({
          ...decoded,
          operation: {
            ...decoded.operation,
            expiresAt: new Date(
              Date.parse(prepared.expiresAt) + 3_600_000,
            ).toISOString(),
          },
        }),
        "utf8",
      ),
    );
    const otherMac = base64Url(
      createHmac(
        "sha256",
        Buffer.from(`${config.secretUtf8} (another)`, "utf8"),
      )
        .update(`cpb1.${body}`, "utf8")
        .digest(),
    );
    const bobPrepared = (await http(prepareBody("conformance-bob-1", bob))).json
      ?.result;
    expect(bobPrepared !== undefined, "bob's prepare failed");
    const genuine = submission(prepared);
    const cases = [
      [
        "mac-altered",
        {
          ...genuine,
          bindingToken: `cpb1.${body}.${mac.startsWith("A") ? "B" : "A"}${mac.slice(1)}`,
        },
        4100,
      ],
      [
        "body-altered",
        { ...genuine, bindingToken: `cpb1.${altered}.${mac}` },
        4100,
      ],
      [
        "other-secret",
        { ...genuine, bindingToken: `cpb1.${body}.${otherMac}` },
        4100,
      ],
      [
        "operation-id-mismatch",
        { ...genuine, operationId: `op_${"A".repeat(43)}` },
        4100,
      ],
      [
        "other-prefix",
        { ...genuine, bindingToken: `cpb2.${body}.${mac}` },
        4100,
      ],
      [
        "signature-of-other-payload",
        submission(prepared, alice, "00".repeat(32)),
        -32602,
      ],
      [
        "signature-by-other-key",
        { ...submission(prepared, bob), publicKeyDer: alice.publicKeyDer },
        -32602,
      ],
      [
        "operation-of-another-account",
        { ...submission(bobPrepared, alice), publicKeyDer: alice.publicKeyDer },
        4100,
      ],
    ];
    for (const [name, params, code] of cases) {
      try {
        expectError(await http(envelope("execute", alice, params)), {
          code,
          outcome: "not-submitted",
        });
      } catch (error) {
        throw new Error(`${name}: ${error.message}`);
      }
    }
    const answer = await http(envelope("execute", alice, genuine));
    expect(
      answer.json?.result?.commandId === "conformance-ok-2",
      `the genuine submission failed: ${JSON.stringify(answer.json)}`,
    );
  },
);

// ---- Expiry and clock skew ----------------------------------------------------------------------------------

await check(
  "expiry.execute",
  "real",
  "a submission at or after expiresAt (server clock) is -32002, never not-submitted",
  async () => {
    const prepared = (await http(prepareBody("conformance-ok-3"))).json?.result;
    expect(prepared !== undefined, "prepare failed");
    checkIssued(prepared, { commandId: "conformance-ok-3", key: alice });
    const lifetime =
      Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt);
    expect(
      lifetime <= 10_000,
      `start the server with ttlMs ${String(config.ttlMs)} (got a ${String(lifetime)} ms lifetime)`,
    );
    await sleep(Date.parse(prepared.expiresAt) - serverNow() + 250);
    expectError(await http(envelope("execute", alice, submission(prepared))), {
      code: -32002,
      outcome: "unknown",
    });
  },
);
for (const [commandId, direction] of [
  ["conformance-stale", "10 minutes before"],
  ["conformance-future", "10 minutes after"],
]) {
  await check(
    `skew.${commandId.slice(12)}`,
    "fixture",
    `a transaction prepared ${direction} the prepare call (beyond the 5-minute skew) is -32603, category integrity, not submitted`,
    async () => {
      expectError(await http(prepareBody(commandId)), {
        code: -32603,
        outcome: "not-submitted",
        category: "integrity",
      });
    },
  );
}

// ---- Payload substitution and the transaction's subject -----------------------------------------------------

await check(
  "hash.substitution",
  "fixture",
  "a participant hash that is not the table hash of its transaction is refused before anything is signed (negative test: payload substitution)",
  async () => {
    const before = signatures;
    const error = await rejection(transact("conformance-substitution"));
    expect(
      error instanceof CantonProviderError &&
        error.outcome === "not-submitted" &&
        error.category === "integrity",
      `got ${String(error?.code)} ${String(error?.category)}`,
    );
    expect(
      error.data?.backendCode === -32603,
      `backendCode ${String(error.data?.backendCode)}`,
    );
    expect(signatures === before, "the wallet was asked to sign");
  },
);
await check(
  "hash.other-party",
  "fixture",
  "a transaction acting as another party is -32603, category integrity",
  async () => {
    expectError(await http(prepareBody("conformance-wrong-party")), {
      code: -32603,
      outcome: "not-submitted",
      category: "integrity",
    });
  },
);
await check(
  "hash.random-account",
  "real",
  "a fresh random account preparing conformance-ok-1 is refused (the transaction is alice's): no canned answer",
  async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const raw = publicKey.export({ format: "der", type: "spki" }).subarray(12);
    const purpose = Buffer.alloc(4);
    purpose.writeInt32BE(12, 0);
    const fingerprint = `1220${createHash("sha256").update(purpose).update(raw).digest("hex")}`;
    const random = {
      partyId: `random-${String(Date.now())}::${fingerprint}`,
      publicKeyDer: Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"),
        raw,
      ]).toString("base64"),
      sign: (bytes) => signBytes(null, bytes, privateKey),
    };
    expectError(await http(prepareBody("conformance-ok-1", random)), {
      code: -32603,
      outcome: "not-submitted",
      category: "integrity",
    });
  },
);

// ---- Ledger outcomes and reads ------------------------------------------------------------------------------

await check(
  "ledger.rejected",
  "fixture",
  "a ledger rejection reaches the provider as -32003, outcome rejected",
  async () => {
    const error = await rejection(transact("conformance-rejected"));
    expect(
      error instanceof CantonProviderError &&
        error.code === -32003 &&
        error.outcome === "rejected",
      `got ${String(error?.code)}`,
    );
  },
);
await check(
  "ledger.unknown",
  "fixture",
  "a lost ledger answer reaches the provider as -32002, outcome unknown",
  async () => {
    const error = await rejection(transact("conformance-unknown"));
    expect(
      error instanceof CantonProviderError &&
        error.code === -32002 &&
        error.outcome === "unknown",
      `got ${String(error?.code)}`,
    );
  },
);
await check(
  "ledgerApi.ledger-end",
  "fixture",
  "ledgerApi GET /v2/state/ledger-end answers the participant's read",
  async () => {
    const answer = await provider.request({
      method: "ledgerApi",
      params: { requestMethod: "GET", resource: "/v2/state/ledger-end" },
    });
    expect(
      JSON.stringify(answer) ===
        JSON.stringify(fixtures.reads["/v2/state/ledger-end"]),
      JSON.stringify(answer),
    );
  },
);
await check(
  "ledgerApi.not-offered",
  "real",
  "ledgerApi on any other resource is 4200",
  async () => {
    expectError(
      await http(
        envelope("ledgerApi", alice, {
          requestMethod: "post",
          resource: "/v2/commands/submit-and-wait",
        }),
      ),
      { code: 4200, outcome: "not-submitted" },
    );
  },
);
await check(
  "parties.not-offered",
  "real",
  "without onboarding, findParty, listParties, prepareParty and allocateParty are 404 / -32601",
  async () => {
    if (serverConfig?.onboarding !== false) return "skipped";
    for (const [op, params] of [
      ["findParty", { partyHint: "alice" }],
      ["listParties", { hints: ["alice"] }],
      ["prepareParty", { requestId: "r", partyHint: "alice" }],
      ["allocateParty", submission(target ?? firstPrepared)],
    ]) {
      try {
        expectError(await http(envelope(op, alice, params)), {
          code: -32601,
          outcome: "not-submitted",
        });
      } catch (error) {
        throw new Error(`${op}: ${error.message}`);
      }
    }
  },
);

// ---- Report -------------------------------------------------------------------------------------------------

const width = Math.max(...results.map((item) => item.id.length));
for (const item of results) {
  console.log(
    `${item.status.padEnd(7)} ${item.basis.padEnd(7)} ${item.id.padEnd(width)}  ${item.title}${item.detail ? `\n        -> ${item.detail}` : ""}`,
  );
}
const count = (basis, status) =>
  results.filter((item) => item.basis === basis && item.status === status)
    .length;
console.log(
  `\n${url}: real computation ${String(count("real", "pass"))} passed, ${String(count("real", "FAIL"))} failed; fixture-backed ${String(count("fixture", "pass"))} passed, ${String(count("fixture", "FAIL"))} failed; ${String(results.filter((item) => item.status === "skipped").length)} skipped.`,
);
process.exit(results.some((item) => item.status === "FAIL") ? 1 : 0);
