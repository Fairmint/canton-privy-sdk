#!/usr/bin/env node
/**
 * The TypeScript conformance server: the built package's `createCantonPrivyServer` on one HTTP route, over the fixture
 * ledger in `docs/vectors/ledger-fixtures/conformance.json`, with the conformance audience, secret and lifetime from
 * `docs/wire-spec.md` ("Conformance"). Its clock starts at the fixture epoch, so the fixture transactions' preparation
 * time is current for 5 minutes after start. With `--onboarding` it also offers the party ops: the package's built-in
 * party port over the participant in `docs/vectors/ledger-fixtures/parties.json`.
 *
 *   npm run build && node scripts/conformance-ts-server.mjs [--port 8787] [--onboarding]
 *   npm run build && node scripts/conformance-ts-server.mjs --check   # run scripts/conformance.mjs with both, exit
 */
import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

import {
  AUDIENCE,
  BEARER,
  EPOCH_MS,
  NETWORK_ID,
  SECRET,
  SYNCHRONIZER_ID,
  TTL_MS,
  createFixtureLedgerPort,
} from "./conformance-fixtures.mjs";
import { createFixturePartyLedgerApi } from "./conformance-party-fixtures.mjs";

const ROOT = new URL("../", import.meta.url);

/** The participant user the conformance server acts as: the user who may act for a party it allocates. */
const USER_ID = "conformance-backend";

/**
 * The conformance server. With `partyFixtures` it offers the party ops, and `onPartyRequest` sees each party request it
 * makes of the participant.
 */
export async function createConformanceRpc({
  fixtures,
  now,
  partyFixtures,
  onPartyRequest,
}) {
  const { createCantonPrivyServer } = await import(
    new URL("dist/server.js", ROOT).href
  );
  return createCantonPrivyServer({
    ledger: createFixtureLedgerPort(fixtures),
    ...(partyFixtures === undefined
      ? {}
      : {
          ledgerApi: createFixturePartyLedgerApi(partyFixtures, onPartyRequest),
          userId: USER_ID,
        }),
    audience: AUDIENCE,
    networkId: NETWORK_ID,
    secret: SECRET,
    ttlMs: TTL_MS,
    synchronizerId: SYNCHRONIZER_ID,
    // The fixture transactions are V2, prepared once with no maxRecordTime: the profile runs under V2.
    hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    now,
    limits: { readsPerMinute: 10_000, writesPerMinute: 10_000 },
    authenticate: async (request) =>
      request.headers.get("authorization") === `Bearer ${BEARER}`
        ? { subject: BEARER }
        : null,
    policy: {
      writes: () => true,
      account: (_caller, account) => account,
      // Every command is allowed, so the fixture transactions reach the hash and time checks.
      commands: { check: () => ({ allow: true }) },
    },
  });
}

async function readFixtures(name) {
  return JSON.parse(
    await readFile(
      new URL(`docs/vectors/ledger-fixtures/${name}.json`, ROOT),
      "utf8",
    ),
  );
}

/** Serves the conformance RPC on `port` (0 for any); resolves with its URL and a `close`. */
export async function startConformanceServer({
  port = 0,
  onboarding = false,
} = {}) {
  const startedAt = Date.now();
  const rpc = await createConformanceRpc({
    fixtures: await readFixtures("conformance"),
    ...(onboarding ? { partyFixtures: await readFixtures("parties") } : {}),
    now: () => EPOCH_MS + (Date.now() - startedAt),
  });
  const server = createServer(async (incoming, outgoing) => {
    try {
      const chunks = [];
      for await (const chunk of incoming) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      const headers = new Headers();
      for (const [name, value] of Object.entries(incoming.headers)) {
        if (typeof value === "string") headers.set(name, value);
      }
      const request = new Request(`http://localhost${incoming.url ?? "/"}`, {
        method: incoming.method,
        headers,
        ...(incoming.method === "GET" || incoming.method === "HEAD"
          ? {}
          : { body }),
      });
      const response = await rpc.handle(request);
      outgoing.writeHead(response.status, Object.fromEntries(response.headers));
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      outgoing.writeHead(500, { "content-type": "application/json" });
      outgoing.end(
        JSON.stringify({ error: { code: -32603, message: "Internal error." } }),
      );
    }
  });
  await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve));
  const address = server.address();
  return {
    url: `http://127.0.0.1:${String(address.port)}/rpc`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.includes("--check")) {
    let failed = false;
    for (const onboarding of [false, true]) {
      const { url, close } = await startConformanceServer({ onboarding });
      const runner = spawn(
        process.execPath,
        [
          fileURLToPath(new URL("conformance.mjs", import.meta.url)),
          url,
          "--onboarding",
          onboarding ? "on" : "off",
        ],
        { stdio: "inherit" },
      );
      const code = await new Promise((resolve) => runner.on("exit", resolve));
      failed ||= code !== 0;
      await close();
    }
    process.exit(failed ? 1 : 0);
  }
  const index = process.argv.indexOf("--port");
  const port = index === -1 ? 8787 : Number(process.argv[index + 1]);
  const { url } = await startConformanceServer({
    port,
    onboarding: process.argv.includes("--onboarding"),
  });
  console.log(`canton-privy-rpc conformance server (TypeScript) at ${url}`);
}
