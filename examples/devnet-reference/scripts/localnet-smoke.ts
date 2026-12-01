/**
 * The headless part of the reference flow, for both wirings, against LocalNet (the opt-in CI job) or DevNet: what runs
 * without a Privy user. For each wiring it builds the server exactly as server.ts does,
 * reads the participant's version and ledger end through the wiring's transport, and checks that the route refuses
 * a GET and a write without a Privy identity (401) before the ledger.
 *
 * The signed steps (party allocation, CC receive, send and accept, the non-CC choice) need a Privy user's wallet and
 * its approval, so they run in the page (by hand or with agent-browser and the dev Privy test accounts), never here.
 *
 *   npm run smoke:localnet               # both wirings
 *   npm run smoke:localnet -- node-sdk   # one wiring
 */
import { argv, exit } from "node:process";

import { readReferenceEnv, type LedgerClientKind } from "../env.js";
import { ledgerApiFor } from "../ledger-clients.js";
import { createReferenceServer } from "../server.js";

const WIRINGS: readonly LedgerClientKind[] = ["wallet-sdk", "node-sdk"];

function fail(message: string): never {
  throw new Error(message);
}

async function smoke(wiring: LedgerClientKind): Promise<void> {
  const env = { ...readReferenceEnv(), ledgerClient: wiring };
  const ledgerApi = ledgerApiFor(env, wiring);
  const version = await ledgerApi.request(
    {
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/version" },
    },
    { semantics: "read" },
  );
  if (typeof version !== "object" || version === null) {
    fail(`${wiring}: /v2/version answered no object.`);
  }
  const end = await ledgerApi.request(
    {
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
    },
    { semantics: "read" },
  );
  if (typeof end !== "object" || end === null || !("offset" in end)) {
    fail(`${wiring}: /v2/state/ledger-end answered no offset.`);
  }

  const server = await createReferenceServer(env);
  const route = "http://localhost/api/canton";
  // Deny by default: without a Privy identity token both the GET and a write are refused before the ledger.
  const info = await server.handle(new Request(route));
  if (info.status !== 401) {
    fail(
      `${wiring}: GET /api/canton without a Privy identity answered ${String(info.status)}, not 401.`,
    );
  }
  const unauthenticated = await server.handle(
    new Request(route, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "listParties" }),
    }),
  );
  if (unauthenticated.status !== 401) {
    fail(
      `${wiring}: a write without a Privy identity answered ${String(unauthenticated.status)}, not 401.`,
    );
  }
  console.log(
    `${wiring}: ledger reachable (ledger end ${String((end as { offset: unknown }).offset)}), unauthenticated GET and write refused.`,
  );
}

const only = WIRINGS.filter(
  (wiring) => argv[2] === undefined || argv[2] === wiring,
);
if (only.length === 0) {
  console.error("usage: localnet-smoke.ts [wallet-sdk|node-sdk]");
  exit(2);
}
let failed = false;
for (const wiring of only) {
  try {
    await smoke(wiring);
  } catch (error) {
    failed = true;
    console.error(
      `${wiring}: ${error instanceof Error ? error.message : "failed"}`,
    );
  }
}
exit(failed ? 1 : 0);
