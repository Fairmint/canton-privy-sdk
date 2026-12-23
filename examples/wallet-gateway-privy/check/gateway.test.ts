/**
 * Runs the built Gateway (.gateway) with the config that scripts/write-config.ts writes from the LocalNet template,
 * against the servers in fakes.ts: no participant and no Privy. It covers the wiring patch and the driver as the
 * Gateway runs them. The Gateway is driven through its own HTTP APIs, as its web page and dapp-sdk do.
 *
 *   npm run gateway:check
 */
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { generateP256KeyPair } from "@privy-io/node";
import { afterAll, beforeAll, expect, test } from "vitest";

import { createEd25519Key } from "../../../test/support/index.js";
import { APP_ID, APP_SECRET } from "../../../test/support/privy-api.js";
import { noteCreateCommand } from "../../devnet-reference/src/note-commands.js";
import {
  LEDGER_SECRET,
  LEDGER_USER,
  startFakeLedger,
  startFakePrivy,
} from "./fakes.js";

const PORT = 3939;
const PAGE = "http://localhost:5173";
const example = fileURLToPath(new URL("..", import.meta.url));
const folder = mkdtempSync(join(tmpdir(), "wallet-gateway-privy-"));
const key = await createEd25519Key();
const privy = await startFakePrivy(key);
const ledger = await startFakeLedger(key);

let gateway: ChildProcess | undefined;
let output = "";
let token = "";
const authorizationKey = (await generateP256KeyPair()).privateKey;

async function call<T>(
  api: "user" | "dapp",
  method: string,
  params?: unknown,
): Promise<T> {
  const response = await fetch(
    `http://127.0.0.1:${String(PORT)}/api/v0/${api}`,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: PAGE,
        ...(token === "" ? {} : { authorization: `Bearer ${token}` }),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    },
  );
  const answer = (await response.json()) as { result?: T; error?: unknown };
  if (answer.result === undefined) {
    throw new Error(`${method}: ${JSON.stringify(answer.error)}`);
  }
  return answer.result;
}

beforeAll(async () => {
  const env = {
    PATH: process.env["PATH"],
    PRIVY_API_BASE_URL: privy.url,
    PRIVY_APP_ID: APP_ID,
    PRIVY_APP_SECRET: APP_SECRET,
    PRIVY_AUTHORIZATION_KEY: authorizationKey,
    LEDGER_API_URL: ledger.url,
    LEDGER_AUDIENCE: "https://canton.network.global",
    LEDGER_USER_ID: LEDGER_USER,
    LEDGER_SHARED_SECRET: LEDGER_SECRET,
  };
  const config = join(folder, "config.json");
  await promisify(execFile)(
    join(example, "node_modules/.bin/tsx"),
    ["scripts/write-config.ts", "localnet", config],
    { cwd: example, env },
  );
  for (const secret of [APP_SECRET, authorizationKey, LEDGER_SECRET]) {
    expect(readFileSync(config, "utf8")).not.toContain(`"${secret}"`);
  }
  gateway = spawn(
    process.execPath,
    [
      join(example, ".gateway/wallet-gateway/remote/dist/index.js"),
      ...["-c", config, "-p", String(PORT), "-f", "json"],
    ],
    { cwd: folder, env },
  );
  gateway.stdout?.on("data", (chunk) => (output += String(chunk)));
  gateway.stderr?.on("data", (chunk) => (output += String(chunk)));
  for (;;) {
    if (gateway.exitCode !== null) throw new Error(`Gateway exited: ${output}`);
    const ready = await fetch(`http://127.0.0.1:${String(PORT)}/readyz`).catch(
      () => null,
    );
    if (ready?.ok) break;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  ({ accessToken: token } = await call<{ accessToken: string }>(
    "user",
    "selfSignedAccessToken",
    {
      networkId: "canton:localnet",
      clientId: LEDGER_USER,
      clientSecret: LEDGER_SECRET,
    },
  ));
  await call("user", "addSession", {
    networkId: "canton:localnet",
    origin: PAGE,
  });
}, 60_000);

afterAll(async () => {
  gateway?.kill();
  await Promise.all([privy.close(), ledger.close()]);
  rmSync(folder, { recursive: true });
});

test("the LocalNet config registers the Privy provider", async () => {
  const { signingProviders } = await call<{
    signingProviders: { id: string }[];
  }>("user", "listSigningProviders");
  expect(signingProviders.map(({ id }) => id)).toEqual(["privy"]);
});

test("creates a party, then prepares, signs and executes a note", async () => {
  const { wallet } = await call<{
    wallet: { partyId: string; status: string; signingProviderId: string };
  }>("user", "createWallet", {
    partyHint: "alice",
    signingProviderId: "privy",
    primary: true,
  });
  expect(wallet).toMatchObject({
    partyId: key.partyId,
    status: "allocated",
    signingProviderId: "privy",
  });

  const command = noteCreateCommand(wallet.partyId, "hello");
  const { userUrl } = await call<{ userUrl: string }>(
    "dapp",
    "prepareExecute",
    { commands: [command], actAs: [wallet.partyId] },
  );
  expect(ledger.submissions).toEqual([
    expect.objectContaining({
      commands: [command],
      actAs: [wallet.partyId],
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    }),
  ]);
  // The approval page the Gateway opens; nothing is signed before the user approves there.
  const signatures = () => privy.api.calls("POST", /\/raw_sign$/u).length;
  expect(signatures()).toBe(1); // The party's topology.
  const transactionId = new URL(userUrl).searchParams.get("transactionId");
  const approval = { transactionId, partyId: wallet.partyId };
  expect(await call("user", "sign", approval)).toMatchObject({
    status: "signed",
  });
  expect(signatures()).toBe(2);
  expect(await call("user", "execute", approval)).toMatchObject({
    updateId: ledger.executed[0],
  });
});

test("the log holds neither Privy secret", () => {
  expect(output).toContain("Wallet Gateway UI available");
  expect(output).not.toContain(APP_SECRET);
  expect(output).not.toContain(authorizationKey);
});
