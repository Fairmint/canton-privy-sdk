/**
 * Writes config.json for the Gateway from config/<network>.json. It creates the keys' Privy policy, or finds the one it
 * created before, and reads the participant's ID. Secrets stay in .env: the config names their variables only.
 *
 *   npm run gateway:config -- localnet
 *   npm run gateway:config -- devnet
 *
 * A second argument names another file than config.json.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { argv, env, exit } from "node:process";
import { fileURLToPath } from "node:url";

import { AuthTokenProvider } from "@canton-network/core-wallet-auth";
import {
  createPrivyCantonPolicy,
  privyNodeAuthorizationKey,
} from "@fairmint/canton-privy-sdk/privy-node";
import { PrivyClient } from "@privy-io/node";

import { readLedgerAccessEnv } from "../../devnet-reference/env.js";

const file = (path: string) =>
  fileURLToPath(new URL(`../${path}`, import.meta.url));

function required(name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new Error(`${name} is required (see .env.example).`);
  return value;
}

async function privyPolicyId(): Promise<string> {
  const { publicKeyDer } = await privyNodeAuthorizationKey({
    keyRef: "wallet-gateway",
    privateKey: required("PRIVY_AUTHORIZATION_KEY"),
  });
  const { policyId } = await createPrivyCantonPolicy({
    client: new PrivyClient({
      appId: required("PRIVY_APP_ID"),
      appSecret: required("PRIVY_APP_SECRET"),
    }),
    name: "wallet-gateway",
    owner: { publicKeyDer },
  });
  return policyId;
}

async function participantId(): Promise<string> {
  const { ledgerApiUrl, ledgerAuth } = readLedgerAccessEnv();
  const token = await new AuthTokenProvider(ledgerAuth).getAccessToken();
  const response = await fetch(`${ledgerApiUrl}/v2/parties/participant-id`, {
    headers: { authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    throw new Error(`The participant answered ${String(response.status)}.`);
  }
  const answer = (await response.json()) as { participantId?: unknown };
  if (typeof answer.participantId !== "string") {
    throw new Error("The participant did not answer its ID.");
  }
  return answer.participantId;
}

const network = argv[2];
if (network !== "localnet" && network !== "devnet") {
  console.error("usage: npm run gateway:config -- localnet|devnet");
  exit(2);
}
const template = readFileSync(file(`config/${network}.json`), "utf8");
const computed: Readonly<Record<string, string>> = {
  PARTICIPANT_ID: await participantId(),
  PRIVY_POLICY_ID: await privyPolicyId(),
};
const config = template.replace(/\$\{([A-Z_]+)\}/gu, (_, name: string) =>
  // A JSON string's content, without its quotes.
  JSON.stringify(computed[name] ?? required(name)).slice(1, -1),
);
const output = argv[3] ?? file("config.json");
writeFileSync(output, config);
console.log(
  `Wrote ${output}: participant ${String(computed["PARTICIPANT_ID"])}, Privy policy ${String(computed["PRIVY_POLICY_ID"])}.`,
);
