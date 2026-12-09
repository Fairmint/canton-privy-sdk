/**
 * Uploads examples/daml's DAR to this reference's participant, as the participant user the server uses: runs
 * examples/daml/upload.mjs with that user's access token in its environment only. It reads only `LEDGER_API_URL` and the
 * `LEDGER_*` auth variables of README.md. The token is never printed. The user needs `ParticipantAdmin`: an
 * identity-provider admin cannot upload or vet packages.
 *
 *   npm run note:upload -- ../daml/.daml/dist/canton-privy-note-0.1.0.dar
 */
import { spawnSync } from "node:child_process";
import { argv, env as processEnv, execPath, exit } from "node:process";
import { fileURLToPath } from "node:url";

import { AuthTokenProvider } from "@canton-network/core-wallet-auth";

import { readLedgerAccessEnv } from "../env.js";

const dar = argv[2];
if (dar === undefined) {
  console.error(
    "usage: npm run note:upload -- <path-to-canton-privy-note-0.1.0.dar>",
  );
  exit(2);
}
const env = readLedgerAccessEnv();
const token = await new AuthTokenProvider(env.ledgerAuth).getAccessToken();
const upload = spawnSync(
  execPath,
  [fileURLToPath(new URL("../../daml/upload.mjs", import.meta.url)), dar],
  {
    stdio: "inherit",
    env: {
      ...processEnv,
      CANTON_LEDGER_API_URL: env.ledgerApiUrl,
      CANTON_LEDGER_TOKEN: token,
    },
  },
);
exit(upload.status ?? 1);
