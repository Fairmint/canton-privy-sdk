/**
 * Runs one organization example: `tsx server/organization/cli.ts one-signer` or `... m-of-n`
 * (`npm run org:one-signer`, `npm run org:m-of-n`).
 */
import { argv, exit } from "node:process";

import { runMultiSignerOrganization } from "./multiSigner.js";
import { runOneSignerOrganization } from "./oneSigner.js";

const examples = {
  "one-signer": runOneSignerOrganization,
  "m-of-n": runMultiSignerOrganization,
} as const;

const name = argv[2];
if (name !== "one-signer" && name !== "m-of-n") {
  console.error("Usage: tsx server/organization/cli.ts <one-signer|m-of-n>");
  exit(2);
}
await examples[name]((line) => {
  console.log(line);
});
