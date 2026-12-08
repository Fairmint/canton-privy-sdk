/**
 * Runs one organization example: `tsx server/organization/cli.ts one-signer`, `... m-of-n` or `... ownership-proof`
 * (`npm run org:one-signer`, `npm run org:m-of-n`, `npm run org:ownership-proof`).
 */
import { argv, exit } from "node:process";

import { runMultiSignerOrganization } from "./multiSigner.js";
import { runOneSignerOrganization } from "./oneSigner.js";
import { runOrganizationOwnershipProof } from "../../integrations/node-sdk/organizationOwnershipProof.js";

const examples = {
  "one-signer": runOneSignerOrganization,
  "m-of-n": runMultiSignerOrganization,
  "ownership-proof": runOrganizationOwnershipProof,
} as const;

const name = argv[2];
if (name !== "one-signer" && name !== "m-of-n" && name !== "ownership-proof") {
  console.error(
    "Usage: tsx server/organization/cli.ts <one-signer|m-of-n|ownership-proof>",
  );
  exit(2);
}
await examples[name]((line) => {
  console.log(line);
});
