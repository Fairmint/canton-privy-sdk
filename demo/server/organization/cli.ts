/**
 * Runs one organization example: `tsx server/organization/cli.ts <name>` (`npm run org:<name>`), with these names.
 */
import { argv, exit } from "node:process";

import { runMultiSignerOrganization } from "./multiSigner.js";
import { runOneSignerOrganization } from "./oneSigner.js";
import { runOrganizationOwnershipProof } from "../../integrations/node-sdk/organizationOwnershipProof.js";
import { runOrganizationSendBurn } from "../../integrations/node-sdk/organizationSendBurn.js";
import { runOrganizationSignersChange } from "../../integrations/node-sdk/organizationSignersChange.js";
import { runOrganizationState } from "../../integrations/node-sdk/organizationState.js";
import { runOrganizationTokenActions } from "../../integrations/node-sdk/organizationTokenActions.js";

const examples = {
  "one-signer": runOneSignerOrganization,
  "m-of-n": runMultiSignerOrganization,
  state: runOrganizationState,
  "token-actions": runOrganizationTokenActions,
  "send-burn": runOrganizationSendBurn,
  signers: runOrganizationSignersChange,
  "ownership-proof": runOrganizationOwnershipProof,
} as const;

const name = argv[2];
if (name === undefined || !Object.hasOwn(examples, name)) {
  console.error(
    `Usage: tsx server/organization/cli.ts <${Object.keys(examples).join("|")}>`,
  );
  exit(2);
}
await examples[name as keyof typeof examples]((line) => {
  console.log(line);
});
