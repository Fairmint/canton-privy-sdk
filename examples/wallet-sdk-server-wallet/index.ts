/**
 * A Privy server wallet as DA's wallet SDK's external signer: onboard the wallet's party and transfer a token, every
 * signature approved by the app's policy and verified against the wallet's key. Runs on LocalNet (cn-quickstart) or
 * DevNet with the environment below; prints the party and the update ID.
 *
 *   PRIVY_APP_ID, PRIVY_APP_SECRET, PRIVY_AUTHORIZATION_KEY (the app's P-256 key, PKCS#8 base64),
 *   PRIVY_POLICY_ID (a Privy policy for the wallet: createPrivyCantonPolicy), LEDGER_URL, PARTICIPANT_ID,
 *   REGISTRY_URL, RECIPIENT, AUTH_TOKEN (the ledger user's access token).
 */
import { SDK } from "@canton-network/wallet-sdk";
import {
  createPrivyCantonSigner,
  type CantonPrivySignerPolicy,
} from "@fairmint/canton-privy-sdk/privy-node";
import { PrivyClient } from "@privy-io/node";

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Set ${name}.`);
  return value;
}

/** The app's policy: this example signs its own party's onboarding and one Amulet transfer, and nothing else. */
const policy: CantonPrivySignerPolicy = {
  id: "example-treasury-v1",
  privyPolicyIds: [env("PRIVY_POLICY_ID")],
  async authorize(intent) {
    if (intent.kind === "party" && intent.partyHint === "treasury") {
      return { allow: true, decisionId: `party:${intent.partyId}` };
    }
    if (intent.kind === "transaction" && intent.commands.length === 1) {
      return { allow: true, decisionId: `tx:${intent.commandId}` };
    }
    return { allow: false, reason: "not this example's" };
  },
};

const signer = await createPrivyCantonSigner({
  client: new PrivyClient({
    appId: env("PRIVY_APP_ID"),
    appSecret: env("PRIVY_APP_SECRET"),
  }),
  authorizationKey: env("PRIVY_AUTHORIZATION_KEY"),
  wallet: { resourceKey: "example/treasury", create: true },
  policy,
  participantId: env("PARTICIPANT_ID"),
});
if (signer.kind !== "key")
  throw new Error("A single-key wallet signs at once.");

const auth = {
  method: "static",
  token: env("AUTH_TOKEN"),
} as const;
const registryUrl = new URL(env("REGISTRY_URL"));
const sdk = await SDK.create({
  auth,
  ledgerClientUrl: env("LEDGER_URL"),
  token: { auth, registries: [registryUrl] },
});

// Onboard: DA's wallet SDK generates the topology, the signer checks and signs it.
const draft = sdk.party.external.create(signer.publicKey.raw, {
  partyHint: "treasury",
});
const party = await draft.execute(
  await signer.signTopology(await draft.topology()),
);
console.log("party", party.partyId);

// Transfer: DA's wallet SDK builds the command, the signer checks the prepared transaction and signs it.
const [command, disclosedContracts] = await sdk.token.transfer.create({
  sender: party.partyId,
  recipient: env("RECIPIENT"),
  amount: "10",
  instrumentId: "Amulet",
  registryUrl,
});
const { updateId } = await signer.submit(sdk, {
  partyId: party.partyId,
  commands: command,
  disclosedContracts,
});
console.log("update", updateId);
