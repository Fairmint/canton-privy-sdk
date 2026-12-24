/**
 * A Privy server wallet as DA's wallet SDK's external signer: onboard the wallet's party, accept the Amulet offered to
 * it and transfer some of it, every signature approved by the app's policy and verified against the wallet's key. Runs on LocalNet (cn-quickstart) or
 * DevNet with the environment below; prints the party and the update ID.
 *
 *   PRIVY_APP_ID, PRIVY_APP_SECRET, PRIVY_AUTHORIZATION_KEY (the app's P-256 key, PKCS#8 base64),
 *   PRIVY_POLICY_ID (a Privy policy for the wallet: createPrivyCantonPolicy), LEDGER_URL, PARTICIPANT_ID,
 *   REGISTRY_URL, RECIPIENT, AUTH_TOKEN (the ledger user's access token).
 */
import { SDK } from "@canton-network/wallet-sdk";
import { parseCantonTokenCommand } from "@fairmint/canton-privy-sdk";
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

const recipient = env("RECIPIENT");
/** The most Amulet one transfer of this example moves. */
const MAX_AMOUNT = 10;

/**
 * The app's policy, deny by default: it signs its own party's onboarding, and a transaction only when its one command
 * (read from the prepared transaction, never from the caller) accepts a transfer offered to the party, or is a transfer
 * of at most MAX_AMOUNT Amulet from the party to RECIPIENT.
 */
const policy: CantonPrivySignerPolicy = {
  id: "example-treasury-v1",
  privyPolicyIds: [env("PRIVY_POLICY_ID")],
  async authorize(intent) {
    if (intent.kind === "party" && intent.partyHint === "treasury") {
      return { allow: true, decisionId: `party:${intent.partyId}` };
    }
    if (intent.kind === "transaction" && intent.commands.length === 1) {
      const command = parseCantonTokenCommand(intent.commands[0]);
      // Receiving only. A treasury that must refuse some senders or tokens checks the offer here first.
      if (command?.action === "transfer.accept") {
        return { allow: true, decisionId: `tx:${intent.commandId}` };
      }
      if (
        command?.action === "transfer" &&
        command.sender === intent.partyId &&
        command.receiver === recipient &&
        command.instrumentId.id === "Amulet" &&
        Number(command.amount) > 0 &&
        Number(command.amount) <= MAX_AMOUNT
      ) {
        return { allow: true, decisionId: `tx:${intent.commandId}` };
      }
    }
    return { allow: false, reason: "not this example's transfer" };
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

// Accept: a transfer to a party with no preapproval is an offer, and its Amulet is not the party's until accepted.
for (const offer of await sdk.token.v1.transfer.pending(party.partyId)) {
  const { receiver, instrumentId } = offer.interfaceViewValue.transfer;
  if (receiver !== party.partyId || instrumentId.id !== "Amulet") continue;
  const [accept, disclosed] = await sdk.token.v1.transfer.accept({
    transferInstructionCid: offer.contractId,
    registryUrl,
  });
  const accepted = await signer.submit(sdk, {
    partyId: party.partyId,
    commands: [accept],
    disclosedContracts: disclosed,
  });
  console.log("accepted", accepted.updateId);
}

// Transfer: DA's wallet SDK builds the command, the signer checks the prepared transaction and signs it.
const [command, disclosedContracts] = await sdk.token.v1.transfer.create({
  sender: party.partyId,
  recipient,
  amount: "10",
  instrumentId: "Amulet",
  registryUrl,
});
const { updateId } = await signer.submit(sdk, {
  partyId: party.partyId,
  commands: [command],
  disclosedContracts,
});
console.log("update", updateId);
