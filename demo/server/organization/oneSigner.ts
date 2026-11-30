/**
 * A one-signer organization: one member approves everything alone. It works, and it is discouraged: the party's key
 * can never be rotated, so the one member losing their login loses the wallet, its party and everything it holds. The
 * example ends by adding a backup signer, keeping the same wallet and party.
 *
 * Run it with `npm run org:one-signer`.
 */
import {
  approveCantonPrivyOrganizationParty,
  approveCantonPrivyOrganizationSigners,
  approveCantonPrivyOrganizationTransaction,
  proposeCantonPrivyOrganizationParty,
  proposeCantonPrivyOrganizationSigners,
} from "@fairmint/canton-privy-sdk/server";

import type { SimulationState } from "../simulationService.js";
import { proposeAcceptMintOffer } from "./acceptMintOffer.js";
import { checkPartyTicketInBrowser } from "./memberBrowser.js";
import { OrganizationApp, type OrgAuth } from "./organizationApp.js";

const HOUR = 60 * 60_000;
const ALICE: OrgAuth = { userId: "did:privy:alice" };
const BOB: OrgAuth = { userId: "did:privy:bob" };

export interface OneSignerResult {
  readonly partyId: string;
  readonly mintAccepted: { readonly updateId: string; readonly title: string };
  readonly signersAfter: readonly string[];
  readonly partyIdAfterSignerChange: string;
  /** The simulated ledger's token contracts afterwards. */
  readonly tokens: SimulationState["tokens"];
}

export async function runOneSignerOrganization(
  log: (line: string) => void = () => {},
): Promise<OneSignerResult> {
  const app = await OrganizationApp.create();

  // 1. Create the organization: a key quorum of one user (threshold 1), the policy it owns, and its wallet.
  const org = await app.createOrganization({
    organizationId: "acme-solo",
    displayName: "Acme Solo",
    partyHint: "acme-solo",
    userIds: [ALICE.userId],
    threshold: 1,
  });
  log(`Created wallet ${org.walletId}, owned by a 1-of-1 key quorum.`);

  // 2. Propose the organization's party. Nothing is signed yet.
  const proposal = await proposeCantonPrivyOrganizationParty({
    ...app.partyOptions(org, ALICE),
    partyHint: org.partyHint,
    ttlMs: 24 * HOUR,
  });
  if (proposal.status !== "pending") throw new Error("Expected a proposal.");

  // 3. Alice signs in, her browser checks the ticket against Privy's intent, and she approves: the threshold is met,
  //    so the same call gets Privy's signature and allocates the party.
  const aliceToken = app.privy.signIn(ALICE.userId);
  const checked = await checkPartyTicketInBrowser({
    privy: app.privy,
    org,
    ticket: proposal.ticket,
  });
  log(`Alice's browser checked: ${checked.description.title}.`);
  const party = await approveCantonPrivyOrganizationParty({
    ...app.partyOptions(org, ALICE),
    ticket: proposal.ticket,
    approval: { userId: ALICE.userId, jwt: aliceToken },
  });
  if (party.status !== "allocated") throw new Error("Expected the party.");
  log(`Allocated ${party.partyId} (${party.outcome}).`);

  // 4. The registrar offers the organization 100 tokens; Alice proposes accepting it and approves it.
  app.offerMint(org, 100);
  const mint = await proposeAcceptMintOffer({ app, org, proposer: ALICE });
  const accepted = await approveCantonPrivyOrganizationTransaction({
    ...app.organizationOptions(org, ALICE),
    ticket: mint.ticket,
    approval: { userId: ALICE.userId, jwt: aliceToken },
  });
  if (accepted.status !== "executed") throw new Error("Expected execution.");
  log(`${mint.summary.title}: executed as ${accepted.updateId}.`);

  // 5. Add a backup signer (Bob), so one lost login no longer loses the organization. Alice approves it at Privy;
  //    the app stores the new signers only once the SDK reports the change executed.
  const change = await proposeCantonPrivyOrganizationSigners({
    ...app.signersOptions(org, ALICE),
    to: {
      threshold: 1,
      userIds: [ALICE.userId, BOB.userId],
      authorizationPublicKeysDerBase64: [],
    },
    ttlMs: 72 * HOUR,
  });
  const changed = await approveCantonPrivyOrganizationSigners({
    ...app.signersOptions(org, ALICE),
    ticket: change.ticket,
    approval: { userId: ALICE.userId, jwt: aliceToken },
  });
  if (changed.status !== "executed") throw new Error("Expected the change.");
  app.adoptSigners(org, changed.keyQuorum);
  log(
    `Signers are now ${changed.keyQuorum.userIds.join(", ")} (1 of ${String(changed.keyQuorum.userIds.length)}); the party is still ${org.partyId}.`,
  );

  return {
    partyId: party.partyId,
    mintAccepted: { updateId: accepted.updateId, title: mint.summary.title },
    signersAfter: changed.keyQuorum.userIds,
    partyIdAfterSignerChange: org.partyId,
    tokens: app.ledger.getState().tokens,
  };
}
