/**
 * An organization accepting a CNTN mint offer: the organization token wallet builds the action with node-sdk's wallet
 * (no template ID in the app), prepares it as a proposal, and the app opens its Privy intent. The members then approve
 * it like any proposal.
 */
import type { CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
import {
  createNodeSdkCantonPrivyOrganizationTokenWallet,
  type CantonPrivyOrganizationProposalSummary,
} from "@fairmint/canton-privy-sdk/node-sdk";

import { createSimulatedRegistry } from "../simulatedRegistry.js";
import {
  ORG_ACTIONS,
  type OrgAuth,
  type OrganizationApp,
  type OrganizationRecord,
} from "./organizationApp.js";

/** Proposes accepting the organization's first mint offer, for `proposer`, and opens the Privy intent. */
export async function proposeAcceptMintOffer(input: {
  readonly app: OrganizationApp;
  readonly org: OrganizationRecord;
  readonly proposer: OrgAuth;
}): Promise<{
  readonly ticket: CantonPrivyOrganizationTicket;
  readonly summary: CantonPrivyOrganizationProposalSummary;
  readonly locks: readonly string[];
}> {
  const { app, proposer } = input;
  const tokenWallet = await createNodeSdkCantonPrivyOrganizationTokenWallet({
    server: app.server,
    wallet: app.wallet(input.org),
    partyId: input.org.partyId,
    auth: proposer,
    actions: ORG_ACTIONS,
    network: "devnet",
    // The simulated DA registry. Production leaves `registry` out: node-sdk calls DA's own for the network.
    registry: createSimulatedRegistry(),
  });
  const [offer] = (await tokenWallet.loadState()).mintOffers;
  if (!offer) throw new Error("The organization has no mint offer.");

  // No Privy write yet: node-sdk builds the accept, the SDK checks it is exactly that, and the server prepares it.
  const { draft, summary, locks } = await tokenWallet.propose({
    type: "mintOffer.accept",
    mintOfferCid: offer.contractId,
  });
  // A real app stores the draft, its summary and one lock row per key here, in one database transaction.
  const opened = await app
    .organization(input.org)
    .openIntent({ caller: proposer, draft });
  // Store the ticket with the proposal: plain JSON, no secret.
  return { ticket: opened.ticket, summary, locks };
}
