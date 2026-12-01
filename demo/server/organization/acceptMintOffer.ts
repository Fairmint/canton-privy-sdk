/**
 * An organization accepting a CNTN mint offer: the app builds the accept command (any Ledger API client's builder
 * would do; here the command a token wallet sends, with the simulated registry's empty choice context), prepares it as
 * a proposal, and opens its Privy intent. The members then approve it like any proposal. The server's command policy
 * and the wallet's policy (`ORG_ACTIONS`) check it is exactly a declared action for the organization's own party.
 */
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
import type { CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";

import { DA_TEMPLATES } from "../simulatedRegistry.js";
import type {
  OrgAuth,
  OrganizationApp,
  OrganizationRecord,
} from "./organizationApp.js";

const HOUR = 60 * 60_000;

/** What the proposal shows the members, and the app's lock keys for it (one row per key, in the app's database). */
export interface MintAcceptSummary {
  readonly title: string;
  readonly contractId: string;
}

/** `MintOffer_Accept` on `contractId`, with the registry's (here empty) choice context. */
export function mintOfferAcceptCommand(contractId: string): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: DA_TEMPLATES.mintOffer,
      contractId,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

/** Proposes accepting `offer` for `proposer`, and opens the Privy intent. */
export async function proposeAcceptMintOffer(input: {
  readonly app: OrganizationApp;
  readonly org: OrganizationRecord;
  readonly proposer: OrgAuth;
  readonly offer: { readonly contractId: string };
}): Promise<{
  readonly ticket: CantonPrivyOrganizationTicket;
  readonly summary: MintAcceptSummary;
  readonly locks: readonly string[];
}> {
  const { app, proposer, offer } = input;
  // No Privy write yet: the server prepares the command and the wallet's policy checks it.
  const draft = await app.organization(input.org).prepareTransaction({
    caller: proposer,
    command: mintOfferAcceptCommand(offer.contractId),
    // Well inside the offer's own 24-hour deadline.
    ttlMs: 12 * HOUR,
  });
  const summary = { title: "Accept mint offer", contractId: offer.contractId };
  const locks = [`contract:${offer.contractId}`];
  // A real app stores the draft, its summary and one lock row per key here, in one database transaction.
  const opened = await app
    .organization(input.org)
    .openIntent({ caller: proposer, draft });
  // Store the ticket with the proposal: plain JSON, no secret.
  return { ticket: opened.ticket, summary, locks };
}
