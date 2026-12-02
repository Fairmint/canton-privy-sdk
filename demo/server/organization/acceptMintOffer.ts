/**
 * An organization accepting a CNTN mint offer: the app builds the accept command (any Ledger API client's builder
 * would do; here the command a token wallet sends, with the simulated registry's empty choice context) and proposes it
 * as its token action, which prepares it and opens its Privy intent. The members then approve it like any proposal.
 * The server's command policy and the wallet's policy (`ORG_ACTIONS`) check it is exactly a declared action for the
 * organization's own party.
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

/** Proposes accepting `offer` for `proposer`: the server prepares it and opens the Privy intent in one call. */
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
  const summary = { title: "Accept mint offer", contractId: offer.contractId };
  const locks = [`contract:${offer.contractId}`];
  // The app says what it means (the action) and passes the one command its builder made: the SDK refuses a command
  // that is not exactly that action for the organization's party, or an action the organization did not declare,
  // before Privy is asked. The server prepares it, the wallet's policy checks it, and the Privy intent is opened.
  const ticket = await app.organization(input.org, proposer).propose({
    kind: "transaction",
    action: { type: "mintOffer.accept", contractId: offer.contractId },
    submission: { commands: [mintOfferAcceptCommand(offer.contractId)] },
    // Well inside the offer's own 24-hour deadline.
    ttlMs: 12 * HOUR,
  });
  // Store the ticket with the proposal, its summary and one lock row per key, in one database transaction: plain JSON,
  // no secret.
  return { ticket, summary, locks };
}
