/**
 * What a member's browser runs before the member approves at Privy: `verifyCantonPrivyOrganizationTicket` checks the
 * ticket the app's server sent (untrusted) against the intent read from Privy, and returns what the approval signs.
 */
import {
  verifyCantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationTicketCheck,
} from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyOrganizationPartyTicket } from "@fairmint/canton-privy-sdk/server";

import { SIM_PARTICIPANT_UID } from "../partyTopology.js";
import type { InMemoryPrivyOrganizations } from "./inMemoryPrivyOrganizations.js";
import type { OrganizationRecord } from "./organizationApp.js";

/**
 * Checks a party proposal's ticket as the member's browser would. The intent comes from Privy (in a real app, Privy's
 * client SDK), and the wallet and party from the organization's own record, never from the server that built the
 * ticket.
 *
 * The simulated participant's prepared transactions carry a placeholder node, so the examples check party tickets
 * only. On a real participant the same call checks a transaction ticket and returns its command (for example the
 * mint offer's accept) and the approval prompt.
 */
export async function checkPartyTicketInBrowser(input: {
  readonly privy: InMemoryPrivyOrganizations;
  readonly org: OrganizationRecord;
  readonly ticket: CantonPrivyOrganizationPartyTicket;
}): Promise<CantonPrivyOrganizationTicketCheck> {
  const intent = await input.privy.getIntent({
    intentId: input.ticket.intentId,
  });
  if (intent.intentType !== "RAW_SIGN") {
    throw new Error("The intent is not a raw-sign intent.");
  }
  return verifyCantonPrivyOrganizationTicket({
    // As JSON from the app's server: untrusted until checked.
    ticket: JSON.parse(JSON.stringify(input.ticket)) as unknown,
    intent: {
      intentId: intent.intentId,
      walletId: intent.walletId,
      hashHex: intent.hashHex,
    },
    walletId: input.org.walletId,
    partyId: input.org.partyId,
    participantUid: SIM_PARTICIPANT_UID,
  });
}
