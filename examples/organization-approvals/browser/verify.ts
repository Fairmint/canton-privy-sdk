/**
 * The member's side of an organization approval, step 1: fetch the proposal and check it in the browser.
 *
 * The app's server proposes (`server.organization(spec).proposeTransaction()`) and returns a ticket. The member does
 * not trust it. `verifyCantonPrivyOrganizationTicket` recomputes the hash from the ticket's own bytes, compares it with
 * the hash of the Privy intent the member is about to approve, and reads the transaction back as the command it runs.
 * Whatever it returns is what the approval signs.
 */
import {
  verifyCantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationIntent,
  type CantonPrivyOrganizationTicketCheck,
} from "@fairmint/canton-privy-sdk/browser";

/**
 * What the example's server (`server.ts`, owned by H3) answers for `GET <api>/proposals/<id>`.
 * TODO(H3): confirm the route and these field names against `server.ts`.
 */
export interface ProposalView {
  /** The ticket `proposeTransaction()` returned, as JSON. Untrusted. */
  readonly ticket: unknown;
  /** The organization wallet's Privy id and its party, as the app knows them. */
  readonly walletId: string;
  readonly partyId: string;
  /**
   * What to sign: the output of `server.organization(spec).approvalRequest(ticket)`, as JSON.
   * TODO(H3): confirm the method name and that the server returns it with the proposal.
   */
  readonly approvalRequest: unknown;
  /**
   * The Privy intent, as the server read it from Privy. A production page reads the intent from Privy itself (the
   * server that built the proposal is the party being checked). The example relays it to stay small.
   */
  readonly intent: CantonPrivyOrganizationIntent;
}

/** Fetches a proposal with the member's Privy access token. */
export async function loadProposal(
  api: string,
  proposalId: string,
  accessToken: string,
  fetchImpl: typeof fetch = fetch,
): Promise<ProposalView> {
  const response = await fetchImpl(
    `${api}/proposals/${encodeURIComponent(proposalId)}`,
    { headers: { authorization: `Bearer ${accessToken}` } },
  );
  if (!response.ok) {
    throw new Error(`The server refused the proposal (${response.status}).`);
  }
  return (await response.json()) as ProposalView;
}

/**
 * Checks the proposal. Throws `CantonPrivyError` (`SIGNER_PARTY_MISMATCH`, `INVALID_SIGNING_REQUEST` or
 * `SIGNING_REQUEST_EXPIRED`) when the ticket is not what the intent signs. Show `description.lines` to the member in
 * full, then let them approve.
 */
export function verifyProposal(
  proposal: ProposalView,
): Promise<CantonPrivyOrganizationTicketCheck> {
  return verifyCantonPrivyOrganizationTicket({
    ticket: proposal.ticket,
    intent: proposal.intent,
    walletId: proposal.walletId,
    partyId: proposal.partyId,
  });
}
