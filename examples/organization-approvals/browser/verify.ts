/**
 * The member's side of an organization approval, step 1: fetch the proposal and check it in the browser.
 *
 * The app's server proposes (`server.organization(spec).propose()`) and returns a ticket and the approval request to
 * sign. The member trusts neither. The page reads the Privy intent from Privy itself, with the member's own access
 * token (`privy-intent.ts`), then `verifyCantonPrivyOrganizationTicket` recomputes the hash from the ticket's own bytes,
 * compares it with that intent's hash and reads the transaction back as the command it runs. Last, the approval request
 * is accepted only if it is exactly that intent's request over that hash. Whatever this returns is what the approval
 * signs.
 */
import {
  verifyCantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationIntentRequest,
  type CantonPrivyOrganizationTicketCheck,
} from "@fairmint/canton-privy-sdk/browser";

import {
  checkApprovalRequest,
  readPrivyIntent,
  type ApprovalRequest,
} from "./privy-intent";

/** What the example's server (`../server.ts`) answers for `GET <api>/proposals/<id>/review`. All of it is untrusted. */
export interface ProposalView {
  /** The ticket `propose()` returned, as JSON. Its `intentId` names the Privy intent to read. */
  readonly ticket: unknown;
  /** The organization wallet's Privy id and its party, as the app knows them. */
  readonly walletId: string;
  readonly partyId: string;
  /** What to sign: the output of `server.organization(spec).approvalRequest(ticket)`, as JSON. */
  readonly approvalRequest: unknown;
}

/** A proposal the page checked: what to show, and the only request it may sign. */
export interface VerifiedProposal {
  readonly check: CantonPrivyOrganizationTicketCheck;
  readonly approvalRequest: ApprovalRequest;
  /** The intent's request as Privy returned it to the member: `signCantonPrivyOrganizationApproval` checks it again. */
  readonly intentRequest: CantonPrivyOrganizationIntentRequest;
}

/**
 * Fetches a proposal to review. `headers` carry the member's Privy access token (`authorization: Bearer`) and identity
 * token (`privy-id-token`): the server's `verifyPrivyRequest` needs both.
 */
export async function loadProposal(
  api: string,
  proposalId: string,
  headers: Readonly<Record<string, string>>,
  fetchImpl: typeof fetch = (input, init) => globalThis.fetch(input, init),
): Promise<ProposalView> {
  const response = await fetchImpl(
    `${api}/proposals/${encodeURIComponent(proposalId)}/review`,
    { headers },
  );
  if (!response.ok) {
    throw new Error(`The server refused the proposal (${response.status}).`);
  }
  return (await response.json()) as ProposalView;
}

/**
 * Checks the proposal against Privy. Throws when Privy does not show this member the ticket's intent as pending, when
 * the ticket is not what that intent signs (`CantonPrivyError`: `SIGNER_PARTY_MISMATCH`, `INVALID_SIGNING_REQUEST` or
 * `SIGNING_REQUEST_EXPIRED`), or when the approval request is not that intent's. Show `check.description.lines` to the
 * member in full, then let them approve `approvalRequest`, and nothing else.
 */
export async function verifyProposal(
  proposal: ProposalView,
  options: {
    readonly appId: string;
    readonly accessToken: string;
    /**
     * The organization's wallet and party as the page is configured (never as the server says): the ticket is checked
     * against these, and a proposal the server presents for another wallet or party is refused.
     */
    readonly organization: {
      readonly walletId: string;
      readonly partyId: string;
    };
    /** The participant that must host a party being created (`name::1220…`), as the page is configured: party tickets. */
    readonly participantUid?: string;
    readonly fetchImpl?: typeof fetch;
    /** The clock, Unix ms (default `Date.now`). */
    readonly now?: () => number;
  },
): Promise<VerifiedProposal> {
  const { organization } = options;
  if (
    proposal.walletId !== organization.walletId ||
    proposal.partyId !== organization.partyId
  ) {
    throw new Error(
      "The proposal is not for this organization's wallet and party.",
    );
  }
  const ticket: unknown = proposal.ticket;
  const intentId =
    typeof ticket === "object" && ticket !== null && "intentId" in ticket
      ? ticket.intentId
      : undefined;
  if (typeof intentId !== "string") {
    throw new Error("The ticket names no Privy intent.");
  }
  // Privy's documented scope for a user token: intents the user created, must approve, or has signed (`PRIVY_API`).
  const fromPrivy = await readPrivyIntent({
    appId: options.appId,
    intentId,
    accessToken: options.accessToken,
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
  });
  const check = await verifyCantonPrivyOrganizationTicket({
    ticket,
    intent: fromPrivy.intent,
    walletId: organization.walletId,
    partyId: organization.partyId,
    ...(options.participantUid === undefined
      ? {}
      : { participantUid: options.participantUid }),
    ...(options.now ? { now: options.now } : {}),
  });
  const approvalRequest = checkApprovalRequest({
    request: proposal.approvalRequest,
    privy: fromPrivy,
    verified: check,
    appId: options.appId,
    ...(options.now ? { now: options.now } : {}),
  });
  return {
    check,
    approvalRequest,
    intentRequest: {
      ...fromPrivy.request,
      ...(fromPrivy.requestExpiry === undefined
        ? {}
        : { requestExpiry: fromPrivy.requestExpiry }),
    },
  };
}
