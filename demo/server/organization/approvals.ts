/**
 * Shared steps of the organization examples: members approving a proposal one after the other, each with their own
 * access token, and an organization created with its party allocated. Each member's approval is a separate call in a
 * real app (their own request, often hours apart); here they run in turn.
 */
import type {
  CantonPrivyOrganizationStatus,
  CantonPrivyOrganizationTicket,
} from "@fairmint/canton-privy-sdk/server";

import type {
  OrgAuth,
  OrganizationApp,
  OrganizationRecord,
} from "./organizationApp.js";

const HOUR = 60 * 60_000;

/** Each member approves `ticket` in turn, with a fresh access token; the last answer (executed once the threshold is met). */
export async function approveInTurn(
  app: OrganizationApp,
  org: OrganizationRecord,
  ticket: CantonPrivyOrganizationTicket,
  members: readonly OrgAuth[],
): Promise<CantonPrivyOrganizationStatus> {
  let status: CantonPrivyOrganizationStatus | undefined;
  for (const member of members) {
    status = await app.organization(org, member).approve(ticket, {
      userId: member.userId,
      jwt: app.privy.signIn(member.userId),
    });
  }
  if (status === undefined) throw new Error("No member approved.");
  return status;
}

/** Approves in turn and requires the proposal to have executed as a transaction: its update ID. */
export async function executeTransaction(
  app: OrganizationApp,
  org: OrganizationRecord,
  ticket: CantonPrivyOrganizationTicket,
  members: readonly OrgAuth[],
): Promise<string> {
  const status = await approveInTurn(app, org, ticket, members);
  if (status.state !== "executed" || status.kind !== "transaction") {
    throw new Error(`Expected execution, got ${status.state}.`);
  }
  return status.updateId;
}

/** Creates an organization of `members` with `threshold`, and allocates its party with the first `threshold` members' approvals. */
export async function createAllocatedOrganization(
  app: OrganizationApp,
  input: {
    readonly organizationId: string;
    readonly members: readonly OrgAuth[];
    readonly threshold: number;
  },
): Promise<OrganizationRecord> {
  const org = await app.createOrganization({
    organizationId: input.organizationId,
    displayName: input.organizationId,
    partyHint: input.organizationId,
    userIds: input.members.map((member) => member.userId),
    threshold: input.threshold,
  });
  const [proposer] = input.members;
  if (proposer === undefined) throw new Error("No members.");
  const ticket = await app.organization(org, proposer).propose({
    kind: "party",
    partyHint: org.partyHint,
    ttlMs: 24 * HOUR,
  });
  const party = await approveInTurn(
    app,
    org,
    ticket,
    input.members.slice(0, input.threshold),
  );
  if (party.state !== "executed" || party.kind !== "party") {
    throw new Error("Expected the party.");
  }
  return org;
}
