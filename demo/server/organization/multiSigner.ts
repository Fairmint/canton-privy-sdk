/**
 * A 2-of-3 organization: Alice, Bob and Carol, any two of whom approve. Each approves in their own time (here one
 * after the other); the approval that meets the threshold also signs and submits. Carol leaves and Dave replaces her
 * on the same wallet and party, then Dave and Alice accept a CNTN mint offer.
 *
 * Run it with `npm run org:m-of-n`.
 */
import {
  approveCantonPrivyOrganizationParty,
  approveCantonPrivyOrganizationSigners,
  approveCantonPrivyOrganizationTransaction,
  proposeCantonPrivyOrganizationParty,
  proposeCantonPrivyOrganizationSigners,
  resumeCantonPrivyOrganizationTransaction,
} from "@fairmint/canton-privy-sdk/server";

import type { SimulationState } from "../simulationService.js";
import { proposeAcceptMintOffer } from "./acceptMintOffer.js";
import { checkPartyTicketInBrowser } from "./memberBrowser.js";
import {
  OrganizationApp,
  RESUME_JOB,
  type OrgAuth,
} from "./organizationApp.js";

const HOUR = 60 * 60_000;
const ALICE: OrgAuth = { userId: "did:privy:alice" };
const BOB: OrgAuth = { userId: "did:privy:bob" };
const CAROL: OrgAuth = { userId: "did:privy:carol" };
const DAVE: OrgAuth = { userId: "did:privy:dave" };

export interface MultiSignerResult {
  readonly partyId: string;
  /** Privy's approvals after the first member approved the party: 1 of 2. */
  readonly partyApprovalsAfterFirst: {
    readonly approved: number;
    readonly threshold: number;
  };
  readonly signersAfter: readonly string[];
  readonly partyIdAfterSignerChange: string;
  /** The simulated ledger's token contracts afterwards. */
  readonly tokens: SimulationState["tokens"];
  readonly mintAccepted: { readonly updateId: string; readonly title: string };
}

export async function runMultiSignerOrganization(
  log: (line: string) => void = () => {},
): Promise<MultiSignerResult> {
  const app = await OrganizationApp.create();
  const accessTokens = {
    alice: app.privy.signIn(ALICE.userId),
    bob: app.privy.signIn(BOB.userId),
    dave: app.privy.signIn(DAVE.userId),
  };

  // 1. Create the organization: a 2-of-3 key quorum, the policy it owns, and its wallet.
  const org = await app.createOrganization({
    organizationId: "acme",
    displayName: "Acme",
    partyHint: "acme",
    userIds: [ALICE.userId, BOB.userId, CAROL.userId],
    threshold: 2,
  });
  log(`Created wallet ${org.walletId}, owned by a 2-of-3 key quorum.`);

  // 2. Alice proposes the organization's party. Store the ticket: it is plain JSON with no secret.
  const proposal = await proposeCantonPrivyOrganizationParty({
    ...app.partyOptions(org, ALICE),
    partyHint: org.partyHint,
    ttlMs: 72 * HOUR,
  });
  if (proposal.status !== "pending") throw new Error("Expected a proposal.");
  const { ticket: partyTicket } = proposal;

  // 3. Alice approves (her browser checks the ticket first): pending, 1 of 2.
  await checkPartyTicketInBrowser({
    privy: app.privy,
    org,
    ticket: partyTicket,
  });
  const first = await approveCantonPrivyOrganizationParty({
    ...app.partyOptions(org, ALICE),
    ticket: partyTicket,
    approval: { userId: ALICE.userId, jwt: accessTokens.alice },
  });
  if (first.status !== "pending") throw new Error("Expected pending.");
  const [partyApprovals] = first.approvals;
  if (!partyApprovals) throw new Error("Expected Privy's approvals.");
  log(
    `Alice approved the party: ${String(partyApprovals.approved)} of ${String(partyApprovals.threshold)}.`,
  );

  // 4. Later, Bob signs in and approves: the threshold is met, so his call allocates the party.
  await checkPartyTicketInBrowser({
    privy: app.privy,
    org,
    ticket: partyTicket,
  });
  const party = await approveCantonPrivyOrganizationParty({
    ...app.partyOptions(org, BOB),
    ticket: partyTicket,
    approval: { userId: BOB.userId, jwt: accessTokens.bob },
  });
  if (party.status !== "allocated") throw new Error("Expected the party.");
  log(`Bob approved: allocated ${party.partyId}.`);

  // 5. Carol leaves: Alice proposes Dave in her place (the whole end state), and two current signers approve. The
  //    wallet, its key and its party stay the same; the app adopts the new signers only once the change executed.
  const change = await proposeCantonPrivyOrganizationSigners({
    ...app.signersOptions(org, ALICE),
    to: {
      threshold: 2,
      userIds: [ALICE.userId, BOB.userId, DAVE.userId],
      authorizationPublicKeysDerBase64: [],
    },
    ttlMs: 72 * HOUR,
  });
  await approveCantonPrivyOrganizationSigners({
    ...app.signersOptions(org, ALICE),
    ticket: change.ticket,
    approval: { userId: ALICE.userId, jwt: accessTokens.alice },
  });
  const changed = await approveCantonPrivyOrganizationSigners({
    ...app.signersOptions(org, BOB),
    ticket: change.ticket,
    approval: { userId: BOB.userId, jwt: accessTokens.bob },
  });
  if (changed.status !== "executed") throw new Error("Expected the change.");
  app.adoptSigners(org, changed.keyQuorum);
  log(
    `Signers are now ${changed.keyQuorum.userIds.join(", ")}; the party is still ${org.partyId}.`,
  );

  // 6. The registrar offers the organization 250 tokens. Dave proposes accepting it, Alice approves, and the app's job
  //    sees it pending; Dave's own approval meets the threshold and executes it.
  app.offerMint(org, 250);
  const mint = await proposeAcceptMintOffer({ app, org, proposer: DAVE });
  log(
    `Dave proposed: ${mint.summary.title} (locks: ${mint.locks.join(", ")}).`,
  );
  await approveCantonPrivyOrganizationTransaction({
    ...app.organizationOptions(org, ALICE),
    ticket: mint.ticket,
    approval: { userId: ALICE.userId, jwt: accessTokens.alice },
  });
  const waiting = await resumeCantonPrivyOrganizationTransaction({
    ...app.organizationOptions(org, RESUME_JOB),
    ticket: mint.ticket,
  });
  log(`The resume job sees it ${waiting.status}.`);
  const accepted = await approveCantonPrivyOrganizationTransaction({
    ...app.organizationOptions(org, DAVE),
    ticket: mint.ticket,
    approval: { userId: DAVE.userId, jwt: accessTokens.dave },
  });
  if (accepted.status !== "executed") throw new Error("Expected execution.");
  log(`Dave approved: executed as ${accepted.updateId}.`);

  return {
    partyId: party.partyId,
    partyApprovalsAfterFirst: {
      approved: partyApprovals.approved,
      threshold: partyApprovals.threshold,
    },
    signersAfter: changed.keyQuorum.userIds,
    partyIdAfterSignerChange: org.partyId,
    mintAccepted: { updateId: accepted.updateId, title: mint.summary.title },
    tokens: app.ledger.getState().tokens,
  };
}
