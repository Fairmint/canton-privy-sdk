/**
 * An organization changes its members and threshold while a proposal is still waiting. Acme starts 2 of 3 (Alice, Bob,
 * Carol); Alice proposes accepting a mint offer and approves it. Before Bob does, the members move to 3 of 4 (Carol
 * leaves; Dave and Erin join): the current signers approve that change, Privy applies it, and the SDK reports the
 * intents it superseded. The waiting proposal can never execute now (it was opened under the old signers); the app finds
 * it by its intent ID in its own records, builds it again and proposes it to the new signers, three of whom approve.
 * The wallet, its key and its party never change.
 *
 * Run it with `npm run org:signers`.
 */
import type { WalletPrepareAction } from "@fairmint/canton-node-sdk/wallets";
import type {
  CantonPrivyOrganizationStatus,
  CantonPrivyOrganizationTicket,
} from "@fairmint/canton-privy-sdk/server";

import {
  approveInTurn,
  createAllocatedOrganization,
} from "../../server/organization/approvals.js";
import {
  OrganizationApp,
  type OrgAuth,
} from "../../server/organization/organizationApp.js";
import { installSimulatedNetwork } from "../../server/simulatedNetwork.js";
import { proposeTokenAction } from "./organizationWallet.js";

const HOUR = 60 * 60_000;
const ALICE: OrgAuth = { userId: "did:privy:alice" };
const BOB: OrgAuth = { userId: "did:privy:bob" };
const CAROL: OrgAuth = { userId: "did:privy:carol" };
const DAVE: OrgAuth = { userId: "did:privy:dave" };
const ERIN: OrgAuth = { userId: "did:privy:erin" };

/** The app's record of a pending proposal: what it means, so it can be proposed again (a table in a real app). */
interface PendingProposal {
  readonly action: WalletPrepareAction;
  readonly ticket: CantonPrivyOrganizationTicket;
}

export interface SignersChangeResult {
  readonly partyIdBefore: string;
  readonly partyIdAfter: string;
  readonly signersAfter: {
    readonly userIds: readonly string[];
    readonly threshold: number;
  };
  /** The waiting proposal's intent was among those the change superseded. */
  readonly supersededTheWaitingProposal: boolean;
  /** The superseded proposal's status afterwards. */
  readonly oldProposal: CantonPrivyOrganizationStatus;
  /** The re-proposed one after two of the new signers approved: still pending, 2 of 3. */
  readonly reproposedAfterTwo: CantonPrivyOrganizationStatus;
  /** And after the third. */
  readonly reproposed: CantonPrivyOrganizationStatus;
}

export async function runOrganizationSignersChange(
  log: (line: string) => void = () => {},
): Promise<SignersChangeResult> {
  const app = await OrganizationApp.create();
  const uninstall = installSimulatedNetwork(() => app.ledger);
  try {
    const org = await createAllocatedOrganization(app, {
      organizationId: "acme",
      members: [ALICE, BOB, CAROL],
      threshold: 2,
    });
    const partyIdBefore = org.partyId;
    const pending = new Map<string, PendingProposal>();
    const propose = async (proposer: OrgAuth, action: WalletPrepareAction) => {
      const ticket = await proposeTokenAction({
        app,
        org,
        proposer,
        action,
        ttlMs: 12 * HOUR,
      });
      if (ticket.kind !== "transaction")
        throw new Error("Expected a transaction.");
      pending.set(ticket.intentId, { action, ticket });
      return ticket;
    };

    // 1. Alice proposes accepting a mint offer and approves it: 1 of 2, waiting for Bob.
    const offer = app.offerMint(org, 500);
    const waiting = await propose(ALICE, {
      type: "acceptMintOffer",
      mintOfferCid: offer.contractId,
    });
    await approveInTurn(app, org, waiting, [ALICE]);
    log("Alice proposed accepting 500 DEMO and approved it: 1 of 2.");

    // 2. Meanwhile Alice proposes the new members and threshold (the whole end state), and two current signers approve.
    //    The app's signer policy (organizationApp.ts) keeps a backup: more members than the threshold.
    const change = await app.organization(org, ALICE).propose({
      kind: "signers",
      to: {
        threshold: 3,
        userIds: [ALICE.userId, BOB.userId, DAVE.userId, ERIN.userId],
      },
      ttlMs: 72 * HOUR,
    });
    const changed = await approveInTurn(app, org, change, [ALICE, BOB]);
    if (changed.state !== "executed" || changed.kind !== "signers") {
      throw new Error("Expected the change.");
    }
    // Store the new signers only now that the SDK reports the change executed.
    app.adoptSigners(org, changed.keyQuorum);
    log(
      `Signers are now ${changed.keyQuorum.userIds.join(", ")}, ${String(changed.keyQuorum.threshold)} of ${String(changed.keyQuorum.userIds.length)}; it superseded ${String(changed.supersededIntentIds.length)} intent(s).`,
    );

    // 3. Each superseded intent the app proposed: it can never execute (adopting the change rejected it at Privy, and
    //    the backend refuses an operation prepared under other signers), so build it again and propose it to the new
    //    signers. Match by `supersededIntentIds`, not by the old proposal's status.
    const oldProposal = await app.organization(org, ALICE).status(waiting);
    let reproposed: CantonPrivyOrganizationTicket | undefined;
    for (const intentId of changed.supersededIntentIds) {
      const record = pending.get(intentId);
      if (record === undefined) continue;
      pending.delete(intentId);
      reproposed = await propose(ALICE, record.action);
    }
    if (reproposed === undefined) {
      throw new Error("Expected the waiting proposal to be superseded.");
    }
    log(`The old proposal is ${oldProposal.state}; Alice proposed it again.`);

    // 4. Three of the four new signers approve.
    const reproposedAfterTwo = await approveInTurn(app, org, reproposed, [
      ALICE,
      DAVE,
    ]);
    const done = await approveInTurn(app, org, reproposed, [ERIN]);
    log(`Alice, Dave and Erin approved: ${done.state}.`);

    return {
      partyIdBefore,
      partyIdAfter: org.partyId,
      signersAfter: {
        userIds: changed.keyQuorum.userIds,
        threshold: changed.keyQuorum.threshold,
      },
      supersededTheWaitingProposal: changed.supersededIntentIds.includes(
        waiting.intentId,
      ),
      oldProposal,
      reproposedAfterTwo,
      reproposed: done,
    };
  } finally {
    uninstall();
  }
}
