/**
 * An organization takes every CNTN answer and housekeeping action through one path: node-sdk builds the command over
 * a read-only provider (`wallet.prepare`), a member proposes it as its action, and two of three members approve it.
 * Accepting and rejecting mint offers, rejecting an incoming transfer offer, withdrawing an outgoing one, and creating
 * and removing a transfer preapproval. Nothing names a template: the SDK checks each command is exactly the action
 * asked for, for the organization's own party, and the app's declared actions (`app.actions`) allow it.
 *
 * Run it with `npm run org:token-actions`.
 */
import type { WalletPrepareAction } from "@fairmint/canton-node-sdk/wallets";
import type { CantonTokenActionRequest } from "@fairmint/canton-privy-sdk/server";

import {
  createAllocatedOrganization,
  executeTransaction,
} from "../../server/organization/approvals.js";
import {
  OrganizationApp,
  type OrgAuth,
} from "../../server/organization/organizationApp.js";
import { installSimulatedNetwork } from "../../server/simulatedNetwork.js";
import {
  SIM_ALICE,
  SIM_INSTRUMENT,
  SIM_REGISTRAR,
} from "../../server/simulatedRegistry.js";
import {
  organizationTokenWallet,
  proposeTokenAction,
} from "./organizationWallet.js";

const HOUR = 60 * 60_000;
const ALICE: OrgAuth = { userId: "did:privy:alice" };
const BOB: OrgAuth = { userId: "did:privy:bob" };
const CAROL: OrgAuth = { userId: "did:privy:carol" };

export interface TokenActionsResult {
  /** Each action, as its ticket names it, in the order it executed. */
  readonly executed: readonly CantonTokenActionRequest["type"][];
  /** What node-sdk reads afterwards. */
  readonly after: {
    readonly available: string;
    readonly mintOffers: number;
    readonly incoming: number;
    readonly outgoing: number;
    readonly preapprovals: number;
  };
}

export async function runOrganizationTokenActions(
  log: (line: string) => void = () => {},
): Promise<TokenActionsResult> {
  const app = await OrganizationApp.create();
  const uninstall = installSimulatedNetwork(() => app.ledger);
  try {
    const org = await createAllocatedOrganization(app, {
      organizationId: "acme",
      members: [ALICE, BOB, CAROL],
      threshold: 2,
    });
    log(`Acme's party is ${org.partyId}; any two of three members approve.`);

    // The registrar offers two mints, and the simulation's counterparty offers a transfer.
    const welcome = app.offerMint(org, 250);
    const unexpected = app.offerMint(org, 5);
    const gift = app.ledger.faucetIncomingTransfer(org.partyId, 40);
    app.saveRecipient(org, SIM_ALICE);

    const executed: CantonTokenActionRequest["type"][] = [];
    // One member proposes, two approve: every action goes the same way.
    const run = async (
      proposer: OrgAuth,
      action: WalletPrepareAction,
      ttlMs = 12 * HOUR,
    ): Promise<void> => {
      const ticket = await proposeTokenAction({
        app,
        org,
        proposer,
        action,
        ttlMs,
      });
      if (ticket.kind !== "transaction" || ticket.action === undefined) {
        throw new Error("Expected an action proposal.");
      }
      const updateId = await executeTransaction(app, org, ticket, [BOB, CAROL]);
      executed.push(ticket.action);
      log(`${ticket.action}: executed as ${updateId}.`);
    };

    await run(ALICE, {
      type: "acceptMintOffer",
      mintOfferCid: welcome.contractId,
    });
    await run(ALICE, {
      type: "rejectMintOffer",
      mintOfferCid: unexpected.contractId,
    });
    await run(BOB, {
      type: "rejectTransferOffer",
      transferOfferCid: gift.contractId,
    });

    // An outgoing offer to withdraw: sent first (see organizationSendBurn.ts for the deadline), then withdrawn.
    const { executeBefore, ttlMs } = app
      .organization(org, ALICE)
      .deadline({ type: "transfer" });
    await run(
      ALICE,
      {
        type: "transfer",
        request: {
          receiver: SIM_ALICE,
          instrumentId: SIM_INSTRUMENT,
          amount: "20",
          executeBefore,
        },
      },
      ttlMs,
    );
    const sent = await organizationTokenWallet(app, org, ALICE).loadState();
    const [outgoing] = sent.transferOffers.outgoing;
    if (outgoing === undefined) throw new Error("Expected an outgoing offer.");
    await run(CAROL, {
      type: "withdrawTransferOffer",
      transferOfferCid: outgoing.contractId,
    });

    // A preapproval for the registrar's instruments, then removed again.
    await run(ALICE, {
      type: "createTransferPreapproval",
      instrumentAdmin: SIM_REGISTRAR,
    });
    const created = await organizationTokenWallet(app, org, ALICE).loadState();
    const [preapproval] = created.transferPreapprovals;
    if (preapproval === undefined) throw new Error("Expected a preapproval.");
    await run(BOB, {
      type: "removeTransferPreapproval",
      preapprovalCid: preapproval.contractId,
    });

    const state = await organizationTokenWallet(app, org, ALICE).loadState();
    const demo = state.balances.find(
      (balance) => balance.instrumentId.id === SIM_INSTRUMENT.id,
    );
    return {
      executed,
      after: {
        available: demo?.unlocked ?? "0",
        mintOffers: state.mintOffers.length,
        incoming: state.transferOffers.incoming.length,
        outgoing: state.transferOffers.outgoing.length,
        preapprovals: state.transferPreapprovals.length,
      },
    };
  } finally {
    uninstall();
  }
}
