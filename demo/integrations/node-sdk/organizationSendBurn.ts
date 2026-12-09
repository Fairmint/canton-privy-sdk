/**
 * An organization sends tokens and files a burn (redemption) request. A send waits for the members' approval and then
 * for the receiver to accept, so its deadline must cover both: `org.deadline({ type: "transfer" })` gives the
 * `executeBefore` to build with and the approval window (`ttlMs`) that still leaves an hour to settle after it. node-sdk
 * builds the command with that deadline, and the SDK checks the proposal names it. Whom to pay and how much is the
 * members' decision: the app adds no rule of its own. The burn request is then cancelled.
 *
 * Run it with `npm run org:send-burn`.
 */
import { isCantonPrivyError } from "@fairmint/canton-privy-sdk";

import {
  createAllocatedOrganization,
  executeTransaction,
} from "../../server/organization/approvals.js";
import {
  OrganizationApp,
  type OrgAuth,
} from "../../server/organization/organizationApp.js";
import { installSimulatedNetwork } from "../../server/simulatedNetwork.js";
import { SIM_ALICE, SIM_INSTRUMENT } from "../../server/simulatedRegistry.js";
import {
  organizationTokenWallet,
  proposeTokenAction,
} from "./organizationWallet.js";

const HOUR = 60 * 60_000;
const ALICE: OrgAuth = { userId: "did:privy:alice" };
const BOB: OrgAuth = { userId: "did:privy:bob" };
const CAROL: OrgAuth = { userId: "did:privy:carol" };

export interface SendBurnResult {
  /** The members' approval window and the offer's deadline it leaves room for. */
  readonly transfer: { readonly ttlMs: number; readonly executeBefore: Date };
  /** The outgoing offer node-sdk reads after the send executed. */
  readonly outgoing: {
    readonly receiver: string;
    readonly amount: string;
    readonly executeBefore: string;
  };
  /** A deadline that leaves too little time to settle: the SDK's error code. */
  readonly deadlineTooSoon: string;
  readonly burnReference: string;
  /** Spendable after the send (60 offered), after the burn request (25 locked) and after it was cancelled. */
  readonly available: {
    readonly afterSend: string;
    readonly afterBurn: string;
    readonly afterCancel: string;
  };
}

export async function runOrganizationSendBurn(
  log: (line: string) => void = () => {},
): Promise<SendBurnResult> {
  const app = await OrganizationApp.create();
  const uninstall = installSimulatedNetwork(() => app.ledger);
  try {
    const org = await createAllocatedOrganization(app, {
      organizationId: "acme",
      members: [ALICE, BOB, CAROL],
      threshold: 2,
    });
    const mint = await proposeTokenAction({
      app,
      org,
      proposer: ALICE,
      action: {
        type: "acceptMintOffer",
        mintOfferCid: app.offerMint(org, 250).contractId,
      },
    });
    await executeTransaction(app, org, mint, [ALICE, BOB]);
    const wallet = organizationTokenWallet(app, org, ALICE);
    const available = async () =>
      (await wallet.loadState()).balances.find(
        (balance) => balance.instrumentId.id === SIM_INSTRUMENT.id,
      )?.unlocked ?? "0";
    log(`Acme holds ${await available()} DEMO.`);

    // 1. The deadline: the longest approval window, then node-sdk's 24 hours for the receiver to accept.
    const transfer = app
      .organization(org, ALICE)
      .deadline({ type: "transfer" });
    log(
      `Send: members have ${(transfer.ttlMs / HOUR).toFixed(1)} hours to approve; the offer runs until ${transfer.executeBefore.toISOString()}.`,
    );
    const sent = await proposeTokenAction({
      app,
      org,
      proposer: ALICE,
      action: {
        type: "transfer",
        request: {
          receiver: SIM_ALICE,
          instrumentId: SIM_INSTRUMENT,
          amount: "60",
          memo: "Invoice 2026-118",
          executeBefore: transfer.executeBefore,
        },
      },
      ttlMs: transfer.ttlMs,
    });
    await executeTransaction(app, org, sent, [BOB, CAROL]);
    const [outgoing] = (await wallet.loadState()).transferOffers.outgoing;
    if (outgoing === undefined) throw new Error("Expected an outgoing offer.");
    log(
      `Sent: an offer of ${outgoing.amount} to ${outgoing.receiver}, until ${outgoing.executeBefore}.`,
    );
    const afterSend = await available();

    // 2. A deadline that leaves less than a minute of approval and then an hour to settle is refused before Privy is
    //    asked: the offer could expire before it settles.
    let deadlineTooSoon = "allowed";
    try {
      app.organization(org, ALICE).deadline({
        type: "transfer",
        executeBefore: new Date(Date.now() + 30 * 60_000),
      });
    } catch (error) {
      deadlineTooSoon = isCantonPrivyError(error) ? error.code : "thrown";
    }
    log(`Refused: a 30-minute deadline (${deadlineTooSoon}).`);

    // 3. A burn request: its own deadline (7 days after the window by default) and a reference the app keeps, to find
    //    the request after an unknown outcome before it files another.
    const burnDeadline = app
      .organization(org, ALICE)
      .deadline({ type: "burn.request" });
    const reference = "acme-redemption-0001";
    const burn = await proposeTokenAction({
      app,
      org,
      proposer: ALICE,
      action: {
        type: "requestBurn",
        instrumentId: SIM_INSTRUMENT,
        amount: "25",
        reference,
        executeBefore: burnDeadline.executeBefore,
      },
      ttlMs: burnDeadline.ttlMs,
    });
    await executeTransaction(app, org, burn, [ALICE, CAROL]);
    const [request] = (await wallet.loadState()).burnRequests;
    if (request?.reference !== reference) {
      throw new Error("Expected the burn request.");
    }
    log(`Burn request ${request.reference} filed for ${request.amount}.`);
    const afterBurn = await available();

    // 4. The members change their minds: cancelling it returns the amount.
    const cancel = await proposeTokenAction({
      app,
      org,
      proposer: BOB,
      action: { type: "cancelBurnRequest", burnRequestCid: request.contractId },
    });
    await executeTransaction(app, org, cancel, [BOB, CAROL]);
    const afterCancel = await available();
    log(`Cancelled: Acme can spend ${afterCancel} DEMO again.`);

    return {
      transfer,
      outgoing: {
        receiver: outgoing.receiver,
        amount: outgoing.amount,
        executeBefore: outgoing.executeBefore,
      },
      deadlineTooSoon,
      burnReference: request.reference,
      available: { afterSend, afterBurn, afterCancel },
    };
  } finally {
    uninstall();
  }
}
