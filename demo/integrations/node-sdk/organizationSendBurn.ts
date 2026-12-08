/**
 * An organization sends tokens and files a burn (redemption) request. A send waits for the members' approval and then
 * for the receiver to accept, so its deadline must cover both: `org.deadline({ type: "transfer" })` gives the
 * `executeBefore` to build with and the approval window (`ttlMs`) that still leaves an hour to settle after it. node-sdk
 * builds the command with that deadline, and the SDK checks the proposal names it. The app's send policy
 * (`ORG_MAX_AMOUNT`, saved recipients only) refuses the rest before Privy is asked. The burn request is then cancelled.
 *
 * Run it with `npm run org:send-burn`.
 */
import { isCantonPrivyError } from "@fairmint/canton-privy-sdk";

import {
  createAllocatedOrganization,
  executeTransaction,
} from "../../server/organization/approvals.js";
import {
  ORG_MAX_AMOUNT,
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
const STRANGER = `stranger::1220${"d4".repeat(32)}`;

export interface SendBurnResult {
  /** The members' approval window and the offer's deadline it leaves room for. */
  readonly transfer: { readonly ttlMs: number; readonly executeBefore: Date };
  /** The outgoing offer node-sdk reads after the send executed. */
  readonly outgoing: {
    readonly receiver: string;
    readonly amount: string;
    readonly executeBefore: string;
  };
  /** The refusals, by what was asked: the SDK's error code. */
  readonly refused: {
    readonly overCap: string;
    readonly unsavedRecipient: string;
    readonly deadlineTooSoon: string;
  };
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

    // 1. The members saved the recipient (the app's send policy). The deadline: the longest approval window, then
    //    node-sdk's 24 hours for the receiver to accept.
    app.saveRecipient(org, SIM_ALICE);
    const transfer = app
      .organization(org, ALICE)
      .deadline({ type: "transfer" });
    log(
      `Send: members have ${(transfer.ttlMs / HOUR).toFixed(1)} hours to approve; the offer runs until ${transfer.executeBefore.toISOString()}.`,
    );
    const send = (receiver: string, amount: string) =>
      proposeTokenAction({
        app,
        org,
        proposer: ALICE,
        action: {
          type: "transfer",
          request: {
            receiver,
            instrumentId: SIM_INSTRUMENT,
            amount,
            memo: "Invoice 2026-118",
            executeBefore: transfer.executeBefore,
          },
        },
        ttlMs: transfer.ttlMs,
      });
    const sent = await send(SIM_ALICE, "60");
    await executeTransaction(app, org, sent, [BOB, CAROL]);
    const [outgoing] = (await wallet.loadState()).transferOffers.outgoing;
    if (outgoing === undefined) throw new Error("Expected an outgoing offer.");
    log(
      `Sent: an offer of ${outgoing.amount} to ${outgoing.receiver}, until ${outgoing.executeBefore}.`,
    );
    const afterSend = await available();

    // 2. What the policy refuses before Privy is asked: over the cap, an unsaved recipient, and a deadline that
    //    leaves less than a minute of approval and then an hour to settle.
    const codeOf = async (run: () => Promise<unknown>): Promise<string> => {
      try {
        await run();
        return "allowed";
      } catch (error) {
        return isCantonPrivyError(error) ? error.code : "thrown";
      }
    };
    const refused = {
      overCap: await codeOf(() => send(SIM_ALICE, "150")),
      unsavedRecipient: await codeOf(() => send(STRANGER, "10")),
      deadlineTooSoon: await codeOf(async () =>
        app.organization(org, ALICE).deadline({
          type: "transfer",
          executeBefore: new Date(Date.now() + 30 * 60_000),
        }),
      ),
    };
    log(
      `Refused: over ${ORG_MAX_AMOUNT} (${refused.overCap}), an unsaved recipient (${refused.unsavedRecipient}), a 30-minute deadline (${refused.deadlineTooSoon}).`,
    );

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
      refused,
      burnReference: request.reference,
      available: { afterSend, afterBurn, afterCancel },
    };
  } finally {
    uninstall();
  }
}
