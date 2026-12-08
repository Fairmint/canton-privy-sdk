/**
 * Any member reads what an organization holds, with no proposal and no approval: node-sdk's wallet over a read-only
 * CIP-0103 provider for the organization's party (`organizationReadProvider`), whose `ledgerApi` reads go through the
 * app's server as the member, pinned to the party, and which refuses to sign. `loadState()` returns the holdings and
 * balances, incoming and outgoing transfer offers, mint offers, burn requests and preapprovals in one snapshot.
 * Someone outside the organization reads nothing.
 *
 * Run it with `npm run org:state`.
 */
import type { WalletState } from "@fairmint/canton-node-sdk/wallets";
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
  organizationReadProvider,
  organizationTokenWallet,
  proposeTokenAction,
} from "./organizationWallet.js";

const ALICE: OrgAuth = { userId: "did:privy:alice" };
const BOB: OrgAuth = { userId: "did:privy:bob" };
const MALLORY: OrgAuth = { userId: "did:privy:mallory" };

export interface OrganizationStateResult {
  readonly partyId: string;
  /** Bob's view, read without any approval. */
  readonly balance: { readonly unlocked: string; readonly holdings: number };
  readonly incoming: readonly { readonly amount: string }[];
  readonly outgoing: readonly {
    readonly receiver: string;
    readonly amount: string;
  }[];
  readonly mintOffers: readonly { readonly amount: string }[];
  /** What a non-member's read is answered: the CIP-0103 code. */
  readonly outsiderRead: number | string;
  /** A write through the read-only provider: the CIP-0103 code. */
  readonly writeThroughReader: number | string;
}

export async function runOrganizationState(
  log: (line: string) => void = () => {},
): Promise<OrganizationStateResult> {
  const app = await OrganizationApp.create();
  const uninstall = installSimulatedNetwork(() => app.ledger);
  try {
    // An organization with some history: a mint accepted, a send that waits for its receiver, a gift and a mint offer
    // that wait for the members.
    const org = await createAllocatedOrganization(app, {
      organizationId: "acme",
      members: [ALICE, BOB],
      threshold: 2,
    });
    const accept = await proposeTokenAction({
      app,
      org,
      proposer: ALICE,
      action: {
        type: "acceptMintOffer",
        mintOfferCid: app.offerMint(org, 250).contractId,
      },
    });
    await executeTransaction(app, org, accept, [ALICE, BOB]);
    app.saveRecipient(org, SIM_ALICE);
    const { executeBefore, ttlMs } = app
      .organization(org, ALICE)
      .deadline({ type: "transfer" });
    const send = await proposeTokenAction({
      app,
      org,
      proposer: ALICE,
      action: {
        type: "transfer",
        request: {
          receiver: SIM_ALICE,
          instrumentId: SIM_INSTRUMENT,
          amount: "30",
          executeBefore,
        },
      },
      ttlMs,
    });
    await executeTransaction(app, org, send, [ALICE, BOB]);
    app.ledger.faucetIncomingTransfer(org.partyId, 40);
    app.offerMint(org, 75);

    // Bob reads it: one ledger snapshot through node-sdk, as any wallet page would.
    const state: WalletState = await organizationTokenWallet(
      app,
      org,
      BOB,
    ).loadState();
    const demo = state.balances.find(
      (balance) => balance.instrumentId.id === SIM_INSTRUMENT.id,
    );
    log(
      `Acme can spend ${demo?.unlocked ?? "0"} DEMO in ${String(demo?.holdingCount ?? 0)} holding(s).`,
    );
    for (const offer of state.transferOffers.outgoing) {
      log(
        `Outgoing: ${offer.amount} to ${offer.receiver}, until ${offer.executeBefore}.`,
      );
    }
    for (const offer of state.transferOffers.incoming) {
      log(`Incoming: ${offer.amount} from ${offer.sender}.`);
    }
    for (const offer of state.mintOffers) {
      log(`Mint offer: ${offer.amount} from ${offer.provider}.`);
    }

    // Only members read (the server's `policy.account`), and the reader never signs.
    const codeOf = async (run: () => Promise<unknown>) => {
      try {
        await run();
        return "allowed";
      } catch (error) {
        if (isCantonPrivyError(error)) return error.code;
        const code = (error as { code?: unknown }).code;
        return typeof code === "number" ? code : "thrown";
      }
    };
    const outsiderRead = await codeOf(() =>
      organizationReadProvider(app, org, MALLORY).request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      }),
    );
    const writeThroughReader = await codeOf(() =>
      organizationReadProvider(app, org, BOB).request({
        method: "prepareExecuteAndWait",
        params: { commandId: "write-1", actAs: [org.partyId], commands: [] },
      }),
    );
    log(
      `A non-member's read: ${String(outsiderRead)}; a write through the reader: ${String(writeThroughReader)}.`,
    );

    return {
      partyId: org.partyId,
      balance: {
        unlocked: demo?.unlocked ?? "0",
        holdings: demo?.holdingCount ?? 0,
      },
      incoming: state.transferOffers.incoming.map(({ amount }) => ({ amount })),
      outgoing: state.transferOffers.outgoing.map(({ receiver, amount }) => ({
        receiver,
        amount,
      })),
      mintOffers: state.mintOffers.map(({ amount }) => ({ amount })),
      outsiderRead,
      writeThroughReader,
    };
  } finally {
    uninstall();
  }
}
