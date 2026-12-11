/**
 * node-sdk's token wallet for an organization: a read-only CIP-0103 provider for the organization's party, node-sdk's
 * `createWallet` over it (`loadState` reads, `prepare` builds a command without signing), and the mapping from
 * node-sdk's `WalletPrepareAction` to the SDK's `CantonTokenActionRequest`. The members never sign through this wallet:
 * every write is an organization proposal (`proposeTokenAction`), which the SDK binds to exactly that action before
 * Privy is asked.
 */
import {
  createWallet,
  type Cip103Provider,
  type Wallet,
  type WalletPrepareAction,
} from "@fairmint/canton-node-sdk/wallets";
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
import type {
  CantonPrivyOrganizationTicket,
  CantonTokenActionRequest,
} from "@fairmint/canton-privy-sdk/server";

import type {
  OrgAuth,
  OrganizationApp,
  OrganizationRecord,
} from "../../server/organization/organizationApp.js";
import { SIM_REGISTRY_URL } from "../../server/simulatedRegistry.js";

/**
 * A CIP-0103 provider that reads the organization's ledger as `auth` (a member, or the app's job) and signs nothing:
 * `ledgerApi` goes to the app's own server in process (`server.call`, the same policy as its HTTP route, which pins the
 * read to the party), and every other method is refused (4200).
 */
export function organizationReadProvider(
  app: OrganizationApp,
  org: OrganizationRecord,
  auth: OrgAuth,
): Cip103Provider {
  return {
    async request(args) {
      if (args.method !== "ledgerApi") {
        throw {
          code: 4200,
          message: `${args.method} is not available: an organization's writes are proposals.`,
        };
      }
      const answer = await app.server.call(
        {
          protocol: "canton-privy-rpc",
          version: 1,
          op: "ledgerApi",
          account: { partyId: org.partyId, publicKeyDer: org.publicKeyDer },
          params: args.params as never,
        },
        auth,
      );
      if ("error" in answer.body) throw answer.body.error;
      return answer.body.result;
    },
    on: () => undefined,
    removeListener: () => undefined,
  };
}

/** node-sdk's wallet for the organization's party, reading as `auth`. Its submitting methods always fail (4200). */
export function organizationTokenWallet(
  app: OrganizationApp,
  org: OrganizationRecord,
  auth: OrgAuth,
): Wallet {
  return createWallet({
    provider: organizationReadProvider(app, org, auth),
    partyId: org.partyId,
    network: "devnet",
    registry: { baseUrl: SIM_REGISTRY_URL },
    // The simulated registry lists DA Registry tokens only.
    cantonCoin: false,
  });
}

/**
 * What a node-sdk action means, as the SDK's organization proposal names it: the SDK then checks the one command
 * node-sdk built is exactly this, for the organization's party. A transfer's and a burn's `executeBefore` must be the
 * one the command was built with (`org.deadline()`'s).
 */
export function tokenActionRequest(
  action: WalletPrepareAction,
): CantonTokenActionRequest {
  switch (action.type) {
    case "transfer": {
      const { receiver, amount, instrumentId, memo, executeBefore } =
        action.request;
      return {
        type: "transfer",
        receiver,
        amount,
        instrumentId,
        ...(memo !== undefined ? { memo } : {}),
        ...(executeBefore !== undefined ? { executeBefore } : {}),
      };
    }
    case "acceptTransferOffer":
      return { type: "transfer.accept", contractId: action.transferOfferCid };
    case "rejectTransferOffer":
      return { type: "transfer.reject", contractId: action.transferOfferCid };
    case "withdrawTransferOffer":
      return { type: "transfer.withdraw", contractId: action.transferOfferCid };
    case "acceptMintOffer":
      return { type: "mintOffer.accept", contractId: action.mintOfferCid };
    case "rejectMintOffer":
      return { type: "mintOffer.reject", contractId: action.mintOfferCid };
    case "requestBurn":
      return {
        type: "burn.request",
        amount: action.amount,
        instrumentId: action.instrumentId,
        ...(action.reference !== undefined
          ? { reference: action.reference }
          : {}),
        ...(action.executeBefore !== undefined
          ? { executeBefore: action.executeBefore }
          : {}),
      };
    case "cancelBurnRequest":
      return { type: "burn.cancel", contractId: action.burnRequestCid };
    case "createTransferPreapproval":
      return {
        type: "preapproval.create",
        instrumentAdmin: action.instrumentAdmin,
        instrumentIds: action.instrumentIds ?? [],
      };
    case "removeTransferPreapproval":
      return { type: "preapproval.remove", contractId: action.preapprovalCid };
    case "releaseExpiredLock":
      return { type: "lock.release", contractId: action.lockedHoldingCid };
  }
}

/**
 * Proposes one token action for the organization: node-sdk builds the command over the read-only provider (fresh reads
 * and registry calls, nothing signed), and `propose` checks it is exactly the action before it prepares it and opens
 * the Privy intent the members approve.
 */
export async function proposeTokenAction(input: {
  readonly app: OrganizationApp;
  readonly org: OrganizationRecord;
  readonly proposer: OrgAuth;
  readonly action: WalletPrepareAction;
  readonly ttlMs?: number;
}): Promise<CantonPrivyOrganizationTicket> {
  const { app, org, proposer, action } = input;
  const submission = await organizationTokenWallet(app, org, proposer).prepare(
    action,
  );
  const [command, ...rest] = submission.commands;
  if (command === undefined || rest.length > 0) {
    throw new Error("node-sdk built no single command for the action.");
  }
  return app.organization(org, proposer).propose({
    kind: "transaction",
    action: tokenActionRequest(action),
    submission: {
      commands: [command as Cip103Command],
      ...(submission.disclosedContracts !== undefined
        ? { disclosedContracts: submission.disclosedContracts }
        : {}),
    },
    ...(input.ttlMs !== undefined ? { ttlMs: input.ttlMs } : {}),
  });
}
