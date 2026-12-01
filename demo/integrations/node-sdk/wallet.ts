/**
 * The node-sdk path, page half: canton-node-sdk's `createWallet` (`@fairmint/canton-node-sdk/wallets` 0.0.301) over
 * the user's CIP-0103 provider. It reads the party's tokens through the provider's `ledgerApi`, builds each command
 * with DA's registry, and submits it through `prepareExecuteAndWait`, so the user's Privy wallet signs it after the
 * user approved it. The app server is needed only for the ownership check: `requestWalletOwnershipVerdict` here,
 * node-sdk's challenger on the server (`server.ts`).
 */
import {
  createWallet,
  requestWalletOwnershipVerdict,
  walletTokens,
  type Cip103Provider,
  type FetchLike,
} from "@fairmint/canton-node-sdk/wallets";

import {
  SIM_INSTRUMENT,
  SIM_REGISTRY_URL,
} from "../../server/simulatedRegistry.js";
import type { DemoTokenWallet } from "../tokenWallet.js";

/** The app server's ownership routes (`server.ts` mounts node-sdk's challenger handlers there). */
export const NODE_SDK_OWNERSHIP_URLS = {
  challengeUrl: "/api/node-sdk/ownership/challenge",
  verifyUrl: "/api/node-sdk/ownership/verify",
} as const;

export function createNodeSdkTokenWallet(options: {
  readonly provider: Cip103Provider;
  readonly partyId: string;
  /** Whether the session the wallet belongs to is still live: once false, every write is refused. */
  readonly isActive: () => boolean;
  /** How the page reaches the app server; the global `fetch` by default. */
  readonly appFetch?: FetchLike;
}): DemoTokenWallet {
  const { provider, partyId } = options;
  const wallet = createWallet({
    provider,
    partyId,
    network: "devnet",
    // DA's Utilities API host. node-sdk also takes `fetch` here (a test double, a proxy); like production, the
    // playground leaves it out, so its local server wraps the page's global `fetch` instead (simulatedNetwork.ts).
    registry: { baseUrl: SIM_REGISTRY_URL },
    // The playground's registry lists DA Registry tokens only.
    cantonCoin: false,
    isActive: options.isActive,
  });

  return {
    async load() {
      const demo = walletTokens(await wallet.loadState()).find(
        ({ instrumentId }) =>
          instrumentId.admin === SIM_INSTRUMENT.admin &&
          instrumentId.id === SIM_INSTRUMENT.id,
      );
      return {
        unlocked: demo?.available ?? "0.0000000000",
        holdings: demo?.holdingCount ?? 0,
        mintOffers: demo?.mintOffers ?? [],
        incoming: demo?.offers.incoming ?? [],
        outgoing: demo?.offers.outgoing ?? [],
      };
    },
    acceptMintOffer: (contractId) => wallet.acceptMintOffer(contractId),
    async sendTransfer({ receiver, amount, memo }) {
      // The registry says how it will run the transfer (direct, or an offer the receiver accepts) before anything is signed.
      const plan = await wallet.planTransfer({
        receiver,
        instrumentId: SIM_INSTRUMENT,
        amount,
        memo,
      });
      const { updateId } = await plan.submit();
      return {
        updateId,
        detail: `${plan.kind} (the registry's transfer kind)`,
      };
    },
    withdrawTransfer: (contractId) => wallet.withdrawTransferOffer(contractId),
    acceptTransfer: (contractId) => wallet.acceptTransferOffer(contractId),
    rejectTransfer: (contractId) => wallet.rejectTransferOffer(contractId),
    // Challenge, sign, verify: one call against the server's challenger.
    proveOwnership: () =>
      requestWalletOwnershipVerdict(
        { provider, partyId, network: "devnet" },
        {
          ...NODE_SDK_OWNERSHIP_URLS,
          ...(options.appFetch ? { fetch: options.appFetch } : {}),
        },
      ),
  };
}
