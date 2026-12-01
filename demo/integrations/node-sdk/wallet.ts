/**
 * The node-sdk path, page half: canton-node-sdk's `createWallet` (`@fairmint/canton-node-sdk/wallets` 0.0.301) over
 * the user's CIP-0103 provider. It reads the party's tokens through the provider's `ledgerApi`, builds each command
 * with DA's registry, and submits it through `prepareExecuteAndWait`, so the user's Privy wallet signs it after the
 * user approved it. The app server is needed only for the ownership challenge and its verification.
 */
import {
  createWallet,
  proveWalletOwnership,
  type Cip103Provider,
  type WalletOwnershipChallenge,
  type WalletOwnershipProof,
} from "@fairmint/canton-node-sdk/wallets";

import {
  SIM_INSTRUMENT,
  SIM_REGISTRY_URL,
} from "../../server/simulatedRegistry.js";
import type { DemoTokenWallet, OwnershipVerdict } from "../tokenWallet.js";

/** The app server's half of the ownership proof. */
export interface NodeSdkAppApi {
  ownershipChallenge(partyId: string): Promise<WalletOwnershipChallenge>;
  verifyOwnership(
    nonce: string,
    proof: WalletOwnershipProof,
  ): Promise<OwnershipVerdict>;
}

export function createNodeSdkTokenWallet(options: {
  readonly provider: Cip103Provider;
  readonly partyId: string;
  /** Whether the session the wallet belongs to is still live: once false, every write is refused. */
  readonly isActive: () => boolean;
  readonly app: NodeSdkAppApi;
}): DemoTokenWallet {
  const { provider, partyId, app } = options;
  const wallet = createWallet({
    provider,
    partyId,
    network: "devnet",
    // DA's Utilities API host. node-sdk could also take `fetch` here (a test double, a proxy); like production, the
    // playground leaves it out.
    registry: { baseUrl: SIM_REGISTRY_URL },
    isActive: options.isActive,
  });

  return {
    async load() {
      const state = await wallet.loadState();
      return {
        unlocked: state.balances[0]?.unlocked ?? "0.0000000000",
        holdings: state.holdings.length,
        mintOffers: state.mintOffers,
        incoming: state.transferOffers.incoming,
        outgoing: state.transferOffers.outgoing.map(({ memo, ...offer }) => ({
          ...offer,
          ...(memo ? { memo } : {}),
        })),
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
    async proveOwnership() {
      const challenge = await app.ownershipChallenge(partyId);
      const proof = await proveWalletOwnership(
        { provider, partyId, network: "devnet" },
        { challenge },
      );
      return app.verifyOwnership(challenge.nonce, proof);
    },
  };
}
