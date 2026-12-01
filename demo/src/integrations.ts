import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import type { DemoTokenWallet, SdkId } from "../integrations/tokenWallet.js";
import type { DemoBackend } from "./backend";

/**
 * The token wallet of one SDK path, loaded on demand: each path is its own chunk, so the page loads only the SDK the
 * user picked. The backend is the path's app server (HTTP on the local server, in the page in the static build).
 */
export async function loadTokenWallet(
  sdk: SdkId,
  context: {
    readonly backend: DemoBackend;
    readonly provider: Cip103Provider;
    readonly partyId: string;
    readonly isActive: () => boolean;
  },
): Promise<DemoTokenWallet> {
  const { backend, provider, partyId, isActive } = context;
  const ownershipChallenge = (party: string) =>
    backend.ownershipChallenge(party);
  if (sdk === "node-sdk") {
    const { createNodeSdkTokenWallet } =
      await import("../integrations/node-sdk/wallet.js");
    return createNodeSdkTokenWallet({
      provider,
      partyId,
      isActive,
      app: {
        ownershipChallenge,
        verifyOwnership: (nonce, proof) =>
          backend.nodeSdk.verifyOwnership(nonce, proof),
      },
    });
  }
  const { createWalletSdkTokenWallet } =
    await import("../integrations/wallet-sdk/wallet.js");
  return createWalletSdkTokenWallet({
    provider,
    partyId,
    isActive,
    app: { ...backend.walletSdk, ownershipChallenge },
  });
}
