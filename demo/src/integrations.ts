import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import type { DemoTokenWallet, SdkId } from "../integrations/tokenWallet.js";
import type { DemoBackend } from "./backend";

/**
 * The token wallet of one SDK path, loaded on demand: each path is its own chunk, so the page loads only the SDK the
 * user picked. `appFetch` reaches the path's own app server routes (HTTP on the local server, in the page in the
 * static build).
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
  const options = {
    provider,
    partyId,
    isActive,
    appFetch: backend.appFetch(sdk),
  };
  if (sdk === "node-sdk") {
    const { createNodeSdkTokenWallet } =
      await import("../integrations/node-sdk/wallet.js");
    return createNodeSdkTokenWallet(options);
  }
  const { createWalletSdkTokenWallet } =
    await import("../integrations/wallet-sdk/wallet.js");
  return createWalletSdkTokenWallet(options);
}
