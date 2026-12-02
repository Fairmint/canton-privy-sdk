/**
 * The wallet-sdk path, page half: the app server builds each command with DA's wallet-sdk (`server.ts`), and the page
 * submits it through the user's CIP-0103 provider, so the user's Privy wallet signs it after the user approved it.
 * Reads go to the app server too (`client.ts`): `SDK.create` needs a participant user, which a dApp provider has not.
 * The provider is typed with DA's own CIP-0103 types (`DappLedgerRpc`), so every request and result is typed.
 */
import type { DappLedgerRpc } from "@canton-network/core-provider-dapp";
import type { Provider } from "@canton-network/core-splice-provider";

import type { AppFetch, DemoTokenWallet } from "../tokenWallet.js";
import { createWalletSdkClient } from "./client.js";
import { walletSdkOwnershipMessage, type WalletSdkAction } from "./server.js";

export function createWalletSdkTokenWallet(options: {
  readonly provider: Provider<DappLedgerRpc>;
  readonly partyId: string;
  /** Whether the session the wallet belongs to is still live: once false, every write is refused. */
  readonly isActive: () => boolean;
  /** How the page reaches the app server; the global `fetch` by default. */
  readonly appFetch?: AppFetch;
}): DemoTokenWallet {
  const { provider, partyId } = options;
  const app = createWalletSdkClient(options.appFetch);

  /** Build on the app server, then submit through the provider. wallet-sdk has no session guard: checked here. */
  async function submit(
    action: WalletSdkAction,
  ): Promise<{ updateId: string }> {
    if (!options.isActive()) throw new Error("The wallet session ended.");
    const params = await app.build(action);
    if (!options.isActive()) throw new Error("The wallet session ended.");
    const { tx } = await provider.request({
      method: "prepareExecuteAndWait",
      params: { ...params, commandId: crypto.randomUUID() },
    });
    return { updateId: tx.payload.updateId };
  }

  return {
    load: () => app.state(partyId),
    acceptMintOffer: (cid) => submit({ kind: "acceptMint", cid }),
    async sendTransfer({ receiver, amount, memo }) {
      const { updateId } = await submit({
        kind: "transfer",
        sender: partyId,
        receiver,
        amount,
        memo,
      });
      return {
        updateId,
        detail:
          "transfer submitted (DA does not report the registry's transfer kind)",
      };
    },
    withdrawTransfer: (cid) =>
      submit({ kind: "withdraw", transferInstructionCid: cid }),
    acceptTransfer: (cid) =>
      submit({ kind: "accept", transferInstructionCid: cid }),
    rejectTransfer: (cid) =>
      submit({ kind: "reject", transferInstructionCid: cid }),
    async proveOwnership() {
      const challenge = await app.ownershipChallenge(partyId);
      const message = walletSdkOwnershipMessage(challenge, partyId);
      const { signature } = await provider.request({
        method: "signMessage",
        params: { message },
      });
      const { publicKey } = await provider.request({
        method: "getPrimaryAccount",
      });
      return app.verifyOwnership(challenge.nonce, {
        partyId,
        message,
        signature,
        publicKey,
      });
    },
  };
}
