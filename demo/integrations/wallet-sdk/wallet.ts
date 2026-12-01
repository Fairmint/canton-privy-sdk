/**
 * The wallet-sdk path, page half: the app server builds each command with DA's wallet-sdk (`server.ts`), and the page
 * submits it through the user's CIP-0103 provider, so the user's Privy wallet signs it after the user approved it.
 * Reads go to the app server too: DA's SDK cannot read through a CIP-0103 provider.
 */
import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import type { DemoTokenWallet } from "../tokenWallet.js";
import {
  walletSdkOwnershipMessage,
  type WalletSdkAction,
  type WalletSdkAppApi,
} from "./server.js";

export function createWalletSdkTokenWallet(options: {
  readonly provider: Cip103Provider;
  readonly partyId: string;
  /** Whether the session the wallet belongs to is still live: once false, every write is refused. */
  readonly isActive: () => boolean;
  readonly app: WalletSdkAppApi;
}): DemoTokenWallet {
  const { provider, partyId, app } = options;

  /** Build on the app server, then submit through the provider. wallet-sdk has no session guard: checked here. */
  async function submit(
    action: WalletSdkAction,
  ): Promise<{ updateId: string }> {
    if (!options.isActive()) throw new Error("The wallet session ended.");
    const { commands, disclosedContracts } = await app.build(action);
    if (!options.isActive()) throw new Error("The wallet session ended.");
    const result = (await provider.request({
      method: "prepareExecuteAndWait",
      params: {
        commands,
        disclosedContracts,
        commandId: crypto.randomUUID(),
      },
    })) as { readonly tx: { readonly payload: { readonly updateId: string } } };
    return { updateId: result.tx.payload.updateId };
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
      const { signature } = (await provider.request({
        method: "signMessage",
        params: { message },
      })) as { readonly signature: string };
      const { publicKey } = (await provider.request({
        method: "getPrimaryAccount",
      })) as { readonly publicKey: string };
      return app.verifyOwnership(challenge.nonce, {
        partyId,
        message,
        signature,
        publicKey,
      });
    },
  };
}
