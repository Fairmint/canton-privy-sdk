/**
 * What only the node-sdk path has, or does differently: typed submit errors, its read pattern through the provider,
 * calls with no wallet-sdk counterpart (a preapproval create), and the page verifier the static build needs because
 * node-sdk's `verifyWalletOwnership` is Node-only.
 */
import { describe, expect, it } from "vitest";

import {
  WalletSubmitError,
  createWallet,
  proveWalletOwnership,
  type Cip103Provider,
} from "@fairmint/canton-node-sdk/wallets";

import {
  SIM_ALICE,
  SIM_INSTRUMENT,
  SIM_REGISTRY_URL,
} from "../../server/simulatedRegistry.js";
import { setupSimulation, useSimulatedNetwork } from "../testing.js";
import { verifyOwnershipInPage } from "./pageVerifier.js";
import { verifyNodeSdkOwnership } from "./server.js";

useSimulatedNetwork();

const walletFor = (provider: Cip103Provider, partyId: string) =>
  createWallet({
    provider,
    partyId,
    network: "devnet",
    registry: { baseUrl: SIM_REGISTRY_URL },
  });

describe("the node-sdk path", () => {
  it("reports a declined dialog as a WalletSubmitError with its outcome", async () => {
    const { runtime, partyId, provider } = await setupSimulation(
      async () => false,
    );
    const wallet = walletFor(provider, partyId);
    runtime.faucetMintOffer(partyId, 1);
    const [offer] = (await wallet.loadState()).mintOffers;
    const declined = wallet.acceptMintOffer(offer!.contractId);
    await expect(declined).rejects.toBeInstanceOf(WalletSubmitError);
    await expect(declined).rejects.toMatchObject({
      outcome: "rejected-by-user",
      code: 4001,
    });
  });

  it("reads one snapshot through the provider: the ledger end, then the unpaged ACS (Canton 3.5 serves no paged POST)", async () => {
    const { reads, partyId, provider } = await setupSimulation();
    const wallet = walletFor(provider, partyId);
    reads.length = 0;
    await wallet.loadState();
    expect(reads).toStrictEqual([
      "/v2/state/ledger-end",
      "/v2/state/active-contracts",
    ]);
  });

  it("refuses a transfer that lists one input holding twice (-32000)", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    runtime.faucetMintOffer(partyId, 100);
    const sent: { method: string; params?: unknown }[] = [];
    const recording: Cip103Provider = {
      ...provider,
      request: ((args: { method: string; params?: unknown }) => {
        sent.push(args);
        return provider.request(args as never);
      }) as Cip103Provider["request"],
    };
    const wallet = walletFor(recording, partyId);
    const [offer] = (await wallet.loadState()).mintOffers;
    await wallet.acceptMintOffer(offer!.contractId);
    sent.length = 0;
    await (
      await wallet.planTransfer({
        receiver: SIM_ALICE,
        instrumentId: SIM_INSTRUMENT,
        amount: "10",
      })
    ).submit();
    const write = sent.find((r) => r.method === "prepareExecuteAndWait");
    const params = structuredClone(write!.params) as {
      commands: {
        ExerciseCommand: {
          choiceArgument: {
            transfer: { amount: string; inputHoldingCids: string[] };
          };
        };
      }[];
      commandId?: string;
    };
    delete params.commandId;
    const transfer =
      params.commands[0]!.ExerciseCommand.choiceArgument.transfer;
    const [change] = (await wallet.loadState()).holdings.filter(
      (h) => h.amount === "90.0000000000",
    );
    transfer.inputHoldingCids = [change!.contractId, change!.contractId];
    transfer.amount = "150";
    await expect(
      provider.request({ method: "prepareExecuteAndWait", params } as never),
    ).rejects.toMatchObject({ code: -32000 });
    expect((await wallet.loadState()).balances[0]?.unlocked).toBe(
      "90.0000000000",
    );
  });

  it("builds a DA preapproval create (no wallet-sdk call), which the simulated participant does not run", async () => {
    const { partyId, provider } = await setupSimulation();
    const wallet = walletFor(provider, partyId);
    await expect(
      wallet.createTransferPreapproval({
        instrumentAdmin: SIM_INSTRUMENT.admin,
      }),
    ).rejects.toMatchObject({ outcome: "failed", code: -32000 });
  });

  it("verifies a proof on the server with the root verifyWalletOwnership, once", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    const challenge = runtime.ownershipChallenge(partyId);
    const proof = await proveWalletOwnership(
      { provider, partyId, network: "devnet" },
      { challenge },
    );
    expect(
      verifyNodeSdkOwnership(runtime.challenges, challenge.nonce, proof),
    ).toStrictEqual({ verified: true, verifiedBy: "server", partyId });
    expect(
      verifyNodeSdkOwnership(runtime.challenges, challenge.nonce, proof),
    ).toMatchObject({ verified: false, reason: "unknown-challenge" });
  });

  it("verifies a proof in the page (the static build), once per issued text", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    const challenge = runtime.ownershipChallenge(partyId);
    const proof = await proveWalletOwnership(
      { provider, partyId, network: "devnet" },
      { challenge },
    );
    await expect(
      verifyOwnershipInPage(proof, { challenge, partyId }),
    ).resolves.toStrictEqual({ verified: true, verifiedBy: "page", partyId });
    await expect(
      verifyOwnershipInPage(
        { ...proof, message: `${proof.message} ` },
        { challenge, partyId },
      ),
    ).resolves.toMatchObject({ verified: false, reason: "message-mismatch" });
    await expect(
      verifyOwnershipInPage(proof, {
        challenge,
        partyId,
        now: () => Date.parse(challenge.expiresAt),
      }),
    ).resolves.toMatchObject({ verified: false, reason: "expired" });
  });
});
