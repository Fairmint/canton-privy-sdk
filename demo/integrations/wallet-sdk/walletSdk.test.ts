/**
 * What only the wallet-sdk path has, or does differently: every read goes to the participant from the app server (none
 * through the user's provider), DA's transfer command passes the SDK's default policy unchanged, and the ownership
 * message is the app's own.
 */
import { describe, expect, it } from "vitest";

import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import {
  SIM_PARTICIPANT_TOKEN,
  SIM_PARTICIPANT_URL,
} from "../../server/simulatedParticipantApi.js";
import {
  REASON_META_KEY,
  SIM_ALICE,
  SIM_REGISTRAR_REGISTRY_URL,
  SIM_SYNCHRONIZER_ID,
} from "../../server/simulatedRegistry.js";
import {
  connectTokenWallet,
  setupSimulation,
  useSimulatedNetwork,
} from "../testing.js";
import {
  createWalletSdkAppServer,
  walletSdkOwnershipMessage,
} from "./server.js";

useSimulatedNetwork();

function recording(provider: Cip103Provider) {
  const methods: string[] = [];
  const wrapped: Cip103Provider = {
    ...provider,
    request: ((args: { method: string; params?: unknown }) => {
      methods.push(args.method);
      return provider.request(args as never);
    }) as Cip103Provider["request"],
  };
  return { methods, provider: wrapped };
}

async function funded() {
  const setup = await setupSimulation();
  const server = createWalletSdkAppServer({
    participantUrl: SIM_PARTICIPANT_URL,
    participantToken: SIM_PARTICIPANT_TOKEN,
    registryUrl: SIM_REGISTRAR_REGISTRY_URL,
    synchronizerId: SIM_SYNCHRONIZER_ID,
    challenges: setup.runtime.challenges,
  });
  setup.runtime.faucetMintOffer(setup.partyId, 100);
  const [offer] = (await server.state(setup.partyId)).mintOffers;
  await setup.provider.request({
    method: "prepareExecuteAndWait",
    params: await server.build({ kind: "acceptMint", cid: offer!.contractId }),
  });
  return { ...setup, server };
}

describe("the wallet-sdk path", () => {
  it("reads nothing through the user's provider: the app server reads the participant", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    const { methods, provider: watched } = recording(provider);
    const wallet = connectTokenWallet("wallet-sdk", {
      runtime,
      provider: watched,
      partyId,
    });
    runtime.faucetMintOffer(partyId, 10);
    const [offer] = (await wallet.load()).mintOffers;
    await wallet.acceptMintOffer(offer!.contractId);
    await wallet.load();
    expect(methods).toStrictEqual(["prepareExecuteAndWait"]);
  });

  it("builds a transfer the SDK's default policy accepts unchanged: Splice's 8 transfer keys, the memo as the reason", async () => {
    const { partyId, provider, server } = await funded();
    const built = await server.build({
      kind: "transfer",
      sender: partyId,
      receiver: SIM_ALICE,
      amount: "10",
      memo: "Lunch",
    });
    const exercise = built.commands[0]["ExerciseCommand"] as {
      readonly choice: string;
      readonly choiceArgument: { readonly transfer: Record<string, unknown> };
    };
    expect(exercise.choice).toBe("TransferFactory_Transfer");
    expect(Object.keys(exercise.choiceArgument.transfer).sort()).toStrictEqual([
      "amount",
      "executeBefore",
      "inputHoldingCids",
      "instrumentId",
      "meta",
      "receiver",
      "requestedAt",
      "sender",
    ]);
    expect(exercise.choiceArgument.transfer["meta"]).toStrictEqual({
      values: { [REASON_META_KEY]: "Lunch" },
    });
    await expect(
      provider.request({ method: "prepareExecuteAndWait", params: built }),
    ).resolves.toMatchObject({
      tx: {
        payload: { updateId: expect.stringMatching(/^simulated-update-/u) },
      },
    });
  });

  it("signs and verifies the app's own ownership message, once", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    const challenge = runtime.ownershipChallenge(partyId);
    const message = walletSdkOwnershipMessage(challenge, partyId);
    expect(message).toContain(`Nonce: ${challenge.nonce}`);
    const { signature } = (await provider.request({
      method: "signMessage",
      params: { message },
    })) as { signature: string };
    const { publicKey } = (await provider.request({
      method: "getPrimaryAccount",
    })) as { publicKey: string };
    const server = createWalletSdkAppServer({
      participantUrl: SIM_PARTICIPANT_URL,
      participantToken: SIM_PARTICIPANT_TOKEN,
      registryUrl: SIM_REGISTRAR_REGISTRY_URL,
      synchronizerId: SIM_SYNCHRONIZER_ID,
      challenges: runtime.challenges,
    });
    const proof = { partyId, message, signature, publicKey };
    // Single use: the second verification of the same challenge fails.
    expect(await server.verifyOwnership(challenge.nonce, proof)).toStrictEqual({
      verified: true,
      verifiedBy: "server",
      partyId,
    });
    expect(await server.verifyOwnership(challenge.nonce, proof)).toMatchObject({
      verified: false,
      reason: "unknown-challenge",
    });
    // A signature over another text does not verify.
    const other = runtime.ownershipChallenge(partyId);
    expect(
      await server.verifyOwnership(other.nonce, {
        ...proof,
        message: walletSdkOwnershipMessage(other, partyId),
      }),
    ).toMatchObject({ verified: false, reason: "bad-signature" });
  });

  it("writes the reason key even with an empty memo, which the policy accepts too", async () => {
    const { partyId, provider, server } = await funded();
    const built = await server.build({
      kind: "transfer",
      sender: partyId,
      receiver: SIM_ALICE,
      amount: "1",
      memo: "",
    });
    const exercise = built.commands[0]["ExerciseCommand"] as {
      readonly choiceArgument: { readonly transfer: Record<string, unknown> };
    };
    expect(exercise.choiceArgument.transfer["meta"]).toStrictEqual({
      values: { [REASON_META_KEY]: "" },
    });
    await expect(
      provider.request({ method: "prepareExecuteAndWait", params: built }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
  });
});
