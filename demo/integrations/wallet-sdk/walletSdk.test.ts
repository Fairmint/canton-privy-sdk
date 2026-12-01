/**
 * What only the wallet-sdk path has, or does differently: every read goes to the participant from the app server (none
 * through the user's provider, which cannot start DA's SDK), DA's transfer command passes the SDK's default policy
 * unchanged, and the ownership message is the app's own.
 */
import { SDK } from "@canton-network/wallet-sdk";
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
  localApiFetch,
  setupSimulation,
  useSimulatedNetwork,
} from "../testing.js";
import { createWalletSdkClient } from "./client.js";
import {
  createWalletSdkAppServer,
  walletSdkOwnershipMessage,
} from "./server.js";

useSimulatedNetwork();

function recording(provider: Cip103Provider) {
  const methods: string[] = [];
  const resources: string[] = [];
  const wrapped: Cip103Provider = {
    ...provider,
    request: ((args: { method: string; params?: unknown }) => {
      methods.push(args.method);
      const { resource } = (args.params ?? {}) as { resource?: string };
      if (resource) resources.push(resource);
      return provider.request(args as never);
    }) as Cip103Provider["request"],
  };
  return { methods, resources, provider: wrapped };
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

  it("cannot start on the user's CIP-0103 provider: SDK.create first reads the participant user, which the provider does not serve", async () => {
    const { provider } = await setupSimulation();
    const { resources, provider: watched } = recording(provider);
    await expect(
      SDK.create({
        ledgerProvider: watched,
        synchronizerId: SIM_SYNCHRONIZER_ID,
        logAdapter: "console",
      }),
    ).rejects.toThrow();
    expect(resources).toStrictEqual(["/v2/authenticated-user"]);
  });

  it("refuses an action the page made up, at the build route", async () => {
    const { runtime } = await setupSimulation();
    const response = await localApiFetch(runtime)("/api/wallet-sdk/build", {
      method: "POST",
      body: JSON.stringify({ action: { kind: "burn", cid: "00ab" } }),
    });
    expect(response.status).toBe(400);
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
    const exercise = (built.commands[0] as { ExerciseCommand: unknown })
      .ExerciseCommand as {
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
    const challenge = runtime.challenges.issue(partyId);
    const message = walletSdkOwnershipMessage(challenge, partyId);
    expect(message).toContain(`Nonce: ${challenge.nonce}`);
    const { signature } = await provider.request({
      method: "signMessage",
      params: { message },
    });
    const { publicKey } = await provider.request({
      method: "getPrimaryAccount",
    });
    // Over the local server's routes: the JSON round trip and the route's body checks included.
    const server = createWalletSdkClient(localApiFetch(runtime));
    const proof = { partyId, message, signature, publicKey };
    // Single use: the second verification of the same challenge fails.
    expect(await server.verifyOwnership(challenge.nonce, proof)).toStrictEqual({
      verified: true,
      partyId,
    });
    expect(await server.verifyOwnership(challenge.nonce, proof)).toMatchObject({
      verified: false,
      reason: "unknown-challenge",
    });
    // A signature over another text does not verify.
    const other = runtime.challenges.issue(partyId);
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
    const exercise = (built.commands[0] as { ExerciseCommand: unknown })
      .ExerciseCommand as {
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
