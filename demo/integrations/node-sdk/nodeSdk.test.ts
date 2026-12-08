/**
 * What only the node-sdk path has, or does differently: typed submit errors, its read pattern through the provider,
 * calls with no wallet-sdk counterpart (a preapproval create), node-sdk's own ownership challenger on the server, and
 * the stand-in the static build answers its routes with (the challenger is Node-only by design).
 */
import { describe, expect, it } from "vitest";

import {
  WalletSubmitError,
  createWallet,
  proveWalletOwnership,
  requestWalletOwnershipVerdict,
  type Cip103Provider,
  type WalletOwnershipChallengeResponse,
} from "@fairmint/canton-node-sdk/wallets";

import {
  SIM_ALICE,
  SIM_INSTRUMENT,
  SIM_REGISTRY_URL,
} from "../../server/simulatedRegistry.js";
import {
  localApiFetch,
  setupSimulation,
  useSimulatedNetwork,
} from "../testing.js";
import type { AppFetch } from "../tokenWallet.js";
import { createPageOwnershipRoutes } from "./pageVerifier.js";
import { NODE_SDK_OWNERSHIP_URLS } from "./wallet.js";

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

  it("creates and withdraws a DA preapproval (no wallet-sdk call)", async () => {
    const { partyId, provider } = await setupSimulation();
    const wallet = walletFor(provider, partyId);
    await wallet.createTransferPreapproval({
      instrumentAdmin: SIM_INSTRUMENT.admin,
    });
    const [preapproval] = (await wallet.loadState()).transferPreapprovals;
    expect(preapproval).toMatchObject({
      receiver: partyId,
      instrumentAdmin: SIM_INSTRUMENT.admin,
    });
    await wallet.removeTransferPreapproval(preapproval?.contractId ?? "");
    expect((await wallet.loadState()).transferPreapprovals).toEqual([]);
  });

  it("verifies a proof with node-sdk's challenger on the local server, once", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    const appFetch = localApiFetch(runtime);
    const post = async (url: string, body: unknown) =>
      (await (
        await appFetch(url, { method: "POST", body: JSON.stringify(body) })
      ).json()) as { data?: unknown; error?: string };
    const { data } = await post(NODE_SDK_OWNERSHIP_URLS.challengeUrl, {
      network: "devnet",
      partyId,
    });
    const { challenge, token } = data as WalletOwnershipChallengeResponse;
    // The message names the host the page called, and the token binds the subject (the signed-in user).
    expect(challenge.domain).toBe("127.0.0.1:5173");
    const proof = await proveWalletOwnership(
      { provider, partyId, network: "devnet" },
      { challenge },
    );
    await expect(
      post(NODE_SDK_OWNERSHIP_URLS.verifyUrl, { token, proof }),
    ).resolves.toMatchObject({ data: { verified: true, partyId } });
    await expect(
      post(NODE_SDK_OWNERSHIP_URLS.verifyUrl, { token, proof }),
    ).resolves.toMatchObject({
      data: { verified: false, reason: "challenge-used" },
    });
  });

  it("the static build's stand-in answers the same routes, so the page code is unchanged", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    let now = Date.now();
    const routes = createPageOwnershipRoutes(runtime.challenges, () => now);
    const inPage: AppFetch = async (url, init) =>
      (await routes(new Request(new URL(url, "http://page.invalid"), init))) ??
      new Response(null, { status: 404 });
    const connection = { provider, partyId, network: "devnet" } as const;
    await expect(
      requestWalletOwnershipVerdict(connection, {
        ...NODE_SDK_OWNERSHIP_URLS,
        fetch: inPage,
      }),
    ).resolves.toMatchObject({ verified: true, partyId });
    // A signed text that is not exactly the issued challenge does not verify.
    const tampered: AppFetch = async (url, init) => {
      if (url !== NODE_SDK_OWNERSHIP_URLS.verifyUrl) return inPage(url, init);
      const body = JSON.parse(String(init.body)) as {
        proof: { message: string };
      };
      body.proof.message = `${body.proof.message} `;
      return inPage(url, { ...init, body: JSON.stringify(body) });
    };
    await expect(
      requestWalletOwnershipVerdict(connection, {
        ...NODE_SDK_OWNERSHIP_URLS,
        fetch: tampered,
      }),
    ).resolves.toMatchObject({ verified: false, reason: "malformed-message" });
    // An expired challenge does not verify.
    const late: AppFetch = async (url, init) => {
      if (url === NODE_SDK_OWNERSHIP_URLS.verifyUrl) now += 10 * 60_000;
      return inPage(url, init);
    };
    await expect(
      requestWalletOwnershipVerdict(connection, {
        ...NODE_SDK_OWNERSHIP_URLS,
        fetch: late,
      }),
    ).resolves.toMatchObject({ verified: false, reason: "expired" });
  });
});
