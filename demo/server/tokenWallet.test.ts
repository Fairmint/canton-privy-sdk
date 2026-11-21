/**
 * End to end over the real pieces: the SDK's CIP-0103 backend (`createCantonPrivyCip103Backend`, through the runtime's
 * HTTP route), the user-signed CIP-0103 provider, and node-sdk's `createWallet` against the simulated registry. Only
 * the participant, the registry and the Privy wallet are simulated.
 */
import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  describeCantonPrivySigningIntent,
  ed25519PublicKeyBase64ToSolanaAddress,
  type CantonPrivySigningIntent,
} from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyCip103Provider,
  createCantonPrivyFetchClient,
  onboardCantonPrivyParty,
  type CantonPrivyApproval,
  type PrivySolanaSignUiOptions,
} from "@fairmint/canton-privy-sdk/browser";
import { verifyWalletOwnership } from "@fairmint/canton-node-sdk";
import {
  WalletError,
  WalletSubmitError,
  createWallet,
  proveWalletOwnership,
  type Cip103Provider,
  type Wallet,
} from "@fairmint/canton-node-sdk/wallets";

import { SimulationRuntime } from "./runtime.js";
import {
  SIM_ALICE,
  SIM_INSTRUMENT,
  createSimulatedRegistry,
} from "./simulatedRegistry.js";
import {
  SIMULATION_AUDIENCE,
  SIMULATION_NETWORK_ID,
} from "./simulationService.js";

const PROMPT: CantonPrivyApproval = {
  mode: "privy-prompt",
  prompt: describeCantonPrivySigningIntent,
};

interface Signing {
  readonly uiOptions: PrivySolanaSignUiOptions;
}

/** One simulated user: a node:crypto key standing in for the Privy embedded wallet, and the runtime's HTTP route. */
function user(runtime: SimulationRuntime) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyBase64 = publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const signings: Signing[] = [];
  let nextGate: Promise<void> | null = null;
  const backend = createCantonPrivyFetchClient({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const reply = await runtime.handleCanton(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    },
  });
  const walletWith = (approval: CantonPrivyApproval) => ({
    kind: "user-signed" as const,
    privyWallet: {
      address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
      // The SDK refuses app-confirm for anything but the Privy embedded wallet.
      standardWallet: { name: "Privy", isPrivyWallet: true },
    },
    approval,
    signMessage: async (input: {
      message: Uint8Array;
      options: { uiOptions: PrivySolanaSignUiOptions };
    }) => {
      signings.push({ uiOptions: input.options.uiOptions });
      const gate = nextGate;
      nextGate = null;
      if (gate) await gate;
      return {
        signature: new Uint8Array(sign(null, input.message, privateKey)),
      };
    },
  });
  return {
    backend,
    signings,
    walletWith,
    /** Hold the next signature until the returned release is called. */
    holdNextSignature(): () => void {
      let release = () => {};
      nextGate = new Promise<void>((resolve) => {
        release = resolve;
      });
      return release;
    },
  };
}

async function setup(approval: CantonPrivyApproval = PROMPT) {
  const runtime = new SimulationRuntime();
  const reads: string[] = [];
  const read = runtime.ledger.transactions.read;
  (runtime.ledger.transactions as { read: typeof read }).read = async (
    input,
  ) => {
    reads.push(input.resource);
    return read(input);
  };
  const alice = user(runtime);
  const party = await onboardCantonPrivyParty({
    wallet: alice.walletWith(PROMPT),
    audience: SIMULATION_AUDIENCE,
    backend: alice.backend,
    requestId: "onboard-1",
    partyHint: "holder",
  });
  const providerFor = (walletApproval: CantonPrivyApproval) =>
    createCantonPrivyCip103Provider({
      wallet: alice.walletWith(walletApproval),
      audience: SIMULATION_AUDIENCE,
      partyId: party.partyId,
      networkId: SIMULATION_NETWORK_ID,
      backend: alice.backend,
    });
  const provider = await providerFor(approval);
  const walletFor = (
    walletProvider: Cip103Provider,
    options: { readonly isActive?: () => boolean } = {},
  ) =>
    createWallet({
      provider: walletProvider,
      partyId: party.partyId,
      network: "devnet",
      registry: createSimulatedRegistry(),
      ...options,
    });
  const wallet = walletFor(provider);
  return {
    runtime,
    reads,
    partyId: party.partyId,
    user: alice,
    provider,
    providerFor,
    wallet,
    walletFor,
  };
}

async function unlocked(wallet: Wallet): Promise<string> {
  const state = await wallet.loadState();
  return state.balances[0]?.unlocked ?? "0";
}

describe("createWallet over the user-signed provider and the simulated registry", () => {
  it("accepts a mint offer, offers and withdraws a transfer, and answers incoming offers", async () => {
    const { runtime, partyId, wallet } = await setup();

    runtime.faucetMintOffer(partyId, 100);
    const offers = (await wallet.loadState()).mintOffers;
    expect(offers).toHaveLength(1);
    expect(offers[0]).toMatchObject({
      holder: partyId,
      amount: "100.0000000000",
      instrumentId: SIM_INSTRUMENT,
    });
    await wallet.acceptMintOffer(offers[0]!.contractId);
    const afterMint = await wallet.loadState();
    expect(afterMint.mintOffers).toHaveLength(0);
    expect(afterMint.holdings.map((h) => h.amount)).toStrictEqual([
      "100.0000000000",
    ]);

    const request = {
      receiver: SIM_ALICE,
      instrumentId: SIM_INSTRUMENT,
      amount: "10",
    };
    const plan = await wallet.planTransfer({ ...request, memo: "Lunch" });
    expect(plan.kind).toBe("offer");
    const sent = await plan.submit();
    expect(sent.kind).toBe("offer");
    const { outgoing } = (await wallet.loadState()).transferOffers;
    expect(outgoing).toHaveLength(1);
    expect(outgoing[0]).toMatchObject({ receiver: SIM_ALICE, memo: "Lunch" });
    expect(await unlocked(wallet)).toBe("90.0000000000");
    await wallet.withdrawTransferOffer(outgoing[0]!.contractId);
    expect(await unlocked(wallet)).toBe("100.0000000000");

    runtime.faucetIncomingTransfer(partyId, 5);
    const incoming = (await wallet.loadState()).transferOffers.incoming;
    expect(incoming).toHaveLength(1);
    expect(incoming[0]).toMatchObject({
      sender: SIM_ALICE,
      amount: "5.0000000000",
    });
    await wallet.acceptTransferOffer(incoming[0]!.contractId);
    expect(await unlocked(wallet)).toBe("105.0000000000");

    runtime.faucetIncomingTransfer(partyId, 5);
    const second = (await wallet.loadState()).transferOffers.incoming;
    const holdingsBefore = runtime.getState().tokens.holdings;
    await wallet.rejectTransferOffer(second[0]!.contractId);
    // The faucet gift was never backed by a holding: rejecting it returns nothing to alice.
    expect(runtime.getState().tokens.holdings).toBe(holdingsBefore);
    const final = await wallet.loadState();
    expect(final.balances[0]?.unlocked).toBe("105.0000000000");
    expect(final.transferOffers).toStrictEqual({ incoming: [], outgoing: [] });
  });

  it("proves ownership: node-sdk's proof verifies with the root verifyWalletOwnership, once", async () => {
    const { runtime, partyId, provider } = await setup();
    const challenge = runtime.ownershipChallenge(partyId);
    const proof = await proveWalletOwnership(
      { provider, partyId, network: "devnet" },
      { challenge },
    );
    expect(
      verifyWalletOwnership(proof, {
        expectedNonce: challenge.nonce,
        expectedDomain: challenge.domain,
        expectedPartyId: partyId,
      }),
    ).toMatchObject({ verified: true });
    expect(runtime.verifyOwnership(challenge.nonce, proof)).toStrictEqual({
      verified: true,
      verifiedBy: "server",
      partyId,
    });
    // Single use.
    expect(runtime.verifyOwnership(challenge.nonce, proof)).toMatchObject({
      verified: false,
      reason: "unknown-challenge",
    });
  });

  it("app-confirm: the app's dialog is the consent; declining is 4001 (rejected-by-user), confirming signs silently", async () => {
    const intents: CantonPrivySigningIntent[] = [];
    let answer = false;
    const {
      runtime,
      partyId,
      wallet,
      user: holder,
    } = await setup({
      mode: "app-confirm",
      confirm: async (intent) => {
        intents.push(intent);
        return answer;
      },
    });
    runtime.faucetMintOffer(partyId, 1);
    const [offer] = (await wallet.loadState()).mintOffers;
    const signedBefore = holder.signings.length;
    const declined = wallet.acceptMintOffer(offer!.contractId);
    await expect(declined).rejects.toBeInstanceOf(WalletSubmitError);
    await expect(declined).rejects.toMatchObject({
      outcome: "rejected-by-user",
      code: 4001,
    });
    expect(holder.signings.length).toBe(signedBefore);
    expect(intents[0]).toMatchObject({ kind: "transaction", partyId });

    answer = true;
    await wallet.acceptMintOffer(offer!.contractId);
    expect(holder.signings.at(-1)?.uiOptions).toStrictEqual({
      showWalletUIs: false,
    });
  });

  it("privy-prompt: Privy's modal (showWalletUIs: true) approves and the write succeeds", async () => {
    const { runtime, partyId, wallet, user: holder } = await setup();
    runtime.faucetMintOffer(partyId, 1);
    const [offer] = (await wallet.loadState()).mintOffers;
    await expect(
      wallet.acceptMintOffer(offer!.contractId),
    ).resolves.toMatchObject({
      updateId: expect.stringMatching(/^simulated-update-/u),
    });
    expect(holder.signings.at(-1)?.uiOptions).toMatchObject({
      showWalletUIs: true,
      isCancellable: true,
      title: "Accept mint offer",
    });
  });

  it("refuses a command outside the rules (-32000) and one the participant does not run (failed)", async () => {
    const { provider, wallet } = await setup();
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: [
            {
              ExerciseCommand: {
                templateId: "#some-package:Some.Module:Asset",
                contractId: "00ab12",
                choice: "Asset_Transfer",
                choiceArgument: {},
              },
            },
          ],
        },
      }),
    ).rejects.toMatchObject({ code: -32000, data: { submitted: false } });
    // The token-wallet rules allow a DA preapproval create; the simulated participant does not run it.
    await expect(
      wallet.createTransferPreapproval({
        instrumentAdmin: SIM_INSTRUMENT.admin,
      }),
    ).rejects.toMatchObject({ outcome: "failed", code: -32000 });
  });

  it("rejects the second of two concurrent accepts of one mint offer (-32003, failed)", async () => {
    const {
      runtime,
      partyId,
      user: holder,
      providerFor,
      walletFor,
    } = await setup();
    runtime.faucetMintOffer(partyId, 7);
    const first = walletFor(await providerFor(PROMPT));
    const second = walletFor(await providerFor(PROMPT));
    const [offer] = (await first.loadState()).mintOffers;
    const signed = holder.signings.length;
    // `first` is prepared, then held at its signature while `second` runs to completion.
    const release = holder.holdNextSignature();
    const late = first.acceptMintOffer(offer!.contractId);
    await expect.poll(() => holder.signings.length).toBe(signed + 1);
    await second.acceptMintOffer(offer!.contractId);
    release();
    await expect(late).rejects.toBeInstanceOf(WalletSubmitError);
    await expect(late).rejects.toMatchObject({
      outcome: "failed",
      code: -32003,
    });
    expect(runtime.getState().tokens).toMatchObject({
      holdings: 1,
      mintOffers: 0,
    });
  });

  it("refuses a transfer that lists one input holding twice (-32000)", async () => {
    const { runtime, partyId, provider, walletFor } = await setup();
    runtime.faucetMintOffer(partyId, 100);
    const sent: { method: string; params?: unknown }[] = [];
    const recording: typeof provider = {
      ...provider,
      request: ((args: { method: string; params?: unknown }) => {
        sent.push(args);
        return provider.request(args as never);
      }) as typeof provider.request,
    };
    const wallet = walletFor(recording);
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
    expect(await unlocked(wallet)).toBe("90.0000000000");
  });

  it("reads one snapshot as the ledger end, then the unpaged ACS at that offset (Canton 3.5 serves no paged POST)", async () => {
    const { reads, wallet } = await setup();
    reads.length = 0;
    await wallet.loadState();
    expect(reads).toStrictEqual([
      "/v2/state/ledger-end",
      "/v2/state/active-contracts",
    ]);
  });

  it("refuses every write once the session it belongs to ended (isActive)", async () => {
    const { runtime, partyId, provider, walletFor } = await setup();
    runtime.faucetMintOffer(partyId, 1);
    const wallet = walletFor(provider, { isActive: () => false });
    const [offer] = (await wallet.loadState()).mintOffers;
    await expect(
      wallet.acceptMintOffer(offer!.contractId),
    ).rejects.toBeInstanceOf(WalletError);
    expect(runtime.getState().tokens.mintOffers).toBe(1);
  });
});
