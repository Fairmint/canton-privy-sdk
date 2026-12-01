/**
 * Both SDK paths, end to end over the real pieces: the SDK's CIP-0103 backend (`createCantonPrivyServer`, through the
 * runtime's HTTP route), the user's CIP-0103 provider, and each path's token wallet (`connectTokenWallet`). Only the
 * participant, the registry and the Privy wallet are simulated. Every check runs once per path, with the same
 * expectations: the two paths have the same user-visible features.
 */
import { describe, expect, it } from "vitest";

import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import { formatUnits, parseUnits } from "../server/decimal.js";
import type { SimulationRuntime } from "../server/runtime.js";
import { SIM_ALICE } from "../server/simulatedRegistry.js";
import {
  APPROVE,
  connectTokenWallet,
  setupSimulation,
  useSimulatedNetwork,
} from "./testing.js";
import { SDK_IDS, type DemoTokenWallet, type SdkId } from "./tokenWallet.js";

/** `x` as the ledger prints it (10 decimals), so both paths' amounts compare equal. */
const amount = (value: string) => formatUnits(parseUnits(value) ?? -1n);

useSimulatedNetwork();

describe.each(SDK_IDS)("the %s token wallet", (sdk: SdkId) => {
  const connect = (
    runtime: SimulationRuntime,
    provider: Cip103Provider,
    partyId: string,
    isActive?: () => boolean,
  ): DemoTokenWallet =>
    connectTokenWallet(sdk, {
      runtime,
      provider,
      partyId,
      ...(isActive ? { isActive } : {}),
    });

  it("accepts a mint offer, offers and withdraws a transfer, and answers incoming offers", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    const wallet = connect(runtime, provider, partyId);

    runtime.faucetMintOffer(partyId, 100);
    const offers = (await wallet.load()).mintOffers;
    expect(offers).toHaveLength(1);
    expect(amount(offers[0]!.amount)).toBe(amount("100"));
    await wallet.acceptMintOffer(offers[0]!.contractId);
    const afterMint = await wallet.load();
    expect(afterMint.mintOffers).toHaveLength(0);
    expect(afterMint.holdings).toBe(1);
    expect(amount(afterMint.unlocked)).toBe(amount("100"));

    const sent = await wallet.sendTransfer({
      receiver: SIM_ALICE,
      amount: "10",
      memo: "Lunch",
    });
    expect(sent.updateId).toMatch(/^simulated-update-/u);
    const { outgoing } = await wallet.load();
    expect(outgoing).toHaveLength(1);
    expect(outgoing[0]).toMatchObject({ receiver: SIM_ALICE, memo: "Lunch" });
    expect(amount((await wallet.load()).unlocked)).toBe(amount("90"));
    await wallet.withdrawTransfer(outgoing[0]!.contractId);
    expect(amount((await wallet.load()).unlocked)).toBe(amount("100"));

    runtime.faucetIncomingTransfer(partyId, 5);
    const incoming = (await wallet.load()).incoming;
    expect(incoming).toHaveLength(1);
    expect(incoming[0]!.sender).toBe(SIM_ALICE);
    expect(amount(incoming[0]!.amount)).toBe(amount("5"));
    await wallet.acceptTransfer(incoming[0]!.contractId);
    expect(amount((await wallet.load()).unlocked)).toBe(amount("105"));

    runtime.faucetIncomingTransfer(partyId, 5);
    const second = (await wallet.load()).incoming;
    const holdingsBefore = runtime.getState().tokens.holdings;
    await wallet.rejectTransfer(second[0]!.contractId);
    // The faucet gift was never backed by a holding: rejecting it returns nothing to alice.
    expect(runtime.getState().tokens.holdings).toBe(holdingsBefore);
    const final = await wallet.load();
    expect(amount(final.unlocked)).toBe(amount("105"));
    expect(final.incoming).toStrictEqual([]);
    expect(final.outgoing).toStrictEqual([]);
  });

  it("proves ownership: the app server verifies the signed challenge", async () => {
    const { runtime, partyId, provider } = await setupSimulation();
    const wallet = connect(runtime, provider, partyId);
    expect(await wallet.proveOwnership()).toStrictEqual({
      verified: true,
      verifiedBy: "server",
      partyId,
    });
    // Each proof takes its own single-use challenge (each path's own test checks a challenge verifies once).
    await expect(wallet.proveOwnership()).resolves.toMatchObject({
      verified: true,
    });
  });

  it("the app's dialog is the consent; declining is 4001 with no signature, confirming signs", async () => {
    let answer = false;
    const {
      runtime,
      partyId,
      provider,
      user: holder,
    } = await setupSimulation(async () => answer);
    const wallet = connect(runtime, provider, partyId);
    runtime.faucetMintOffer(partyId, 1);
    const [offer] = (await wallet.load()).mintOffers;
    const signedBefore = holder.signings.length;
    await expect(
      wallet.acceptMintOffer(offer!.contractId),
    ).rejects.toMatchObject({ code: 4001 });
    expect(holder.signings.length).toBe(signedBefore);

    answer = true;
    await expect(
      wallet.acceptMintOffer(offer!.contractId),
    ).resolves.toMatchObject({
      updateId: expect.stringMatching(/^simulated-update-/u),
    });
    expect(holder.signings.at(-1)).toMatchObject({
      chainType: "canton",
      hash: expect.stringMatching(/^0x[0-9a-f]+$/u),
    });
  });

  it("rejects the second of two concurrent accepts of one mint offer (-32003)", async () => {
    const {
      runtime,
      partyId,
      user: holder,
      providerFor,
    } = await setupSimulation();
    runtime.faucetMintOffer(partyId, 7);
    const first = connect(runtime, await providerFor(APPROVE), partyId);
    const second = connect(runtime, await providerFor(APPROVE), partyId);
    const [offer] = (await first.load()).mintOffers;
    const signed = holder.signings.length;
    // `first` is prepared, then held at its signature while `second` runs to completion.
    const release = holder.holdNextSignature();
    const late = first.acceptMintOffer(offer!.contractId);
    await expect.poll(() => holder.signings.length).toBe(signed + 1);
    await second.acceptMintOffer(offer!.contractId);
    release();
    await expect(late).rejects.toMatchObject({ code: -32003 });
    expect(runtime.getState().tokens).toMatchObject({
      holdings: 1,
      mintOffers: 0,
    });
  });

  it("refuses every write once the session it belongs to ended (isActive)", async () => {
    const {
      runtime,
      partyId,
      provider,
      user: holder,
    } = await setupSimulation();
    runtime.faucetMintOffer(partyId, 1);
    const wallet = connect(runtime, provider, partyId, () => false);
    const [offer] = (await wallet.load()).mintOffers;
    const signed = holder.signings.length;
    await expect(wallet.acceptMintOffer(offer!.contractId)).rejects.toThrow();
    expect(holder.signings.length).toBe(signed);
    expect(runtime.getState().tokens.mintOffers).toBe(1);
  });

  it("the server's rules refuse a command outside them (-32000)", async () => {
    const { provider } = await setupSimulation();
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
  });
});
