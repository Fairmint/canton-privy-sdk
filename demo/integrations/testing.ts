/**
 * Tests only: a simulated user and party over a `SimulationRuntime`, the simulated network for a test file, and one
 * `DemoTokenWallet` per SDK path wired in process. The app server's API is direct calls (the local server's HTTP routes
 * and the static build's in-page server make the same calls).
 */
import { generateKeyPairSync, sign } from "node:crypto";

import { afterAll, beforeAll } from "vitest";

import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty,
  type CantonPrivyAppConfirm,
  type Cip103Provider,
  type PrivyCantonSignRawHashInput,
} from "@fairmint/canton-privy-sdk/browser";

import { SimulationRuntime } from "../server/runtime.js";
import { installSimulatedNetwork } from "../server/simulatedNetwork.js";
import {
  SIMULATION_AUDIENCE,
  SIMULATION_NETWORK_ID,
  type SimulationLedger,
} from "../server/simulationService.js";
import {
  SIM_PARTICIPANT_TOKEN,
  SIM_PARTICIPANT_URL,
} from "../server/simulatedParticipantApi.js";
import {
  SIM_REGISTRAR_REGISTRY_URL,
  SIM_SYNCHRONIZER_ID,
} from "../server/simulatedRegistry.js";
import { createNodeSdkTokenWallet } from "./node-sdk/wallet.js";
import { verifyNodeSdkOwnership } from "./node-sdk/server.js";
import type { DemoTokenWallet, SdkId } from "./tokenWallet.js";
import { createWalletSdkAppServer } from "./wallet-sdk/server.js";
import { createWalletSdkTokenWallet } from "./wallet-sdk/wallet.js";

export function connectTokenWallet(
  sdk: SdkId,
  context: {
    readonly runtime: SimulationRuntime;
    readonly provider: Cip103Provider;
    readonly partyId: string;
    readonly isActive?: () => boolean;
  },
): DemoTokenWallet {
  const { runtime, provider, partyId } = context;
  const isActive = context.isActive ?? (() => true);
  const ownershipChallenge = async (party: string) =>
    runtime.ownershipChallenge(party);
  if (sdk === "node-sdk") {
    return createNodeSdkTokenWallet({
      provider,
      partyId,
      isActive,
      app: {
        ownershipChallenge,
        verifyOwnership: async (nonce, proof) =>
          verifyNodeSdkOwnership(runtime.challenges, nonce, proof),
      },
    });
  }
  const server = createWalletSdkAppServer({
    participantUrl: SIM_PARTICIPANT_URL,
    participantToken: SIM_PARTICIPANT_TOKEN,
    registryUrl: SIM_REGISTRAR_REGISTRY_URL,
    synchronizerId: SIM_SYNCHRONIZER_ID,
    challenges: runtime.challenges,
  });
  return createWalletSdkTokenWallet({
    provider,
    partyId,
    isActive,
    app: { ...server, ownershipChallenge },
  });
}

/** The user agrees to everything in the app's dialog. */
export const APPROVE: CantonPrivyAppConfirm = async () => true;

/** One simulated user: a node:crypto key standing in for the Privy canton embedded wallet, and the runtime's HTTP route. */
export function simulatedUser(runtime: SimulationRuntime) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyDer = publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const signings: PrivyCantonSignRawHashInput[] = [];
  let nextGate: Promise<void> | null = null;
  const transport = createCantonPrivyFetchTransport({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const reply = await runtime.handleCanton(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    },
  });
  const walletWith = (appConfirm: CantonPrivyAppConfirm) => ({
    kind: "user" as const,
    // As usePrivy().user.linkedAccounts lists Privy's canton embedded wallet.
    privyWallet: {
      address: fingerprintEd25519PublicKey(publicKeyDer),
      publicKey: `00${Buffer.from(publicKeyDer, "base64").subarray(-32).toString("hex")}`,
      chainType: "canton",
      walletClientType: "privy",
    },
    appConfirm,
    // useSignRawHash().signRawHash: no UI of its own.
    signRawHash: async (input: PrivyCantonSignRawHashInput) => {
      signings.push(input);
      const gate = nextGate;
      nextGate = null;
      if (gate) await gate;
      const signature = sign(
        null,
        Buffer.from(input.hash.slice(2), "hex"),
        privateKey,
      );
      return { signature: `0x${signature.toString("hex")}` };
    },
  });
  return {
    transport,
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

/** The runtime whose ledger the simulated network answers for: the latest `setupSimulation`'s (one test at a time). */
let current: SimulationRuntime | null = null;

/** Installs the simulated network for a test file, over the ledger of the latest `setupSimulation`. */
export function useSimulatedNetwork(): void {
  let uninstall = () => {};
  beforeAll(() => {
    uninstall = installSimulatedNetwork((): SimulationLedger => {
      if (!current) throw new Error("No simulation runtime.");
      return current.ledger;
    });
  });
  afterAll(() => uninstall());
}

export async function setupSimulation(
  approval: CantonPrivyAppConfirm = APPROVE,
) {
  const runtime = new SimulationRuntime();
  current = runtime;
  const reads: string[] = [];
  const read = runtime.ledger.transactions.read;
  (runtime.ledger.transactions as { read: typeof read }).read = async (
    input,
  ) => {
    reads.push(input.resource);
    return read(input);
  };
  const holder = simulatedUser(runtime);
  const party = await onboardCantonPrivyParty({
    wallet: holder.walletWith(APPROVE),
    audience: SIMULATION_AUDIENCE,
    transport: holder.transport,
    requestId: "onboard-1",
    partyHint: "holder",
  });
  const providerFor = (walletApproval: CantonPrivyAppConfirm) =>
    createCantonPrivyProvider({
      wallet: holder.walletWith(walletApproval),
      audience: SIMULATION_AUDIENCE,
      partyId: party.partyId,
      networkId: SIMULATION_NETWORK_ID,
      transport: holder.transport,
    });
  const provider = await providerFor(approval);
  return {
    runtime,
    reads,
    partyId: party.partyId,
    user: holder,
    provider,
    providerFor,
  };
}
