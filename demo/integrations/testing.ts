/**
 * Tests only: a simulated user and party over a `SimulationRuntime`, the simulated network for a test file, and one
 * `DemoTokenWallet` per SDK path. Each path's page reaches its app server over the local server's own API
 * (`createLocalApi`, Fetch API in and out), so the tests run every path's HTTP routes and JSON round trips.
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

import { createLocalApi } from "../server/api.js";
import { SimulationRuntime } from "../server/runtime.js";
import { installSimulatedNetwork } from "../server/simulatedNetwork.js";
import {
  SIMULATION_AUDIENCE,
  SIMULATION_NETWORK_ID,
  type SimulationLedger,
} from "../server/simulationService.js";
import { createNodeSdkTokenWallet } from "./node-sdk/wallet.js";
import type { AppFetch, DemoTokenWallet, SdkId } from "./tokenWallet.js";
import { createWalletSdkTokenWallet } from "./wallet-sdk/wallet.js";

/** The local server's origin, as the page's requests carry it (node-sdk's challenger binds the proof to its host). */
export const LOCAL_ORIGIN = "http://127.0.0.1:5173";

const apis = new WeakMap<
  SimulationRuntime,
  (request: Request) => Promise<Response>
>();

/** The page's `fetch` to the local server's API over `runtime`, in process, as a same-origin browser request. */
export function localApiFetch(runtime: SimulationRuntime): AppFetch {
  let api = apis.get(runtime);
  if (!api) {
    api = createLocalApi(runtime);
    apis.set(runtime, api);
  }
  const handle = api;
  return async (url, init) => {
    const headers = new Headers(init.headers);
    headers.set("origin", LOCAL_ORIGIN);
    return handle(
      new Request(new URL(url, LOCAL_ORIGIN), { ...init, headers }),
    );
  };
}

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
  const options = {
    provider,
    partyId,
    isActive: context.isActive ?? (() => true),
    appFetch: localApiFetch(runtime),
  };
  return sdk === "node-sdk"
    ? createNodeSdkTokenWallet(options)
    : createWalletSdkTokenWallet(options);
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
