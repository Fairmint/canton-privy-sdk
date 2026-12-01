import type { CantonPrivyTransport } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchTransport } from "@fairmint/canton-privy-sdk/browser";

import type { WalletSdkAppApi } from "../integrations/wallet-sdk/server.js";
import type {
  OwnershipChallenge,
  OwnershipVerdict,
} from "../server/ownershipChallenges.js";
import {
  CANTON_BACKEND_URL,
  createManagedParty,
  faucetIncomingTransfer,
  faucetMintOffer,
  getSimulationState,
  recordManagedNote,
  requestOwnershipChallenge,
  resetSimulation,
  verifyNodeSdkOwnership,
  walletSdkRoutes,
} from "./api";
import { installSimulatedRegistryProxy } from "../server/simulatedNetwork.js";
import { BrowserSimulation } from "./browserSimulation";
import type { ManagedOperationResult, SimulationState } from "./types";

/**
 * Abstracts where the simulation runs, so the page never branches on it. The local `npm run dev` server exposes the
 * backend route, the faucets, the ownership challenge, each SDK path's app server routes and the managed-wallet routes
 * (`server` mode); the static Pages build runs the same backend in the page (`simulated` mode), where the server-only
 * managed wallet kind is unavailable.
 */
export interface DemoBackend {
  readonly simulated: boolean;
  /** What the user provider and onboarding reach: the app server's one backend route. */
  readonly client: CantonPrivyTransport;
  /** Bumped by every reset: the provider and the token wallet are rebuilt, and the old wallet refuses its writes. */
  readonly generation: number;
  /** Managed wallets are server-only: absent in the static build. */
  readonly managed: {
    createManagedParty(input: {
      readonly requestId: string;
      readonly partyHint: string;
    }): Promise<ManagedOperationResult>;
    recordManagedNote(input: {
      readonly requestId: string;
      readonly partyId: string;
      readonly note: string;
    }): Promise<ManagedOperationResult>;
  } | null;
  getSimulationState(): Promise<SimulationState>;
  resetSimulation(): Promise<SimulationState>;
  /** Simulation only, outside CIP-0103: the simulated registrar offers the party a mint. */
  faucetMintOffer(partyId: string, amount: number): Promise<void>;
  /** Simulation only, outside CIP-0103: simulated alice offers the party a transfer. */
  faucetIncomingTransfer(partyId: string, amount: number): Promise<void>;
  /** A single-use ownership challenge from the app server, for either SDK path. */
  ownershipChallenge(partyId: string): Promise<OwnershipChallenge>;
  /** The node-sdk path's app server: its verdict on a proof (in the static build, the page's stand-in check). */
  readonly nodeSdk: {
    verifyOwnership(nonce: string, proof: unknown): Promise<OwnershipVerdict>;
  };
  /** The wallet-sdk path's app server: reads, command builds and its ownership check. */
  readonly walletSdk: Omit<WalletSdkAppApi, "ownershipChallenge">;
}

/** The proof the node-sdk path's page sends (node-sdk's `WalletOwnershipProof`), named without importing node-sdk. */
type PageProof = Parameters<
  (typeof import("../integrations/node-sdk/pageVerifier.js"))["verifyOwnershipInPage"]
>[0];

/**
 * `__DEMO_SIMULATED__` is inlined by Vite `define` at build time: `"true"` for
 * static builds (GitHub Pages) so the app runs the in-browser simulation, and
 * unset for the dev server, where the `typeof` guard falls back to the `/api`
 * backend.
 */
const simulated =
  typeof __DEMO_SIMULATED__ !== "undefined" && __DEMO_SIMULATED__ === "true";

export function createDemoBackend(): DemoBackend {
  let generation = 0;
  if (simulated) {
    const simulation = new BrowserSimulation();
    return {
      simulated: true,
      client: simulation.client,
      get generation() {
        return generation;
      },
      managed: null,
      getSimulationState: () => simulation.getSimulationState(),
      resetSimulation: async () => {
        generation += 1;
        return simulation.resetSimulation();
      },
      faucetMintOffer: (partyId, amount) =>
        simulation.faucetMintOffer(partyId, amount),
      faucetIncomingTransfer: (partyId, amount) =>
        simulation.faucetIncomingTransfer(partyId, amount),
      ownershipChallenge: (partyId) => simulation.ownershipChallenge(partyId),
      nodeSdk: {
        // node-sdk's verifier is Node-only, so the static build checks the proof in the page (its own chunk).
        async verifyOwnership(nonce, proof) {
          const issued = simulation.challenges.take(nonce);
          if (!issued) {
            return {
              verified: false,
              verifiedBy: "page",
              reason: "unknown-challenge",
              message: "The challenge is unknown, already used or expired.",
            };
          }
          const { verifyOwnershipInPage } =
            await import("../integrations/node-sdk/pageVerifier.js");
          return verifyOwnershipInPage(proof as PageProof, issued);
        },
      },
      walletSdk: simulation.walletSdk,
    };
  }

  // node-sdk's wallet calls the registry from the page: the local server answers it (a real app installs nothing).
  installSimulatedRegistryProxy(window.location.origin);
  return {
    simulated: false,
    client: createCantonPrivyFetchTransport({ url: CANTON_BACKEND_URL }),
    get generation() {
      return generation;
    },
    managed: { createManagedParty, recordManagedNote },
    getSimulationState,
    resetSimulation: async () => {
      generation += 1;
      return resetSimulation();
    },
    faucetMintOffer: async (partyId, amount) => {
      await faucetMintOffer({ partyId, amount });
    },
    faucetIncomingTransfer: async (partyId, amount) => {
      await faucetIncomingTransfer({ partyId, amount });
    },
    ownershipChallenge: requestOwnershipChallenge,
    nodeSdk: { verifyOwnership: verifyNodeSdkOwnership },
    walletSdk: walletSdkRoutes,
  };
}
