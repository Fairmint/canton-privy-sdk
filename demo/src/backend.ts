import type { CantonPrivyCip103Client } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchClient } from "@fairmint/canton-privy-sdk/browser";
import type {
  WalletOwnershipChallenge,
  WalletOwnershipProof,
} from "@fairmint/canton-node-sdk/build/src/wallets/index.js";

import type { OwnershipVerdict } from "../server/ownershipChallenges.js";
import {
  CANTON_BACKEND_URL,
  createManagedParty,
  faucetIncomingTransfer,
  faucetMintOffer,
  getSimulationState,
  recordManagedNote,
  requestOwnershipChallenge,
  resetSimulation,
  verifyOwnershipOnServer,
} from "./api";
import { BrowserSimulation } from "./browserSimulation";
import type { ManagedOperationResult, SimulationState } from "./types";

/**
 * Abstracts where the simulation runs, so the page never branches on it. The local `npm run dev` server exposes the
 * backend route, the faucets, the ownership challenge and verification, and the managed-wallet routes (`server`
 * mode); the static Pages build runs the same backend in the page (`simulated` mode), where the server-only managed
 * wallet kind is unavailable.
 */
export interface DemoBackend {
  readonly simulated: boolean;
  /** What the user-signed provider and onboarding reach: the app server's one backend route. */
  readonly client: CantonPrivyCip103Client;
  /** Bumped by every reset: a token wallet opened before it refuses its writes (`createWallet`'s `isActive`). */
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
  /** A single-use ownership challenge from the app server. */
  ownershipChallenge(partyId: string): Promise<WalletOwnershipChallenge>;
  /** The app server's verdict on a proof (in the static build, the page's stand-in check). */
  verifyOwnership(
    proof: WalletOwnershipProof,
    challenge: WalletOwnershipChallenge,
  ): Promise<OwnershipVerdict>;
}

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
      verifyOwnership: (proof, challenge) =>
        simulation.verifyOwnership(proof, challenge),
    };
  }

  return {
    simulated: false,
    client: createCantonPrivyFetchClient({ url: CANTON_BACKEND_URL }),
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
    verifyOwnership: (proof, challenge) =>
      verifyOwnershipOnServer(challenge.nonce, proof),
  };
}
