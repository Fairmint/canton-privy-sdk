import type { CantonPrivyTransport } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchTransport } from "@fairmint/canton-privy-sdk/browser";
import {
  CANTON_BACKEND_URL,
  createManagedParty,
  getSimulationState,
  recordManagedNote,
  resetSimulation,
} from "./api";
import { BrowserSimulation } from "./browserSimulation";
import type { ManagedOperationResult, SimulationState } from "./types";

/**
 * Abstracts where the simulation runs, so the page never branches on it. The local `npm run dev` server exposes the
 * backend route, and the managed-wallet routes (`server`
 * mode); the static Pages build runs the same backend in the page (`simulated` mode), where the server-only managed
 * wallet kind is unavailable.
 */
export interface DemoBackend {
  readonly simulated: boolean;
  /** What the user provider and onboarding reach: the app server's one backend route. */
  readonly client: CantonPrivyTransport;
  /** Bumped by every reset: the provider is rebuilt for the new simulation. */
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
    };
  }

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
  };
}
