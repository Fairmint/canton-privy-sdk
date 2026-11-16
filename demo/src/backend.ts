import type { CantonPrivyCip103Client } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchClient } from "@fairmint/canton-privy-sdk/browser";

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
 * Abstracts where the simulation runs. The local `npm run dev` server exposes the backend route and the managed-wallet
 * routes (`server` mode); the static Pages build runs the same backend in the page (`simulated` mode), where the
 * server-only managed wallet kind is unavailable.
 */
export interface DemoBackend {
  readonly simulated: boolean;
  /** What the user-signed provider and onboarding reach: the app server's one backend route. */
  readonly client: CantonPrivyCip103Client;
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
  if (simulated) {
    const simulation = new BrowserSimulation();
    return {
      simulated: true,
      client: simulation.client,
      managed: null,
      getSimulationState: () => simulation.getSimulationState(),
      resetSimulation: () => simulation.resetSimulation(),
    };
  }

  return {
    simulated: false,
    client: createCantonPrivyFetchClient({ url: CANTON_BACKEND_URL }),
    managed: { createManagedParty, recordManagedNote },
    getSimulationState,
    resetSimulation,
  };
}
