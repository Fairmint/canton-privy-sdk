import type { CantonPrivyPreparedOperation } from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyFetchTransport,
  type CantonPrivyBrowserTransport,
} from "@fairmint/canton-privy-sdk/browser";

import {
  createManagedParty,
  getSimulationState,
  prepareBrowserNote,
  recordManagedNote,
  resetSimulation,
} from "./api";
import { BrowserSimulation } from "./browserSimulation";
import type { ManagedOperationResult, SimulationState } from "./types";

/**
 * Abstracts where the simulation runs. The local `npm run dev` server exposes the
 * `/api/*` routes (`server` mode); the static Pages build runs the identical
 * simulation in-browser (`simulated` mode) so no backend is required.
 */
export interface DemoBackend {
  readonly simulated: boolean;
  readonly transport: CantonPrivyBrowserTransport;
  getSimulationState(): Promise<SimulationState>;
  resetSimulation(): Promise<SimulationState>;
  prepareBrowserNote(input: {
    readonly requestId: string;
    readonly partyId: string;
    readonly publicKeyBase64: string;
    readonly note: string;
  }): Promise<CantonPrivyPreparedOperation>;
  createManagedParty(input: {
    readonly requestId: string;
    readonly partyHint: string;
  }): Promise<ManagedOperationResult>;
  recordManagedNote(input: {
    readonly requestId: string;
    readonly partyId: string;
    readonly note: string;
  }): Promise<ManagedOperationResult>;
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
      transport: simulation.transport,
      getSimulationState: () => simulation.getSimulationState(),
      resetSimulation: () => simulation.resetSimulation(),
      prepareBrowserNote: (input) => simulation.prepareBrowserNote(input),
      createManagedParty: (input) => simulation.createManagedParty(input),
      recordManagedNote: (input) => simulation.recordManagedNote(input),
    };
  }

  return {
    simulated: false,
    transport: createCantonPrivyFetchTransport({
      preparePartyUrl: "/api/browser/party/prepare",
      submitOperationUrl: "/api/browser/operations/submit",
    }),
    getSimulationState,
    resetSimulation,
    prepareBrowserNote,
    createManagedParty,
    recordManagedNote,
  };
}
