import type { CantonPrivyCip103Client } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchClient } from "@fairmint/canton-privy-sdk/browser";

import {
  createSimulationBackend,
  type SimulationBackend,
} from "../server/simulationBackend.js";
import { SimulationLedger } from "../server/simulationService.js";
import type { SimulationState } from "./types";

/**
 * Runs the app server's side of the simulation in the page, so the static Pages build needs no `/api` server: the
 * SDK's backend over the in-memory participant, reached through the same fetch client as the local server. It is a
 * stand-in for a server, with a throwaway binding secret; a real app never runs the backend in the browser. There is
 * no managed wallet here: that wallet kind is server-only.
 */
export class BrowserSimulation {
  #ledger = new SimulationLedger();
  #backend: Promise<SimulationBackend> = createSimulationBackend(this.#ledger);

  readonly client: CantonPrivyCip103Client = createCantonPrivyFetchClient({
    url: "/simulated-backend",
    fetch: async (_url, init) => {
      const reply = await (
        await this.#backend
      ).handle(JSON.parse(String(init?.body)), { type: "session" });
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    },
  });

  async getSimulationState(): Promise<SimulationState> {
    return this.#ledger.getState();
  }

  async resetSimulation(): Promise<SimulationState> {
    this.#ledger = new SimulationLedger();
    this.#backend = createSimulationBackend(this.#ledger);
    return this.#ledger.getState();
  }
}
