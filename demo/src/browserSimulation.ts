import type { CantonPrivyTransport } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchTransport } from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyRpcRequest } from "@fairmint/canton-privy-sdk";
import {
  createSimulationServer,
  type SimulationServer,
} from "../server/simulationBackend.js";
import { SimulationLedger } from "../server/simulationService.js";
import type { SimulationState } from "./types";

/**
 * Runs the app server's side of the simulation in the page, so the static Pages build needs no `/api` server: the
 * SDK's server over the in-memory participant, reached through the same fetch client as the local server. It is a
 * stand-in for a server, with a throwaway binding secret and an in-memory replay store; a real app never runs the
 * backend in the browser. There is no managed wallet here: that wallet kind is server-only.
 */
export class BrowserSimulation {
  #ledger = new SimulationLedger();
  #server: Promise<SimulationServer> = createSimulationServer(this.#ledger);

  readonly client: CantonPrivyTransport = createCantonPrivyFetchTransport({
    url: "/simulated-backend",
    fetch: async (_url, init) => {
      const reply = await (
        await this.#server
      ).call(JSON.parse(String(init?.body)) as CantonPrivyRpcRequest, {
        type: "session",
      });
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    },
  });

  async getSimulationState(): Promise<SimulationState> {
    return this.#ledger.getState();
  }

  async resetSimulation(): Promise<SimulationState> {
    this.#ledger = new SimulationLedger();
    this.#server = createSimulationServer(this.#ledger);
    return this.#ledger.getState();
  }
}
