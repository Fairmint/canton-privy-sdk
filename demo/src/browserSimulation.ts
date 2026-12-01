import type { CantonPrivyTransport } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchTransport } from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyRpcRequest } from "@fairmint/canton-privy-sdk";

import type { AppFetch, SdkId } from "../integrations/tokenWallet.js";
import {
  OwnershipChallenges,
  type ChallengeStore,
} from "../server/ownershipChallenges.js";
import {
  createSimulationServer,
  type SimulationServer,
} from "../server/simulationBackend.js";
import { installSimulatedNetwork } from "../server/simulatedNetwork.js";
import {
  SIM_PARTICIPANT_TOKEN,
  SIM_PARTICIPANT_URL,
} from "../server/simulatedParticipantApi.js";
import {
  SIM_REGISTRAR_REGISTRY_URL,
  SIM_SYNCHRONIZER_ID,
} from "../server/simulatedRegistry.js";
import {
  SIMULATION_NETWORK_ID,
  SimulationHttpError,
  SimulationLedger,
} from "../server/simulationService.js";
import type { SimulationState } from "./types";

type Routes = (request: Request) => Promise<Response | null>;

/**
 * Runs the app server's side of the simulation in the page, so the static Pages build needs no `/api` server: the
 * SDK's server over the in-memory participant, reached through the same fetch client as the local server, and each SDK
 * path's app server routes (`appFetch`), answered in the page. It is a stand-in for a server, with a throwaway binding
 * secret and an in-memory replay store; a real app never runs the backend in the browser. There is no managed wallet
 * here: that wallet kind is server-only.
 */
export class BrowserSimulation {
  #ledger = new SimulationLedger();
  #server: Promise<SimulationServer> = createSimulationServer(this.#ledger);
  readonly #challenges = new OwnershipChallenges();
  /** Each path's app server routes: loaded on first use (each its own chunk), rebuilt for each simulation. */
  #routes = new Map<SdkId, Promise<Routes>>();

  constructor() {
    // The simulated participant and registry answer at their fixed URLs in the page too (once: never uninstalled).
    installSimulatedNetwork(() => this.#ledger);
  }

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

  /** The playground's hand-written challenge store, for the parties of this ledger. */
  readonly #challengeStore: ChallengeStore = {
    issue: (partyId, network = SIMULATION_NETWORK_ID) => {
      if (!this.#ledger.getState().parties.some((p) => p.partyId === partyId)) {
        throw new SimulationHttpError(404, "Create the party first.");
      }
      return this.#challenges.issue(partyId, network);
    },
    take: (nonce) => this.#challenges.take(nonce),
  };

  /** How the path's page reaches its app server here: its routes, answered in the page. */
  appFetch(sdk: SdkId): AppFetch {
    return async (url, init) => {
      try {
        const routes = await this.#routesOf(sdk);
        const answer = await routes(
          new Request(new URL(url, "http://simulation.invalid"), init),
        );
        return (
          answer ??
          Response.json({ error: "API route not found." }, { status: 404 })
        );
      } catch (error) {
        return Response.json(
          { error: error instanceof Error ? error.message : String(error) },
          { status: error instanceof SimulationHttpError ? error.status : 500 },
        );
      }
    };
  }

  async getSimulationState(): Promise<SimulationState> {
    return this.#ledger.getState();
  }

  async resetSimulation(): Promise<SimulationState> {
    this.#ledger = new SimulationLedger();
    this.#server = createSimulationServer(this.#ledger);
    this.#challenges.clear();
    this.#routes.clear();
    return this.#ledger.getState();
  }

  async faucetMintOffer(partyId: string, amount: number): Promise<void> {
    this.#ledger.faucetMintOffer(partyId, amount);
  }

  async faucetIncomingTransfer(partyId: string, amount: number): Promise<void> {
    this.#ledger.faucetIncomingTransfer(partyId, amount);
  }

  #routesOf(sdk: SdkId): Promise<Routes> {
    let routes = this.#routes.get(sdk);
    if (!routes) {
      routes =
        sdk === "node-sdk"
          ? // node-sdk's challenger is Node-only: the static build's stand-in answers its routes.
            import("../integrations/node-sdk/pageVerifier.js").then(
              ({ createPageOwnershipRoutes }) =>
                createPageOwnershipRoutes(this.#challengeStore),
            )
          : Promise.all([
              import("../integrations/wallet-sdk/server.js"),
              import("../integrations/wallet-sdk/routes.js"),
            ]).then(
              ([{ createWalletSdkAppServer }, { createWalletSdkRoutes }]) =>
                createWalletSdkRoutes(
                  createWalletSdkAppServer({
                    participantUrl: SIM_PARTICIPANT_URL,
                    participantToken: SIM_PARTICIPANT_TOKEN,
                    registryUrl: SIM_REGISTRAR_REGISTRY_URL,
                    synchronizerId: SIM_SYNCHRONIZER_ID,
                    challenges: this.#challengeStore,
                  }),
                ),
            );
      this.#routes.set(sdk, routes);
    }
    return routes;
  }
}
