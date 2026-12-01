import type { CantonPrivyTransport } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchTransport } from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyRpcRequest } from "@fairmint/canton-privy-sdk";

import type { WalletSdkAppApi } from "../integrations/wallet-sdk/server.js";
import {
  OwnershipChallenges,
  type OwnershipChallenge,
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

type WalletSdkServer = Omit<WalletSdkAppApi, "ownershipChallenge">;

/**
 * Runs the app server's side of the simulation in the page, so the static Pages build needs no `/api` server: the
 * SDK's server over the in-memory participant, reached through the same fetch client as the local server, the
 * ownership challenges, and the wallet-sdk path's app server. It is a stand-in for a server, with a throwaway binding
 * secret and an in-memory replay store; a real app never runs the backend in the browser. There is no managed wallet
 * here: that wallet kind is server-only.
 */
export class BrowserSimulation {
  #ledger = new SimulationLedger();
  #server: Promise<SimulationServer> = createSimulationServer(this.#ledger);
  readonly #challenges = new OwnershipChallenges();
  /** The wallet-sdk path's app server: loaded on first use (its own chunk), rebuilt for each simulation. */
  #walletSdk: Promise<WalletSdkServer> | null = null;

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

  /** The issued challenges, each taken once by a verifier. */
  readonly challenges = {
    take: (nonce: string) => this.#challenges.take(nonce),
  };

  /** The wallet-sdk path's app server, as the page calls it. */
  readonly walletSdk: WalletSdkServer = {
    state: async (partyId) => (await this.#walletSdkServer()).state(partyId),
    build: async (action) => (await this.#walletSdkServer()).build(action),
    // The app server's check, run in the page: say so.
    verifyOwnership: async (nonce, proof) => ({
      ...(await (await this.#walletSdkServer()).verifyOwnership(nonce, proof)),
      verifiedBy: "page",
    }),
  };

  async getSimulationState(): Promise<SimulationState> {
    return this.#ledger.getState();
  }

  async resetSimulation(): Promise<SimulationState> {
    this.#ledger = new SimulationLedger();
    this.#server = createSimulationServer(this.#ledger);
    this.#challenges.clear();
    this.#walletSdk = null;
    return this.#ledger.getState();
  }

  async faucetMintOffer(partyId: string, amount: number): Promise<void> {
    this.#ledger.faucetMintOffer(partyId, amount);
  }

  async faucetIncomingTransfer(partyId: string, amount: number): Promise<void> {
    this.#ledger.faucetIncomingTransfer(partyId, amount);
  }

  async ownershipChallenge(partyId: string): Promise<OwnershipChallenge> {
    if (!this.#ledger.getState().parties.some((p) => p.partyId === partyId)) {
      throw new SimulationHttpError(404, "Create the party first.");
    }
    return this.#challenges.issue(partyId, SIMULATION_NETWORK_ID);
  }

  #walletSdkServer(): Promise<WalletSdkServer> {
    this.#walletSdk ??= import("../integrations/wallet-sdk/server.js").then(
      ({ createWalletSdkAppServer }) =>
        createWalletSdkAppServer({
          participantUrl: SIM_PARTICIPANT_URL,
          participantToken: SIM_PARTICIPANT_TOKEN,
          registryUrl: SIM_REGISTRAR_REGISTRY_URL,
          synchronizerId: SIM_SYNCHRONIZER_ID,
          challenges: this.challenges,
        }),
    );
    return this.#walletSdk;
  }
}
