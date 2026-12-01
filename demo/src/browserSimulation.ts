import type { CantonPrivyTransport } from "@fairmint/canton-privy-sdk";
import { createCantonPrivyFetchTransport } from "@fairmint/canton-privy-sdk/browser";
import type {
  WalletOwnershipChallenge,
  WalletOwnershipProof,
} from "@fairmint/canton-node-sdk/wallets";

import {
  OwnershipChallenges,
  type OwnershipVerdict,
} from "../server/ownershipChallenges.js";
import type { CantonPrivyRpcRequest } from "@fairmint/canton-privy-sdk";
import {
  createSimulationServer,
  type SimulationServer,
} from "../server/simulationBackend.js";
import {
  SIMULATION_NETWORK_ID,
  SimulationHttpError,
  SimulationLedger,
} from "../server/simulationService.js";
import { verifyOwnershipInPage } from "./ownership";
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
  readonly #challenges = new OwnershipChallenges();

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
    this.#challenges.clear();
    return this.#ledger.getState();
  }

  async faucetMintOffer(partyId: string, amount: number): Promise<void> {
    this.#ledger.faucetMintOffer(partyId, amount);
  }

  async faucetIncomingTransfer(partyId: string, amount: number): Promise<void> {
    this.#ledger.faucetIncomingTransfer(partyId, amount);
  }

  async ownershipChallenge(partyId: string): Promise<WalletOwnershipChallenge> {
    if (!this.#ledger.getState().parties.some((p) => p.partyId === partyId)) {
      throw new SimulationHttpError(404, "Create the party first.");
    }
    return this.#challenges.issue(partyId, SIMULATION_NETWORK_ID);
  }

  async verifyOwnership(
    proof: WalletOwnershipProof,
    challenge: WalletOwnershipChallenge,
  ): Promise<OwnershipVerdict> {
    const issued = this.#challenges.take(challenge.nonce);
    if (!issued) {
      return {
        verified: false,
        verifiedBy: "page",
        reason: "unknown-challenge",
        message: "The challenge is unknown, already used or expired.",
      };
    }
    return verifyOwnershipInPage(proof, {
      challenge: issued.challenge,
      partyId: issued.partyId,
    });
  }
}
