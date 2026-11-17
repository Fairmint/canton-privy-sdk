import type {
  WalletOwnershipChallenge,
  WalletOwnershipProof,
} from "@fairmint/canton-node-sdk/build/src/wallets/index.js";

import type { OwnershipVerdict } from "../server/ownershipChallenges.js";
import type { ManagedOperationResult, SimulationState } from "./types";

export const SIMULATION_AUDIENCE = "canton-privy-local-demo";
/** The local server's one backend route (CIP-0103 and onboarding ops). */
export const CANTON_BACKEND_URL = "/api/canton";

export async function getSimulationState(): Promise<SimulationState> {
  return requestJson<SimulationState>("/api/state");
}

export async function resetSimulation(): Promise<SimulationState> {
  return requestJson<SimulationState>("/api/reset", {});
}

export async function createManagedParty(input: {
  readonly requestId: string;
  readonly partyHint: string;
}): Promise<ManagedOperationResult> {
  return requestJson<ManagedOperationResult>("/api/managed/party", input);
}

export async function recordManagedNote(input: {
  readonly requestId: string;
  readonly partyId: string;
  readonly note: string;
}): Promise<ManagedOperationResult> {
  return requestJson<ManagedOperationResult>("/api/managed/note", input);
}

export async function faucetMintOffer(input: {
  readonly partyId: string;
  readonly amount: number;
}): Promise<{ readonly contractId: string }> {
  return requestJson("/api/faucet/mint-offer", input);
}

export async function faucetIncomingTransfer(input: {
  readonly partyId: string;
  readonly amount: number;
}): Promise<{ readonly contractId: string }> {
  return requestJson("/api/faucet/incoming-transfer", input);
}

export async function requestOwnershipChallenge(
  partyId: string,
): Promise<WalletOwnershipChallenge> {
  return (
    await requestJson<{ readonly challenge: WalletOwnershipChallenge }>(
      "/api/ownership/challenge",
      { partyId },
    )
  ).challenge;
}

export async function verifyOwnershipOnServer(
  nonce: string,
  proof: WalletOwnershipProof,
): Promise<OwnershipVerdict> {
  return requestJson<OwnershipVerdict>("/api/ownership/verify", {
    nonce,
    proof,
  });
}

export function readApiError(value: unknown, status: number): string {
  return isRecord(value) && typeof value["error"] === "string"
    ? value["error"]
    : `The local API returned ${String(status)}.`;
}

async function requestJson<T>(url: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(
      url,
      body === undefined
        ? { method: "GET" }
        : {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body),
          },
    );
  } catch (cause) {
    throw new Error(
      "The local simulation server is unavailable. Start it with npm run dev.",
      { cause },
    );
  }
  const value: unknown = await response.json().catch(() => null);
  if (!response.ok) throw new Error(readApiError(value, response.status));
  return value as T;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
