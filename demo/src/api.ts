import {
  parseCantonPrivyOperationReceipt,
  parseCantonPrivyPreparedOperation,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
} from "@fairmint/canton-privy-sdk";

import type { ManagedOperationResult, SimulationState } from "./types";

export const SIMULATION_AUDIENCE = "canton-privy-local-demo";

export async function getSimulationState(): Promise<SimulationState> {
  return requestJson<SimulationState>("/api/state");
}

export async function resetSimulation(): Promise<SimulationState> {
  return requestJson<SimulationState>("/api/reset", {});
}

export async function prepareBrowserNote(input: {
  readonly requestId: string;
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly note: string;
}): Promise<CantonPrivyPreparedOperation> {
  return parseCantonPrivyPreparedOperation(
    await requestJson<unknown>("/api/browser/note/prepare", {
      audience: SIMULATION_AUDIENCE,
      ...input,
    }),
  );
}

export function assertReceiptMatchesPrepared(
  prepared: Pick<
    CantonPrivyPreparedOperation,
    "operationId" | "requestId" | "partyId"
  >,
  value: unknown,
): CantonPrivyOperationReceipt {
  const receipt = parseCantonPrivyOperationReceipt(value);
  if (
    receipt.operationId !== prepared.operationId ||
    receipt.requestId !== prepared.requestId ||
    receipt.partyId !== prepared.partyId
  ) {
    throw new Error(
      "The local operation receipt does not match the signed request.",
    );
  }
  return receipt;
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
  if (!response.ok) {
    const message =
      isRecord(value) && typeof value.error === "string"
        ? value.error
        : `The local API returned ${String(response.status)}.`;
    throw new Error(message);
  }
  return value as T;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
