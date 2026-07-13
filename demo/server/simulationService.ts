import { randomUUID } from "node:crypto";

import {
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  deriveCantonPrivyStableId,
  validateCantonSigningRequest,
  verifyCantonEd25519Signature,
  type CantonEd25519SigningRequest,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
} from "@fairmint/canton-privy-sdk";

export const SIMULATION_AUDIENCE = "canton-privy-local-demo";
export const SIMULATION_SYNCHRONIZER_ID = "local-simulation-synchronizer";

export type SimulationControlMode = "browser" | "managed";
export type SimulationAction = "create-party" | "record-note";

export interface SimulationParty {
  readonly partyId: string;
  readonly partyHint: string;
  readonly publicKeyBase64: string;
  readonly controlMode: SimulationControlMode;
  readonly createdAt: string;
}

export interface SimulationNote {
  readonly noteId: string;
  readonly partyId: string;
  readonly text: string;
  readonly controlMode: SimulationControlMode;
  readonly recordedAt: string;
}

export interface SimulationState {
  readonly simulationOnly: true;
  readonly parties: readonly SimulationParty[];
  readonly notes: readonly SimulationNote[];
  readonly operationCount: number;
}

interface PreparedRecord {
  readonly action: SimulationAction;
  readonly controlMode: SimulationControlMode;
  readonly identity: string;
  readonly prepared: CantonPrivyPreparedOperation;
  readonly partyHint?: string;
  readonly note?: string;
  receipt?: CantonPrivyOperationReceipt;
  signatureBase64?: string;
}

export class SimulationHttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "SimulationHttpError";
    this.status = status;
  }
}

export class CantonSimulationService {
  readonly #now: () => number;
  readonly #verifySignature: typeof verifyCantonEd25519Signature;
  readonly #operations = new Map<string, PreparedRecord>();
  readonly #requests = new Map<string, string>();
  readonly #parties = new Map<string, SimulationParty>();
  readonly #notes = new Map<string, SimulationNote>();

  constructor(
    options: {
      readonly now?: () => number;
      readonly verifySignature?: typeof verifyCantonEd25519Signature;
    } = {},
  ) {
    this.#now = options.now ?? Date.now;
    this.#verifySignature =
      options.verifySignature ?? verifyCantonEd25519Signature;
  }

  prepareParty(input: {
    readonly audience: string;
    readonly requestId: string;
    readonly partyHint: string;
    readonly publicKeyBase64: string;
    readonly controlMode: SimulationControlMode;
  }): CantonPrivyPreparedOperation {
    assertAudience(input.audience);
    const requestId = requiredIdentifier(input.requestId, "requestId");
    const partyHint = normalizePartyHint(input.partyHint);
    const publicKeyBase64 = requiredString(
      input.publicKeyBase64,
      "publicKeyBase64",
    );
    const publicKeyFingerprint =
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
    const partyId = `${partyHint}::${publicKeyFingerprint}`;
    const identity = JSON.stringify({
      action: "create-party",
      controlMode: input.controlMode,
      partyHint,
      publicKeyBase64,
    });
    const existing = this.#findRequest(
      input.controlMode,
      "create-party",
      requestId,
      identity,
    );
    if (existing) return existing.prepared;

    return this.#prepare({
      action: "create-party",
      controlMode: input.controlMode,
      identity,
      partyId,
      publicKeyBase64,
      publicKeyFingerprint,
      requestId,
      partyHint,
    });
  }

  prepareNote(input: {
    readonly audience: string;
    readonly requestId: string;
    readonly partyId: string;
    readonly publicKeyBase64: string;
    readonly note: string;
    readonly controlMode: SimulationControlMode;
  }): CantonPrivyPreparedOperation {
    assertAudience(input.audience);
    const requestId = requiredIdentifier(input.requestId, "requestId");
    const partyId = requiredIdentifier(input.partyId, "partyId");
    const publicKeyBase64 = requiredString(
      input.publicKeyBase64,
      "publicKeyBase64",
    );
    const note = normalizeNote(input.note);
    const party = this.#parties.get(partyId);
    if (!party) {
      throw new SimulationHttpError(
        404,
        "Create the simulated party before recording a note.",
      );
    }
    if (
      party.publicKeyBase64 !== publicKeyBase64 ||
      party.controlMode !== input.controlMode
    ) {
      throw new SimulationHttpError(
        409,
        "The selected signer does not control this simulated party.",
      );
    }
    const publicKeyFingerprint =
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
    const identity = JSON.stringify({
      action: "record-note",
      controlMode: input.controlMode,
      note,
      partyId,
      publicKeyBase64,
    });
    const existing = this.#findRequest(
      input.controlMode,
      "record-note",
      requestId,
      identity,
    );
    if (existing) return existing.prepared;

    return this.#prepare({
      action: "record-note",
      controlMode: input.controlMode,
      identity,
      note,
      partyId,
      publicKeyBase64,
      publicKeyFingerprint,
      requestId,
    });
  }

  async submit(input: {
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
    readonly publicKeyBase64: string;
    readonly signatureBase64: string;
  }): Promise<CantonPrivyOperationReceipt> {
    const operation = this.#operations.get(input.operationId);
    if (!operation) {
      throw new SimulationHttpError(
        404,
        "The prepared operation was not found.",
      );
    }
    if (
      operation.prepared.requestId !== input.requestId ||
      operation.prepared.bindingToken !== input.bindingToken ||
      operation.prepared.publicKeyBase64 !== input.publicKeyBase64
    ) {
      throw new SimulationHttpError(
        409,
        "The submitted operation does not match its prepared binding.",
      );
    }
    if (operation.receipt) {
      if (operation.signatureBase64 !== input.signatureBase64) {
        throw new SimulationHttpError(
          409,
          "An idempotent replay must use the original signature.",
        );
      }
      return operation.receipt;
    }

    const signingRequest = toSigningRequest(operation.prepared);
    validateCantonSigningRequest(signingRequest, {
      publicKeyBase64: input.publicKeyBase64,
      now: this.#now,
      maxTtlMs: 5 * 60_000,
    });
    const valid = await this.#verifySignature({
      publicKeyBase64: input.publicKeyBase64,
      payloadHex: operation.prepared.payloadHex,
      signatureBase64: input.signatureBase64,
    });
    if (!valid) {
      throw new SimulationHttpError(
        401,
        "The backend rejected the Ed25519 signature.",
      );
    }
    validateCantonSigningRequest(signingRequest, {
      publicKeyBase64: input.publicKeyBase64,
      now: this.#now,
      maxTtlMs: 5 * 60_000,
    });

    const completedAt = new Date(this.#now()).toISOString();
    let outcome: CantonPrivyOperationReceipt["outcome"] = "submitted";
    let result: unknown;
    if (operation.action === "create-party") {
      const existing = this.#parties.get(operation.prepared.partyId);
      outcome = existing ? "already-existed" : "created";
      const party =
        existing ??
        ({
          partyId: operation.prepared.partyId,
          partyHint: operation.partyHint ?? "simulation-party",
          publicKeyBase64: operation.prepared.publicKeyBase64,
          controlMode: operation.controlMode,
          createdAt: completedAt,
        } satisfies SimulationParty);
      this.#parties.set(party.partyId, party);
      result = { simulationOnly: true, action: operation.action, party };
    } else {
      if (!this.#parties.has(operation.prepared.partyId)) {
        throw new SimulationHttpError(
          409,
          "The simulated party was reset before submission.",
        );
      }
      const note: SimulationNote = {
        noteId: deriveCantonPrivyStableId("simulation_note", [
          operation.prepared.operationId,
        ]),
        partyId: operation.prepared.partyId,
        text: operation.note ?? "",
        controlMode: operation.controlMode,
        recordedAt: completedAt,
      };
      this.#notes.set(note.noteId, note);
      result = { simulationOnly: true, action: operation.action, note };
    }

    const receipt: CantonPrivyOperationReceipt = {
      operationId: operation.prepared.operationId,
      requestId: operation.prepared.requestId,
      partyId: operation.prepared.partyId,
      outcome,
      completedAt,
      result,
    };
    operation.signatureBase64 = input.signatureBase64;
    operation.receipt = receipt;
    return receipt;
  }

  getState(): SimulationState {
    return {
      simulationOnly: true,
      parties: [...this.#parties.values()],
      notes: [...this.#notes.values()],
      operationCount: this.#operations.size,
    };
  }

  reset(): SimulationState {
    this.#operations.clear();
    this.#requests.clear();
    this.#parties.clear();
    this.#notes.clear();
    return this.getState();
  }

  #prepare(input: {
    readonly action: SimulationAction;
    readonly controlMode: SimulationControlMode;
    readonly identity: string;
    readonly partyId: string;
    readonly publicKeyBase64: string;
    readonly publicKeyFingerprint: string;
    readonly requestId: string;
    readonly partyHint?: string;
    readonly note?: string;
  }): CantonPrivyPreparedOperation {
    const operationId = deriveCantonPrivyStableId("simulation_operation", [
      input.controlMode,
      input.action,
      input.requestId,
      input.partyId,
      input.identity,
    ]);
    const preparedAt = this.#now();
    const issuedAt = new Date(preparedAt).toISOString();
    const expiresAt = new Date(preparedAt + 5 * 60_000).toISOString();
    const payloadBytes = new TextEncoder().encode(
      JSON.stringify({
        protocol: "canton-privy-local-simulation",
        version: 1,
        audience: SIMULATION_AUDIENCE,
        action: input.action,
        operationId,
        requestId: input.requestId,
        partyId: input.partyId,
        publicKeyFingerprint: input.publicKeyFingerprint,
        ...(input.partyHint ? { partyHint: input.partyHint } : {}),
        ...(input.note ? { note: input.note } : {}),
      }),
    );
    const payloadHex = bytesToHex(payloadBytes);
    const prepared: CantonPrivyPreparedOperation = {
      protocol: "canton-privy",
      version: 1,
      audience: SIMULATION_AUDIENCE,
      operationId,
      requestId: input.requestId,
      purpose:
        input.action === "create-party"
          ? "external-party-topology"
          : "interactive-submission",
      partyId: input.partyId,
      publicKeyBase64: input.publicKeyBase64,
      publicKeyFingerprint: input.publicKeyFingerprint,
      synchronizerId: SIMULATION_SYNCHRONIZER_ID,
      payloadHex,
      payloadBase64: bytesToBase64(payloadBytes),
      issuedAt,
      expiresAt,
      bindingToken: randomUUID(),
      context: {
        audience: SIMULATION_AUDIENCE,
        action: input.action,
        controlMode: input.controlMode,
        requestId: input.requestId,
      },
    };
    const record: PreparedRecord = {
      action: input.action,
      controlMode: input.controlMode,
      identity: input.identity,
      prepared,
      ...(input.partyHint ? { partyHint: input.partyHint } : {}),
      ...(input.note ? { note: input.note } : {}),
    };
    this.#operations.set(operationId, record);
    this.#requests.set(
      requestKey(input.controlMode, input.action, input.requestId),
      operationId,
    );
    return prepared;
  }

  #findRequest(
    controlMode: SimulationControlMode,
    action: SimulationAction,
    requestId: string,
    identity: string,
  ): PreparedRecord | null {
    const operationId = this.#requests.get(
      requestKey(controlMode, action, requestId),
    );
    if (!operationId) return null;
    const record = this.#operations.get(operationId);
    if (!record) {
      throw new SimulationHttpError(409, "The request state is inconsistent.");
    }
    if (record.identity !== identity) {
      throw new SimulationHttpError(
        409,
        "The request ID was already used with different inputs.",
      );
    }
    return record;
  }
}

export function toSigningRequest(
  prepared: CantonPrivyPreparedOperation,
): CantonEd25519SigningRequest {
  return {
    operationId: prepared.operationId,
    purpose: prepared.purpose,
    partyId: prepared.partyId,
    publicKeyFingerprint: prepared.publicKeyFingerprint,
    publicKeyBase64: prepared.publicKeyBase64,
    synchronizerId: prepared.synchronizerId,
    payloadHex: prepared.payloadHex,
    payloadBase64: prepared.payloadBase64,
    issuedAt: prepared.issuedAt,
    expiresAt: prepared.expiresAt,
    ...(prepared.context ? { context: prepared.context } : {}),
  };
}

export function decodeSimulationPathname(
  requestUrl: string | undefined,
): string {
  try {
    return decodeURIComponent(
      new URL(requestUrl ?? "/", "http://localhost").pathname,
    );
  } catch {
    throw new SimulationHttpError(400, "The request URL is malformed.");
  }
}

function requestKey(
  controlMode: SimulationControlMode,
  action: SimulationAction,
  requestId: string,
): string {
  return `${controlMode}:${action}:${requestId}`;
}

function assertAudience(value: string): void {
  if (value !== SIMULATION_AUDIENCE) {
    throw new SimulationHttpError(400, "The simulation audience is invalid.");
  }
}

function requiredIdentifier(value: string, label: string): string {
  const normalized = requiredString(value, label);
  if (normalized.length > 256 || /[\r\n]/u.test(normalized)) {
    throw new SimulationHttpError(400, `${label} is invalid.`);
  }
  return normalized;
}

function requiredString(value: string, label: string): string {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized) {
    throw new SimulationHttpError(400, `${label} is required.`);
  }
  return normalized;
}

function normalizePartyHint(value: string): string {
  const normalized = requiredString(value, "partyHint").toLowerCase();
  if (!/^[a-z][a-z0-9-]{1,31}$/u.test(normalized)) {
    throw new SimulationHttpError(
      400,
      "Party hint must be 2-32 lowercase letters, digits, or hyphens.",
    );
  }
  return normalized;
}

function normalizeNote(value: string): string {
  const normalized = requiredString(value, "note");
  if (normalized.length > 280) {
    throw new SimulationHttpError(400, "Notes are limited to 280 characters.");
  }
  return normalized;
}

function bytesToHex(value: Uint8Array): string {
  return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}
