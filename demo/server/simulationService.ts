/**
 * An in-memory stand-in for the Canton participant the app server hosts its parties on: the ledger ports the SDK's
 * CIP-0103 backend calls (`CantonPrivyCip103Ledger` and `CantonPrivyPartyLedger`). Browser-safe (WebCrypto only), so
 * the static build runs the same simulation in the page.
 */
import {
  bytesToBase64,
  base64ToBytes,
  type CantonPrivyCip103Command,
} from "@fairmint/canton-privy-sdk";
import type {
  CantonPrivyCip103Ledger,
  CantonPrivyPartyLedger,
} from "@fairmint/canton-privy-sdk/server";

export const SIMULATION_AUDIENCE = "canton-privy-local-demo";
export const SIMULATION_SYNCHRONIZER_ID = "local-simulation-synchronizer";
/** The one template the simulation's command rules allow: a note its owner creates. */
export const NOTE_TEMPLATE_ID = "#canton-privy-demo:Demo.Note:Note" as const;

export type SimulationControlMode = "browser" | "managed";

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

export class SimulationHttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "SimulationHttpError";
    this.status = status;
  }
}

/** The `CreateCommand` of a note, as the browser and the managed provider send it. */
export function noteCommand(
  partyId: string,
  text: string,
): CantonPrivyCip103Command {
  return {
    CreateCommand: {
      templateId: NOTE_TEMPLATE_ID,
      createArguments: { owner: partyId, text },
    },
  };
}

/** The note's owner and text, if `command` is a note `CreateCommand`, or null. */
export function readNoteCommand(
  command: CantonPrivyCip103Command,
): { readonly owner: string; readonly text: string } | null {
  const create = command.CreateCommand;
  const args = create?.["createArguments"];
  if (
    Object.keys(command).length !== 1 ||
    create?.["templateId"] !== NOTE_TEMPLATE_ID ||
    !isRecord(args) ||
    typeof args["owner"] !== "string" ||
    typeof args["text"] !== "string"
  ) {
    return null;
  }
  return { owner: args["owner"], text: args["text"] };
}

/** The simulated participant: parties, notes and the ledger offset, in memory. */
export class SimulationLedger {
  readonly #now: () => number;
  readonly #parties = new Map<string, SimulationParty>();
  readonly #notes = new Map<string, SimulationNote>();
  /** Command deduplication: a party's command ID executes once. */
  readonly #updates = new Map<
    string,
    { readonly updateId: string; readonly completionOffset: number }
  >();
  readonly #isManagedKey: (publicKeyBase64: string) => boolean;
  #offset = 0;
  #prepared = 0;
  #operations = 0;

  constructor(
    options: {
      readonly now?: () => number;
      /** Whether a (DER) key is a managed wallet's, so its party shows as managed. */
      readonly isManagedKey?: (publicKeyBase64: string) => boolean;
    } = {},
  ) {
    this.#now = options.now ?? Date.now;
    this.#isManagedKey = options.isManagedKey ?? (() => false);
  }

  readonly transactions: CantonPrivyCip103Ledger = {
    prepareSubmission: async (input) => {
      const note = readNoteCommand(input.command);
      if (!note || note.owner !== input.partyId) {
        throw {
          code: -32000,
          message: "Only the party's own note is offered.",
        };
      }
      if (!this.#parties.has(input.partyId)) {
        throw {
          code: -32001,
          message: "Create the simulated party before recording a note.",
        };
      }
      if (note.text.trim().length === 0 || note.text.length > 280) {
        throw { code: -32000, message: "Notes are 1-280 characters." };
      }
      this.#prepared += 1;
      this.#operations += 1;
      const transaction = JSON.stringify({
        partyId: input.partyId,
        commandId: input.commandId,
        text: note.text,
      });
      return {
        preparedTransaction: bytesToBase64(
          new TextEncoder().encode(transaction),
        ),
        // Canton's prepared hashes differ per prepare; so do these.
        preparedTransactionHashHex: await sha256Hex(
          `${transaction}#${String(this.#prepared)}`,
        ),
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      };
    },
    executeSubmissionAndWait: async (input) => {
      const transaction = JSON.parse(
        new TextDecoder().decode(base64ToBytes(input.preparedTransaction)),
      ) as { partyId: string; commandId: string; text: string };
      // Canton deduplicates per submitting party, so two parties may reuse a command ID.
      const dedupKey = JSON.stringify([
        transaction.partyId,
        transaction.commandId,
      ]);
      const prior = this.#updates.get(dedupKey);
      if (prior) return prior;
      const party = this.#parties.get(transaction.partyId);
      if (!party) {
        throw {
          code: -32003,
          message: "The simulated party was reset before submission.",
        };
      }
      this.#offset += 1;
      const update = {
        updateId: `simulated-update-${String(this.#offset)}`,
        completionOffset: this.#offset,
      };
      const note: SimulationNote = {
        noteId: update.updateId,
        partyId: party.partyId,
        text: transaction.text,
        controlMode: party.controlMode,
        recordedAt: new Date(this.#now()).toISOString(),
      };
      this.#notes.set(note.noteId, note);
      this.#updates.set(dedupKey, update);
      return update;
    },
    read: async (input) => {
      if (input.resource === "/v2/state/ledger-end") {
        return { offset: this.#offset };
      }
      return input.resource === "/v2/state/active-contracts-page"
        ? { activeContracts: [], activeAtOffset: this.#offset }
        : [];
    },
  };

  readonly parties: CantonPrivyPartyLedger = {
    generateTopology: async (input) => {
      this.#prepared += 1;
      this.#operations += 1;
      const topology = JSON.stringify({
        partyHint: input.partyHint,
        publicKeyBase64: input.publicKeyBase64,
      });
      return {
        partyId: `${input.partyHint}::${input.publicKeyFingerprint}`,
        // A Canton topology multi-hash starts with 0x12 0x20; a fresh one per prepare, as each prepare is a new
        // operation.
        multiHashHex: `1220${await sha256Hex(`${topology}#${String(this.#prepared)}`)}`,
        topologyTransactions: [
          bytesToBase64(new TextEncoder().encode(topology)),
        ],
      };
    },
    allocate: async (input) => {
      if (this.#parties.has(input.partyId))
        return { outcome: "already-existed" };
      const topology = JSON.parse(
        new TextDecoder().decode(
          base64ToBytes(input.topologyTransactions[0] ?? ""),
        ),
      ) as { partyHint: string; publicKeyBase64: string };
      this.#parties.set(input.partyId, {
        partyId: input.partyId,
        partyHint: topology.partyHint,
        publicKeyBase64: topology.publicKeyBase64,
        controlMode: this.#isManagedKey(topology.publicKeyBase64)
          ? "managed"
          : "browser",
        createdAt: new Date(this.#now()).toISOString(),
      });
      return { outcome: "created" };
    },
  };

  getState(): SimulationState {
    return {
      simulationOnly: true,
      parties: [...this.#parties.values()],
      notes: [...this.#notes.values()],
      operationCount: this.#operations,
    };
  }

  reset(): SimulationState {
    this.#parties.clear();
    this.#notes.clear();
    this.#updates.clear();
    this.#offset = 0;
    this.#operations = 0;
    return this.getState();
  }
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

async function sha256Hex(value: string): Promise<string> {
  const digest = new Uint8Array(
    await globalThis.crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(value),
    ),
  );
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
