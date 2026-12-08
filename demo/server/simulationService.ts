/**
 * An in-memory stand-in for the Canton participant the app server hosts its parties on: the ledger ports the SDK's
 * CIP-0103 backend calls (`CantonLedgerPort` and `CantonPartyPort`). Browser-safe (WebCrypto only), so
 * the static build runs the same simulation in the page.
 *
 * It keeps active contracts with explicit stakeholders, so a party reads only what it is a stakeholder of, and it
 * runs the commands the demo's command rules allow: the note `CreateCommand`, and the token-wallet choices both
 * SDK paths send (`MintOffer_Accept` and `_Reject`, `TransferFactory_Transfer`, `TransferInstruction_Accept`, `_Reject`
 * and `_Withdraw`, `AllocationFactory_RequestBurn`, `BurnRequest_Cancel`, and the DA `TransferPreapproval` create and
 * `_Withdraw`). It is not Canton: no locks (an offer or burn request keeps its amount itself), no authorization model
 * beyond "the acting party is the controller", no topology beyond what onboarding generates (`partyTopology.ts`).
 */
import {
  type Cip103Command,
  type Cip103DisclosedContract,
} from "@fairmint/canton-privy-sdk";
import type {
  CantonLedgerPort,
  CantonLedgerRead,
  CantonPartyPort,
} from "@fairmint/canton-privy-sdk/server";
import { formatUnits, parseUnits } from "./decimal.js";

import {
  DA_TEMPLATES,
  REASON_META_KEY,
  SIM_ALICE,
  SIM_INSTRUMENT,
  SIM_OPERATOR,
  SIM_REGISTRAR,
  SIM_SYNCHRONIZER_ID,
  SIM_ALLOCATION_FACTORY_CID,
  SIM_TRANSFER_FACTORY_CID,
  TOKEN_INTERFACES,
  packageNameOf,
  reportedId,
} from "./simulatedRegistry.js";
import { SIM_PARTICIPANT_UID, encodePartyTopology } from "./partyTopology.js";
import {
  decodePreparedTransactionNote,
  encodePreparedTransaction,
} from "./preparedTransaction.js";

export const SIMULATION_AUDIENCE = "canton-privy-local-demo";
export const SIMULATION_SYNCHRONIZER_ID = SIM_SYNCHRONIZER_ID;
/** The providers' CIP-0103 `networkId` (`canton:<name>`). */
export const SIMULATION_NETWORK_ID = "canton:local-simulation";
/** The demo's own template: a note its owner creates. */
export const NOTE_TEMPLATE_ID = "#canton-privy-demo:Demo.Note:Note" as const;
/** Faucet amounts are 0 < amount <= this. */
export const MAX_FAUCET_AMOUNT = 1000;

export type SimulationControlMode = "browser" | "managed";

export interface SimulationParty {
  readonly partyId: string;
  readonly partyHint: string;
  readonly publicKeyDer: string;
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
  /** Active token contracts across every party. */
  readonly tokens: {
    readonly holdings: number;
    readonly mintOffers: number;
    readonly transferOffers: number;
    readonly burnRequests: number;
    readonly preapprovals: number;
  };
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
export function noteCommand(partyId: string, text: string): Cip103Command {
  return {
    CreateCommand: {
      templateId: NOTE_TEMPLATE_ID,
      createArguments: { owner: partyId, text },
    },
  };
}

/** The note's owner and text, if `command` is a note `CreateCommand`, or null. */
export function readNoteCommand(
  command: Cip103Command,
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

type ContractKind =
  | "note"
  | "holding"
  | "mintOffer"
  | "transferInstruction"
  | "transferFactory"
  | "allocationFactory"
  | "burnRequest"
  | "preapproval";

/** One active contract: its template (`#pkg:Module:Entity`), stakeholders and the interface views it offers. */
interface StoredContract {
  readonly contractId: string;
  readonly kind: ContractKind;
  readonly template: string;
  readonly signatories: readonly string[];
  readonly observers: readonly string[];
  readonly createArgument: Record<string, unknown>;
  /** Keyed by the interface's `#pkg:Module:Entity` id. */
  readonly views: Readonly<Record<string, Record<string, unknown>>>;
  readonly createdAt: string;
  readonly offset: number;
}

/** What a prepared command will do when executed; re-checked against the active contracts at execution. */
type Plan =
  | { readonly type: "note"; readonly text: string }
  | { readonly type: "accept-mint"; readonly offerCid: string }
  | { readonly type: "reject-mint"; readonly offerCid: string }
  | {
      readonly type: "preapproval";
      readonly instrumentAdmin: string;
      readonly instrumentIds: readonly string[];
    }
  | { readonly type: "remove-preapproval"; readonly cid: string }
  | {
      readonly type: "burn";
      readonly amount: string;
      readonly inputs: readonly string[];
      readonly reference: string;
      readonly requestedAt: string;
      readonly executeBefore: string;
    }
  | { readonly type: "cancel-burn"; readonly cid: string }
  | {
      readonly type: "transfer";
      readonly receiver: string;
      readonly amount: string;
      readonly inputs: readonly string[];
      readonly requestedAt: string;
      readonly executeBefore: string;
      readonly memo: string | null;
    }
  | {
      readonly type: "instruction";
      readonly cid: string;
      readonly action: "accept" | "reject" | "withdraw";
    };

interface PreparedPayload {
  readonly partyId: string;
  readonly commandId: string;
  readonly command: Cip103Command;
  readonly disclosedContractIds: readonly string[];
}

const INSTRUCTION_CHOICES = {
  TransferInstruction_Accept: "accept",
  TransferInstruction_Reject: "reject",
  TransferInstruction_Withdraw: "withdraw",
} as const;

/** -32000 (invalid input) while preparing; -32003 (the ledger rejected it) once it is executed. */
type Phase = "prepare" | "execute";

function refuse(phase: Phase, message: string): never {
  throw { code: phase === "prepare" ? -32000 : -32003, message };
}

/** The simulated participant: parties, active contracts and the ledger offset, in memory. */
export class SimulationLedger {
  readonly #now: () => number;
  readonly #parties = new Map<string, SimulationParty>();
  readonly #contracts = new Map<string, StoredContract>();
  /** Faucet transfer instructions: created from nothing, so rejecting or withdrawing one returns nothing. */
  readonly #unfunded = new Set<string>();
  /** Command deduplication: a party's command ID executes once. */
  readonly #updates = new Map<
    string,
    { readonly updateId: string; readonly completionOffset: number }
  >();
  readonly #isManagedKey: (publicKeyDer: string) => boolean;
  #offset = 0;
  #prepared = 0;
  #operations = 0;
  #contractCounter = 0;
  #faucets = 0;
  /** Burn requests name a locked holding; the simulation keeps the amount on the request and only numbers the lock. */
  #locks = 0;

  constructor(
    options: {
      readonly now?: () => number;
      /** Whether a (DER) key is a managed wallet's, so its party shows as managed. */
      readonly isManagedKey?: (publicKeyDer: string) => boolean;
    } = {},
  ) {
    this.#now = options.now ?? Date.now;
    this.#isManagedKey = options.isManagedKey ?? (() => false);
    this.#seed();
  }

  readonly transactions: CantonLedgerPort = {
    prepareSubmission: async (input) => {
      // The simulation runs one command per submission.
      const [command] = input.commands;
      if (command === undefined || input.commands.length !== 1) {
        throw {
          code: -32000,
          message: "The simulation runs exactly one command per submission.",
        };
      }
      // Validated here (-32000 / -32001) and again, against the then-active contracts, at execution (-32003).
      this.#plan(input.partyId, command, input.disclosedContracts, "prepare");
      this.#prepared += 1;
      this.#operations += 1;
      const payload: PreparedPayload = {
        partyId: input.partyId,
        commandId: input.commandId,
        command,
        disclosedContractIds: input.disclosedContracts.flatMap((contract) =>
          contract.contractId ? [contract.contractId] : [],
        ),
      };
      // A real prepared transaction (the backend recomputes its hash), fresh per prepare as Canton's are: its
      // transaction UUID and preparation time differ.
      return encodePreparedTransaction({
        partyId: input.partyId,
        commandId: input.commandId,
        synchronizerId: input.synchronizerId,
        note: JSON.stringify(payload),
        preparationTimeMs: this.#now(),
        hashingSchemeVersion: input.hashingSchemeVersion,
        // Required under V3, absent under V2.
        ...(input.hashingSchemeVersion === "HASHING_SCHEME_VERSION_V3"
          ? { maxRecordTime: input.maxRecordTime }
          : {}),
      });
    },
    executeSubmissionAndWait: async (input) => {
      const payload = JSON.parse(
        decodePreparedTransactionNote(input.preparedTransaction),
      ) as PreparedPayload;
      // Canton deduplicates per submitting party, so two parties may reuse a command ID.
      const dedupKey = JSON.stringify([payload.partyId, payload.commandId]);
      const prior = this.#updates.get(dedupKey);
      if (prior) return prior;
      if (!this.#parties.has(payload.partyId)) {
        throw {
          code: -32003,
          message: "The simulated party was reset before submission.",
        };
      }
      const plan = this.#plan(
        payload.partyId,
        payload.command,
        payload.disclosedContractIds.map((contractId) => ({
          contractId,
          createdEventBlob: "",
        })),
        "execute",
      );
      this.#offset += 1;
      const update = {
        updateId: `simulated-update-${String(this.#offset)}`,
        completionOffset: this.#offset,
      };
      this.#apply(payload.partyId, plan);
      this.#updates.set(dedupKey, update);
      return update;
    },
    read: async (input) => this.#read(input),
  };

  readonly parties: CantonPartyPort = {
    participantId: async () => SIM_PARTICIPANT_UID,
    generateTopology: async (input) => {
      this.#prepared += 1;
      this.#operations += 1;
      const partyId = `${input.partyHint}::${input.publicKeyFingerprint}`;
      // The real topology, deterministic for a party as Canton's is: the backend binds it and recomputes its hash.
      return {
        partyId,
        ...(await encodePartyTopology({
          partyId,
          publicKeyDer: input.publicKeyDer,
        })),
      };
    },
    allocate: async (input) => {
      if (this.#parties.has(input.partyId))
        return { outcome: "already-existed" };
      this.#parties.set(input.partyId, {
        partyId: input.partyId,
        partyHint: input.partyHint,
        publicKeyDer: input.publicKeyDer,
        controlMode: this.#isManagedKey(input.publicKeyDer)
          ? "managed"
          : "browser",
        createdAt: new Date(this.#now()).toISOString(),
      });
      return { outcome: "created" };
    },
    // Onboarding's recovery lookup: a party allocated here exists and is hosted here, so a repeat onboarding finds it
    // and signs nothing. The simulation hosts every party it knows, so there is no "exists elsewhere" case.
    findParty: async (input) =>
      this.#parties.has(input.partyId)
        ? { exists: true, hostedHere: true }
        : { exists: false },
    // Every party of the key the simulation knows: all hosted here, and the list is always complete.
    listParties: async (input) => ({
      parties: [...this.#parties.keys()]
        .filter((partyId) =>
          partyId.endsWith(`::${input.publicKeyFingerprint}`),
        )
        .map((partyId) => ({ partyId, hostedHere: true })),
      complete: true,
    }),
  };

  /**
   * The simulated registrar offers `partyId` a mint of `amount` DEMO. Not CIP-0103 and not the backend: the registrar
   * acts here, as DA's registrar does through its own registry service.
   */
  faucetMintOffer(partyId: string, amount: number): { contractId: string } {
    const units = this.#faucetUnits(partyId, amount);
    const now = this.#now();
    this.#faucets += 1;
    this.#offset += 1;
    const contract = this.#create({
      kind: "mintOffer",
      template: DA_TEMPLATES.mintOffer,
      signatories: [SIM_REGISTRAR],
      observers: [partyId, SIM_OPERATOR],
      createArgument: {
        operator: SIM_OPERATOR,
        provider: SIM_REGISTRAR,
        mint: {
          instrumentId: { ...SIM_INSTRUMENT },
          amount: units,
          holder: partyId,
          reference: `demo-faucet-${String(this.#faucets)}`,
          requestedAt: new Date(now - 60_000).toISOString(),
          executeBefore: new Date(now + 24 * 3_600_000).toISOString(),
        },
      },
    });
    return { contractId: contract.contractId };
  }

  /** Simulated alice offers `partyId` a transfer of `amount` DEMO (alice has no key: the simulation acts for her). */
  faucetIncomingTransfer(
    partyId: string,
    amount: number,
  ): { contractId: string } {
    const units = this.#faucetUnits(partyId, amount);
    const now = this.#now();
    this.#offset += 1;
    const contract = this.#createInstruction({
      sender: SIM_ALICE,
      receiver: partyId,
      amount: units,
      requestedAt: new Date(now - 60_000).toISOString(),
      executeBefore: new Date(now + 24 * 3_600_000).toISOString(),
      memo: "A simulated gift from alice",
    });
    this.#unfunded.add(contract.contractId);
    return { contractId: contract.contractId };
  }

  getState(): SimulationState {
    const active = [...this.#contracts.values()];
    const count = (kind: ContractKind) =>
      active.filter((contract) => contract.kind === kind).length;
    return {
      simulationOnly: true,
      parties: [...this.#parties.values()],
      notes: active
        .filter((contract) => contract.kind === "note")
        .map((contract) => {
          const owner = String(contract.createArgument["owner"]);
          return {
            noteId: contract.contractId,
            partyId: owner,
            text: String(contract.createArgument["text"]),
            controlMode: this.#parties.get(owner)?.controlMode ?? "browser",
            recordedAt: contract.createdAt,
          };
        }),
      operationCount: this.#operations,
      tokens: {
        holdings: count("holding"),
        mintOffers: count("mintOffer"),
        transferOffers: count("transferInstruction"),
        burnRequests: count("burnRequest"),
        preapprovals: count("preapproval"),
      },
    };
  }

  reset(): SimulationState {
    this.#parties.clear();
    this.#contracts.clear();
    this.#unfunded.clear();
    this.#updates.clear();
    this.#offset = 0;
    this.#operations = 0;
    this.#faucets = 0;
    this.#locks = 0;
    this.#seed();
    return this.getState();
  }

  /** Only the registrar's transfer and allocation factories: disclosed with transfers and burns, never read by a party. */
  #seed(): void {
    this.#contracts.set(SIM_ALLOCATION_FACTORY_CID, {
      contractId: SIM_ALLOCATION_FACTORY_CID,
      kind: "allocationFactory",
      template: DA_TEMPLATES.allocationFactory,
      signatories: [SIM_REGISTRAR],
      observers: [],
      createArgument: { admin: SIM_REGISTRAR },
      views: {},
      createdAt: new Date(this.#now()).toISOString(),
      offset: 0,
    });
    this.#contracts.set(SIM_TRANSFER_FACTORY_CID, {
      contractId: SIM_TRANSFER_FACTORY_CID,
      kind: "transferFactory",
      template: DA_TEMPLATES.transferRule,
      signatories: [SIM_REGISTRAR],
      observers: [],
      createArgument: { admin: SIM_REGISTRAR },
      views: {},
      createdAt: new Date(this.#now()).toISOString(),
      offset: 0,
    });
  }

  #faucetUnits(partyId: string, amount: number): string {
    if (!this.#parties.has(partyId)) {
      throw new SimulationHttpError(404, "Create the party first.");
    }
    if (
      typeof amount !== "number" ||
      !Number.isFinite(amount) ||
      amount <= 0 ||
      amount > MAX_FAUCET_AMOUNT
    ) {
      throw new SimulationHttpError(
        400,
        `amount must be greater than 0 and at most ${String(MAX_FAUCET_AMOUNT)}.`,
      );
    }
    const units = parseUnits(String(amount));
    if (units === null) {
      throw new SimulationHttpError(400, "amount must be a decimal.");
    }
    return formatUnits(units);
  }

  #create(
    contract: Omit<
      StoredContract,
      "contractId" | "createdAt" | "offset" | "views"
    > & {
      readonly views?: StoredContract["views"];
    },
  ): StoredContract {
    this.#contractCounter += 1;
    const stored: StoredContract = {
      views: {},
      ...contract,
      contractId: `00${this.#contractCounter.toString(16).padStart(64, "0")}`,
      createdAt: new Date(this.#now()).toISOString(),
      offset: this.#offset,
    };
    this.#contracts.set(stored.contractId, stored);
    return stored;
  }

  #createHolding(owner: string, amount: string): StoredContract {
    return this.#create({
      kind: "holding",
      template: DA_TEMPLATES.holding,
      signatories: [SIM_REGISTRAR, owner],
      observers: [SIM_OPERATOR],
      createArgument: {
        operator: SIM_OPERATOR,
        provider: SIM_REGISTRAR,
        registrar: SIM_REGISTRAR,
        owner,
        instrument: { source: SIM_REGISTRAR, id: SIM_INSTRUMENT.id },
        amount,
        lock: null,
      },
      views: {
        [TOKEN_INTERFACES.holding]: {
          owner,
          instrumentId: { ...SIM_INSTRUMENT },
          amount,
          lock: null,
          meta: { values: {} },
        },
      },
    });
  }

  #createInstruction(transfer: {
    readonly sender: string;
    readonly receiver: string;
    readonly amount: string;
    readonly requestedAt: string;
    readonly executeBefore: string;
    readonly memo: string | null;
  }): StoredContract {
    const spec = {
      sender: transfer.sender,
      receiver: transfer.receiver,
      amount: transfer.amount,
      instrumentId: { ...SIM_INSTRUMENT },
      requestedAt: transfer.requestedAt,
      executeBefore: transfer.executeBefore,
      // The moved amount stays with the instruction; the simulation does not model DA's locked holdings.
      inputHoldingCids: [],
      meta: {
        values:
          transfer.memo === null ? {} : { [REASON_META_KEY]: transfer.memo },
      },
    };
    return this.#create({
      kind: "transferInstruction",
      template: DA_TEMPLATES.transferOffer,
      signatories: [SIM_REGISTRAR],
      observers: [transfer.sender, transfer.receiver, SIM_OPERATOR],
      createArgument: {
        operator: SIM_OPERATOR,
        provider: SIM_REGISTRAR,
        transfer: spec,
      },
      views: {
        [TOKEN_INTERFACES.transferInstruction]: {
          originalInstructionCid: null,
          transfer: spec,
          status: { tag: "TransferPendingReceiverAcceptance", value: {} },
          meta: { values: {} },
        },
      },
    });
  }

  #visible(partyId: string, contract: StoredContract): boolean {
    return (
      contract.signatories.includes(partyId) ||
      contract.observers.includes(partyId)
    );
  }

  /** The active contract `contractId` of `kind`, visible to `partyId`; refused otherwise. */
  #target(
    partyId: string,
    contractId: unknown,
    kind: ContractKind,
    phase: Phase,
  ): StoredContract {
    const contract =
      typeof contractId === "string"
        ? this.#contracts.get(contractId)
        : undefined;
    if (!contract || contract.kind !== kind) {
      refuse(phase, `Contract ${String(contractId)} is not active.`);
    }
    if (!this.#visible(partyId, contract)) {
      refuse(phase, `Contract ${String(contractId)} is not visible to you.`);
    }
    return contract;
  }

  /** What `command` would do as `partyId`, or a refusal: -32000 while preparing, -32003 at execution. */
  #plan(
    partyId: string,
    command: Cip103Command,
    disclosed: readonly Cip103DisclosedContract[],
    phase: Phase,
  ): Plan {
    const note = readNoteCommand(command);
    const preapproval = readPreapprovalCreate(command);
    const exercise = command.ExerciseCommand;
    const keys = Object.keys(command);
    if (
      !note &&
      !preapproval &&
      (keys.length !== 1 ||
        !isRecord(exercise) ||
        typeof exercise["templateId"] !== "string" ||
        typeof exercise["choice"] !== "string")
    ) {
      throw {
        code: -32000,
        message: "The simulated participant runs only the demo's commands.",
      };
    }
    if (!this.#parties.has(partyId)) {
      throw {
        code: -32001,
        message: "Create the simulated party first.",
      };
    }
    if (note) {
      if (note.owner !== partyId) {
        throw {
          code: -32000,
          message: "Only the party's own note is offered.",
        };
      }
      if (note.text.trim().length === 0 || note.text.length > 280) {
        throw { code: -32000, message: "Notes are 1-280 characters." };
      }
      return { type: "note", text: note.text };
    }
    if (preapproval) {
      if (
        preapproval.receiver !== partyId ||
        preapproval.operator !== SIM_OPERATOR
      ) {
        refuse(
          phase,
          "Only the receiver creates its preapproval, under the operator.",
        );
      }
      return {
        type: "preapproval",
        instrumentAdmin: preapproval.instrumentAdmin,
        instrumentIds: preapproval.instrumentIds,
      };
    }

    const { templateId, choice, contractId } = exercise as {
      templateId: string;
      choice: string;
      contractId?: unknown;
    };
    const args = isRecord(exercise?.["choiceArgument"])
      ? exercise["choiceArgument"]
      : {};

    if (
      templateId === DA_TEMPLATES.mintOffer &&
      choice === "MintOffer_Accept"
    ) {
      const offer = this.#target(partyId, contractId, "mintOffer", phase);
      const mint = offer.createArgument["mint"];
      if (!isRecord(mint) || mint["holder"] !== partyId) {
        refuse(phase, "Only the offer's holder accepts it.");
      }
      return { type: "accept-mint", offerCid: offer.contractId };
    }

    if (
      templateId === DA_TEMPLATES.mintOffer &&
      choice === "MintOffer_Reject"
    ) {
      const offer = this.#target(partyId, contractId, "mintOffer", phase);
      const mint = offer.createArgument["mint"];
      if (!isRecord(mint) || mint["holder"] !== partyId) {
        refuse(phase, "Only the offer's holder rejects it.");
      }
      return { type: "reject-mint", offerCid: offer.contractId };
    }

    if (
      templateId === DA_TEMPLATES.transferPreapproval &&
      choice === "TransferPreapproval_Withdraw"
    ) {
      const preapproval = this.#target(
        partyId,
        contractId,
        "preapproval",
        phase,
      );
      if (
        args["actor"] !== partyId ||
        preapproval.createArgument["receiver"] !== partyId
      ) {
        refuse(phase, "Only the receiver withdraws its preapproval.");
      }
      return { type: "remove-preapproval", cid: preapproval.contractId };
    }

    if (
      templateId === DA_TEMPLATES.allocationFactory &&
      choice === "AllocationFactory_RequestBurn"
    ) {
      return this.#planBurn(partyId, contractId, args, disclosed, phase);
    }

    if (
      templateId === DA_TEMPLATES.burnRequest &&
      choice === "BurnRequest_Cancel"
    ) {
      const request = this.#target(partyId, contractId, "burnRequest", phase);
      const burn = request.createArgument["burn"];
      if (!isRecord(burn) || burn["holder"] !== partyId) {
        refuse(phase, "Only the burn's holder cancels it.");
      }
      return { type: "cancel-burn", cid: request.contractId };
    }

    if (
      templateId === TOKEN_INTERFACES.transferFactory &&
      choice === "TransferFactory_Transfer"
    ) {
      return this.#planTransfer(partyId, contractId, args, disclosed, phase);
    }

    if (
      templateId === TOKEN_INTERFACES.transferInstruction &&
      choice in INSTRUCTION_CHOICES
    ) {
      const action =
        INSTRUCTION_CHOICES[choice as keyof typeof INSTRUCTION_CHOICES];
      const instruction = this.#target(
        partyId,
        contractId,
        "transferInstruction",
        phase,
      );
      const transfer = instruction.createArgument["transfer"] as Record<
        string,
        unknown
      >;
      const controller =
        action === "withdraw" ? transfer["sender"] : transfer["receiver"];
      if (controller !== partyId) {
        refuse(
          phase,
          action === "withdraw"
            ? "Only the sender withdraws a transfer offer."
            : "Only the receiver accepts or rejects a transfer offer.",
        );
      }
      return { type: "instruction", cid: instruction.contractId, action };
    }

    throw {
      code: -32000,
      message: `The simulated participant does not run ${choice} on ${templateId}.`,
    };
  }

  #planTransfer(
    partyId: string,
    factoryCid: unknown,
    args: Record<string, unknown>,
    disclosed: readonly Cip103DisclosedContract[],
    phase: Phase,
  ): Plan {
    // The factory is the registrar's, so the party sees it only through the registry's disclosure.
    if (
      factoryCid !== SIM_TRANSFER_FACTORY_CID ||
      !this.#contracts.has(SIM_TRANSFER_FACTORY_CID) ||
      !disclosed.some((contract) => contract.contractId === factoryCid)
    ) {
      refuse(phase, "The transfer factory was not disclosed.");
    }
    const transfer = args["transfer"];
    if (args["expectedAdmin"] !== SIM_REGISTRAR || !isRecord(transfer)) {
      refuse(phase, "The transfer names another registrar.");
    }
    const instrument = transfer["instrumentId"];
    const receiver = transfer["receiver"];
    const amount =
      typeof transfer["amount"] === "string"
        ? parseUnits(transfer["amount"])
        : null;
    const inputs = transfer["inputHoldingCids"];
    if (
      transfer["sender"] !== partyId ||
      typeof receiver !== "string" ||
      receiver.length === 0 ||
      !isRecord(instrument) ||
      instrument["admin"] !== SIM_INSTRUMENT.admin ||
      instrument["id"] !== SIM_INSTRUMENT.id ||
      amount === null ||
      amount <= 0n ||
      !Array.isArray(inputs) ||
      inputs.length === 0 ||
      typeof transfer["requestedAt"] !== "string" ||
      typeof transfer["executeBefore"] !== "string"
    ) {
      refuse(phase, "The transfer is malformed.");
    }
    if (receiver === partyId) {
      refuse(phase, "Self transfers are not simulated.");
    }
    if (Date.parse(transfer["executeBefore"]) <= this.#now()) {
      refuse(phase, "The transfer has expired.");
    }
    if (new Set(inputs).size !== inputs.length) {
      refuse(phase, "An input holding is listed twice.");
    }
    let total = 0n;
    for (const cid of inputs) {
      const holding = this.#target(partyId, cid, "holding", phase);
      if (holding.createArgument["owner"] !== partyId) {
        refuse(phase, "Only your own holdings can be spent.");
      }
      total += parseUnits(String(holding.createArgument["amount"])) ?? 0n;
    }
    if (total < amount) {
      refuse(phase, "The input holdings do not cover the amount.");
    }
    const meta = transfer["meta"];
    const values = isRecord(meta) ? meta["values"] : undefined;
    const memo = isRecord(values) ? values[REASON_META_KEY] : undefined;
    return {
      type: "transfer",
      receiver,
      amount: formatUnits(amount),
      inputs: inputs as string[],
      requestedAt: transfer["requestedAt"],
      executeBefore: transfer["executeBefore"],
      memo: typeof memo === "string" ? memo : null,
    };
  }

  #planBurn(
    partyId: string,
    factoryCid: unknown,
    args: Record<string, unknown>,
    disclosed: readonly Cip103DisclosedContract[],
    phase: Phase,
  ): Plan {
    if (
      factoryCid !== SIM_ALLOCATION_FACTORY_CID ||
      !disclosed.some((contract) => contract.contractId === factoryCid)
    ) {
      refuse(phase, "The allocation factory was not disclosed.");
    }
    const burn = args["burn"];
    if (args["expectedAdmin"] !== SIM_REGISTRAR || !isRecord(burn)) {
      refuse(phase, "The burn names another registrar.");
    }
    const instrument = burn["instrumentId"];
    const amount =
      typeof burn["amount"] === "string" ? parseUnits(burn["amount"]) : null;
    const inputs = args["holdingCids"];
    if (
      burn["holder"] !== partyId ||
      !isRecord(instrument) ||
      instrument["admin"] !== SIM_INSTRUMENT.admin ||
      instrument["id"] !== SIM_INSTRUMENT.id ||
      amount === null ||
      amount <= 0n ||
      typeof burn["reference"] !== "string" ||
      typeof burn["requestedAt"] !== "string" ||
      typeof burn["executeBefore"] !== "string" ||
      !Array.isArray(inputs) ||
      inputs.length === 0 ||
      new Set(inputs).size !== inputs.length
    ) {
      refuse(phase, "The burn request is malformed.");
    }
    if (Date.parse(burn["executeBefore"]) <= this.#now()) {
      refuse(phase, "The burn request has expired.");
    }
    let total = 0n;
    for (const cid of inputs) {
      const holding = this.#target(partyId, cid, "holding", phase);
      if (holding.createArgument["owner"] !== partyId) {
        refuse(phase, "Only your own holdings can be burned.");
      }
      total += parseUnits(String(holding.createArgument["amount"])) ?? 0n;
    }
    if (total < amount) {
      refuse(phase, "The input holdings do not cover the amount.");
    }
    return {
      type: "burn",
      amount: formatUnits(amount),
      inputs: inputs as string[],
      reference: burn["reference"],
      requestedAt: burn["requestedAt"],
      executeBefore: burn["executeBefore"],
    };
  }

  /** Archives `inputs` and gives `partyId` back what they hold beyond `amount`. */
  #spend(partyId: string, inputs: readonly string[], amount: string): void {
    let total = 0n;
    for (const cid of inputs) {
      total +=
        parseUnits(
          String(this.#contracts.get(cid)?.createArgument["amount"]),
        ) ?? 0n;
      this.#contracts.delete(cid);
    }
    const change = total - (parseUnits(amount) ?? 0n);
    if (change > 0n) this.#createHolding(partyId, formatUnits(change));
  }

  #apply(partyId: string, plan: Plan): void {
    switch (plan.type) {
      case "note":
        this.#create({
          kind: "note",
          template: NOTE_TEMPLATE_ID,
          signatories: [partyId],
          observers: [],
          createArgument: { owner: partyId, text: plan.text },
        });
        return;
      case "accept-mint": {
        const offer = this.#contracts.get(plan.offerCid);
        const mint = offer?.createArgument["mint"] as Record<string, unknown>;
        this.#contracts.delete(plan.offerCid);
        this.#createHolding(partyId, String(mint["amount"]));
        return;
      }
      case "reject-mint":
        this.#contracts.delete(plan.offerCid);
        return;
      case "preapproval":
        this.#create({
          kind: "preapproval",
          template: DA_TEMPLATES.transferPreapproval,
          signatories: [partyId],
          observers: [SIM_OPERATOR],
          createArgument: {
            operator: SIM_OPERATOR,
            receiver: partyId,
            instrumentAdmin: plan.instrumentAdmin,
            instrumentAllowances: plan.instrumentIds.map((id) => ({ id })),
          },
        });
        return;
      case "remove-preapproval":
        this.#contracts.delete(plan.cid);
        return;
      case "burn": {
        this.#spend(partyId, plan.inputs, plan.amount);
        this.#locks += 1;
        this.#create({
          kind: "burnRequest",
          template: DA_TEMPLATES.burnRequest,
          signatories: [SIM_REGISTRAR, partyId],
          observers: [SIM_OPERATOR],
          createArgument: {
            operator: SIM_OPERATOR,
            provider: SIM_REGISTRAR,
            lockedHoldingCid: `00${this.#locks.toString(16).padStart(64, "e")}`,
            burn: {
              instrumentId: { ...SIM_INSTRUMENT },
              amount: plan.amount,
              holder: partyId,
              reference: plan.reference,
              requestedAt: plan.requestedAt,
              executeBefore: plan.executeBefore,
              meta: { values: {} },
            },
          },
        });
        return;
      }
      case "cancel-burn": {
        const request = this.#contracts.get(plan.cid);
        const burn = request?.createArgument["burn"] as Record<string, unknown>;
        this.#contracts.delete(plan.cid);
        this.#createHolding(partyId, String(burn["amount"]));
        return;
      }
      case "transfer": {
        this.#spend(partyId, plan.inputs, plan.amount);
        this.#createInstruction({
          sender: partyId,
          receiver: plan.receiver,
          amount: plan.amount,
          requestedAt: plan.requestedAt,
          executeBefore: plan.executeBefore,
          memo: plan.memo,
        });
        return;
      }
      case "instruction": {
        const instruction = this.#contracts.get(plan.cid);
        const transfer = instruction?.createArgument["transfer"] as Record<
          string,
          unknown
        >;
        this.#contracts.delete(plan.cid);
        const unfunded = this.#unfunded.delete(plan.cid);
        // A faucet gift was never backed by a holding: rejecting it just removes it.
        if (plan.action !== "accept" && unfunded) return;
        const amount = String(transfer["amount"]);
        this.#createHolding(
          plan.action === "accept"
            ? String(transfer["receiver"])
            : String(transfer["sender"]),
          amount,
        );
        return;
      }
    }
  }

  async #read(input: CantonLedgerRead): Promise<unknown> {
    if (input.resource === "/v2/state/ledger-end") {
      return { offset: this.#offset };
    }
    if (input.resource === "/v2/state/active-contracts-page") {
      // Mirrors Canton 3.5 and later: the paged ACS is served as GET only, so a POST is 405, which the backend maps to
      // 4200. Wallets then read the unpaged ACS.
      throw { status: 405 };
    }
    const body = input.body as {
      readonly activeAtOffset: number;
      readonly eventFormat: {
        readonly filtersByParty: Readonly<Record<string, unknown>>;
      };
    };
    const [partyId, filter] = Object.entries(
      body.eventFormat.filtersByParty,
    )[0] ?? ["", {}];
    const selection = readFilter(filter);
    const entries: unknown[] = [];
    for (const contract of this.#contracts.values()) {
      // Contracts created after the snapshot's offset are not in it (archived ones are gone: no history is kept).
      if (contract.offset > body.activeAtOffset) continue;
      if (!this.#visible(partyId, contract)) continue;
      const templateMatch = selection.templates.some((template) =>
        templateMatches(contract.template, template),
      );
      const views = Object.entries(contract.views).filter(([interfaceId]) =>
        // Same package-aware matching as templates: a look-alike interface from another package matches nothing.
        selection.interfaces.some((wanted) =>
          templateMatches(interfaceId, wanted),
        ),
      );
      if (!selection.wildcard && !templateMatch && views.length === 0) {
        continue;
      }
      entries.push({
        workflowId: "",
        contractEntry: {
          JsActiveContract: {
            synchronizerId: SIM_SYNCHRONIZER_ID,
            reassignmentCounter: 0,
            createdEvent: {
              offset: contract.offset,
              nodeId: 0,
              contractId: contract.contractId,
              templateId: reportedId(contract.template),
              packageName: packageNameOf(contract.template),
              signatories: [...contract.signatories],
              observers: [...contract.observers],
              witnessParties: [partyId],
              createArgument: contract.createArgument,
              interfaceViews: views.map(([interfaceId, viewValue]) => ({
                interfaceId: reportedId(interfaceId),
                viewStatus: { code: 0, message: "", details: [] },
                viewValue,
              })),
              createdAt: contract.createdAt,
            },
          },
        },
      });
    }
    return entries;
  }
}

/** The receiver, operator, admin and instrument ids of a DA `TransferPreapproval` create, or null for any other command. */
function readPreapprovalCreate(command: Cip103Command): {
  readonly operator: unknown;
  readonly receiver: unknown;
  readonly instrumentAdmin: string;
  readonly instrumentIds: readonly string[];
} | null {
  const create = command.CreateCommand;
  const args = create?.["createArguments"];
  const allowances = isRecord(args) ? args["instrumentAllowances"] : undefined;
  if (
    Object.keys(command).length !== 1 ||
    create?.["templateId"] !== DA_TEMPLATES.transferPreapproval ||
    !isRecord(args) ||
    typeof args["instrumentAdmin"] !== "string" ||
    !Array.isArray(allowances) ||
    !allowances.every(
      (allowance: unknown) =>
        isRecord(allowance) && typeof allowance["id"] === "string",
    )
  ) {
    return null;
  }
  return {
    operator: args["operator"],
    receiver: args["receiver"],
    instrumentAdmin: args["instrumentAdmin"],
    instrumentIds: (allowances as { id: string }[]).map(({ id }) => id),
  };
}

/** A party's `CumulativeFilter` list read back: the template and interface ids it names, or everything. */
function readFilter(filter: unknown): {
  readonly wildcard: boolean;
  readonly templates: readonly string[];
  readonly interfaces: readonly string[];
} {
  const cumulative =
    isRecord(filter) && Array.isArray(filter["cumulative"])
      ? (filter["cumulative"] as unknown[])
      : [];
  const templates: string[] = [];
  const interfaces: string[] = [];
  let wildcard = cumulative.length === 0;
  for (const entry of cumulative) {
    const identifier = isRecord(entry) ? entry["identifierFilter"] : undefined;
    if (!isRecord(identifier)) continue;
    if ("WildcardFilter" in identifier) wildcard = true;
    const template = identifier["TemplateFilter"];
    const templateId =
      isRecord(template) && isRecord(template["value"])
        ? template["value"]["templateId"]
        : undefined;
    if (typeof templateId === "string") templates.push(templateId);
    const iface = identifier["InterfaceFilter"];
    const interfaceId =
      isRecord(iface) && isRecord(iface["value"])
        ? iface["value"]["interfaceId"]
        : undefined;
    if (typeof interfaceId === "string") interfaces.push(interfaceId);
  }
  return { wildcard, templates, interfaces };
}

/** A `#pkg:M:E` filter matches by package name and name; a package-id filter only the exact reported id. */
function templateMatches(template: string, filter: string): boolean {
  return filter.startsWith("#")
    ? filter === template
    : filter === reportedId(template);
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
