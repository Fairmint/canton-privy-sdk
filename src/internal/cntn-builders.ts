/**
 * Pure builders for the DA Utility Registry (CNTN) token actions (decision D9): the one command of each CNTN action,
 * written exactly as `@fairmint/canton-node-sdk` 0.0.301's wallet builders write it (key for key, so the JSON is
 * byte-identical), for an app on DA's wallet SDK, which builds none of the registry's own choices. No I/O: the app
 * fetches the registry's choice context (with its disclosed contracts) itself and passes it in. Browser-safe;
 * exported from the root entry.
 *
 * Every command built is read back with {@link parseCantonTokenCommand} before it is returned, so the builder never
 * hands out a command the SDK's own rules and organization proposals would refuse: anything else is
 * `INVALID_SIGNING_REQUEST`, and the message never echoes the input.
 */
import { CantonPrivyError } from "../core/errors.js";
import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "../core/cip103-types.js";
import type {
  CantonInstrumentId,
  CantonTokenCommand,
} from "../core/token-actions.js";
import { isRecord, parseCip103DisclosedContracts } from "./cip103.js";
import {
  DA_ALLOCATION_FACTORY_TEMPLATE,
  DA_BURN_REQUEST_TEMPLATE,
  DA_MINT_OFFER_TEMPLATE,
  DA_TRANSFER_PREAPPROVAL_TEMPLATE,
  TRANSFER_FACTORY_INTERFACE,
  TRANSFER_INSTRUCTION_INTERFACE,
  TRANSFER_REASON_META_KEY,
  parseCantonTokenCommand,
} from "./token-wallet.js";

/**
 * The registry's choice context for one choice, as its off-ledger API answers it (the token standard's
 * `ChoiceContext`): the values the choice's `extraArgs.context` carries and the contracts the submission discloses.
 * Pass the registry's JSON answer as it is; its `debug*` disclosed-contract fields are dropped.
 */
export interface CantonRegistryChoiceContext {
  readonly choiceContextData: {
    /** Absent when the choice needs no context values, as node-sdk reads it. */
    readonly values?: Readonly<Record<string, unknown>>;
  };
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
}

/**
 * What {@link buildCntnRegistryCommand} builds, by `type` (a CNTN token action, named as `CantonTokenActionRequest`
 * names it, so a proposal's `action` and its `submission` read alike). `partyId` is the organization's or
 * holder's own party, which the command acts as: the transfer's sender, the burn's holder, the preapproval's receiver
 * or withdrawing actor. A choice that takes the registry's context needs `choiceContext`; the others take none.
 * `requestedAt` defaults to now.
 */
export type BuildCntnRegistryCommandOptions =
  | {
      readonly type: "transfer";
      readonly partyId: string;
      /** The registry's transfer factory. */
      readonly factoryId: string;
      readonly expectedAdmin: string;
      readonly receiver: string;
      /** Decimal, as the ledger reads it (at most 10 places). */
      readonly amount: string;
      readonly instrumentId: CantonInstrumentId;
      readonly inputHoldingCids: readonly string[];
      readonly requestedAt?: Date;
      readonly executeBefore: Date;
      /** The transfer's reason, shown to the receiver. */
      readonly memo?: string;
      readonly choiceContext: CantonRegistryChoiceContext;
    }
  | {
      readonly type:
        | "transfer.accept"
        | "transfer.reject"
        | "transfer.withdraw"
        | "mintOffer.accept";
      /** The transfer instruction or mint offer. */
      readonly contractId: string;
      readonly choiceContext: CantonRegistryChoiceContext;
    }
  | {
      readonly type: "mintOffer.reject";
      readonly contractId: string;
      readonly reason: string;
    }
  | {
      readonly type: "burn.request";
      readonly partyId: string;
      /** The registry's allocation factory. */
      readonly factoryId: string;
      readonly expectedAdmin: string;
      readonly amount: string;
      readonly instrumentId: CantonInstrumentId;
      readonly holdingCids: readonly string[];
      /** No personal data: DA's operator and the registrar see it. */
      readonly reference: string;
      readonly requestedAt?: Date;
      readonly executeBefore: Date;
      readonly choiceContext: CantonRegistryChoiceContext;
    }
  | { readonly type: "burn.cancel"; readonly contractId: string }
  | {
      readonly type: "preapproval.create";
      readonly partyId: string;
      /** DA's operator party, the preapproval's observer. */
      readonly operator: string;
      readonly instrumentAdmin: string;
      /** At most 10; empty: every instrument of the admin. */
      readonly instrumentIds: readonly string[];
    }
  | {
      readonly type: "preapproval.remove";
      readonly partyId: string;
      readonly contractId: string;
    };

/** {@link buildCntnRegistryCommand}'s answer: a one-command submission, with the registry's disclosed contracts. */
export interface CntnRegistrySubmission {
  readonly commands: readonly [Cip103Command];
  /** Present when the choice takes the registry's context. */
  readonly disclosedContracts?: readonly Cip103DisclosedContract[];
}

const invalid = (message: string) =>
  new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);

/**
 * Builds the one command of a CNTN token action, as node-sdk 0.0.301 builds it, ready to pass as an organization
 * proposal's `submission` (or to any CIP-0103 `prepareExecute`). Pure: the app fetches the registry's choice context
 * itself. A malformed option, or a command the SDK's token reader would not accept (another party format, an amount
 * with more than 10 places, a burn reference with personal data), is `INVALID_SIGNING_REQUEST`.
 *
 * ```ts
 * const submission = buildCntnRegistryCommand({ type: "mintOffer.accept", contractId, choiceContext });
 * ```
 */
export function buildCntnRegistryCommand(
  options: BuildCntnRegistryCommandOptions,
): CntnRegistrySubmission {
  if (!isRecord(options as unknown)) {
    throw invalid("buildCntnRegistryCommand takes { type, ... }.");
  }
  try {
    // One read of every option: a getter that answers differently on a second read changes nothing built or said.
    const snapshot = { ...options };
    const { command, context } = buildCommand(snapshot);
    const read = parseCantonTokenCommand(command);
    if (
      read === null ||
      read.action !== snapshot.type ||
      !actsAs(read, snapshot)
    ) {
      // Never the caller's action: only one the reader accepted is named.
      throw invalid(
        read === null
          ? "The options do not make a command the SDK accepts."
          : `The ${read.action} options do not make a command the SDK accepts.`,
      );
    }
    if (context === undefined) return { commands: [command] };
    return {
      commands: [command],
      disclosedContracts: disclosed(context.disclosedContracts),
    };
  } catch (error) {
    if (error instanceof CantonPrivyError) throw error;
    // A throwing getter, a value JSON cannot carry: never echoed.
    throw invalid("The options are malformed.");
  }
}

function buildCommand(options: BuildCntnRegistryCommandOptions): {
  command: Cip103Command;
  context?: CantonRegistryChoiceContext;
} {
  switch (options.type) {
    case "transfer": {
      const { choiceContext: context } = options;
      return {
        context,
        command: exercise(
          TRANSFER_FACTORY_INTERFACE,
          options.factoryId,
          "TransferFactory_Transfer",
          {
            expectedAdmin: options.expectedAdmin,
            transfer: {
              sender: options.partyId,
              receiver: options.receiver,
              amount: options.amount,
              instrumentId: instrument(options.instrumentId),
              requestedAt: iso(options.requestedAt ?? new Date()),
              executeBefore: iso(options.executeBefore),
              inputHoldingCids: [...options.inputHoldingCids],
              meta: {
                values:
                  options.memo === undefined
                    ? {}
                    : { [TRANSFER_REASON_META_KEY]: options.memo },
              },
            },
            extraArgs: extraArgs(context),
          },
        ),
      };
    }
    case "transfer.accept":
    case "transfer.reject":
    case "transfer.withdraw": {
      const verb = options.type.slice("transfer.".length);
      return {
        context: options.choiceContext,
        command: exercise(
          TRANSFER_INSTRUCTION_INTERFACE,
          options.contractId,
          `TransferInstruction_${verb.charAt(0).toUpperCase()}${verb.slice(1)}`,
          { extraArgs: extraArgs(options.choiceContext) },
        ),
      };
    }
    case "mintOffer.accept":
      return {
        context: options.choiceContext,
        command: exercise(
          DA_MINT_OFFER_TEMPLATE,
          options.contractId,
          "MintOffer_Accept",
          { extraArgs: extraArgs(options.choiceContext) },
        ),
      };
    case "mintOffer.reject":
      return {
        command: exercise(
          DA_MINT_OFFER_TEMPLATE,
          options.contractId,
          "MintOffer_Reject",
          { reason: options.reason, extraArgs: null },
        ),
      };
    case "burn.request": {
      const { choiceContext: context } = options;
      return {
        context,
        command: exercise(
          DA_ALLOCATION_FACTORY_TEMPLATE,
          options.factoryId,
          "AllocationFactory_RequestBurn",
          {
            expectedAdmin: options.expectedAdmin,
            burn: {
              instrumentId: instrument(options.instrumentId),
              amount: options.amount,
              holder: options.partyId,
              reference: options.reference,
              requestedAt: iso(options.requestedAt ?? new Date()),
              executeBefore: iso(options.executeBefore),
              meta: { values: {} },
            },
            holdingCids: [...options.holdingCids],
            extraArgs: extraArgs(context),
          },
        ),
      };
    }
    case "burn.cancel":
      return {
        command: exercise(
          DA_BURN_REQUEST_TEMPLATE,
          options.contractId,
          "BurnRequest_Cancel",
          { extraArgs: null },
        ),
      };
    case "preapproval.create":
      if (!Array.isArray(options.instrumentIds)) {
        throw invalid("preapproval.create's instrumentIds must be a list.");
      }
      return {
        command: {
          CreateCommand: {
            templateId: DA_TRANSFER_PREAPPROVAL_TEMPLATE,
            createArguments: {
              operator: options.operator,
              receiver: options.partyId,
              instrumentAdmin: options.instrumentAdmin,
              instrumentAllowances: options.instrumentIds.map((id) => ({ id })),
            },
          },
        },
      };
    case "preapproval.remove":
      return {
        command: exercise(
          DA_TRANSFER_PREAPPROVAL_TEMPLATE,
          options.contractId,
          "TransferPreapproval_Withdraw",
          { actor: options.partyId },
        ),
      };
    default:
      throw invalid("type must be a CNTN token action.");
  }
}

function exercise(
  templateId: string,
  contractId: string,
  choice: string,
  choiceArgument: Readonly<Record<string, unknown>>,
): Cip103Command {
  return {
    ExerciseCommand: { templateId, contractId, choice, choiceArgument },
  };
}

/** Splice `ExtraArgs`: the registry's context values, as plain JSON, and empty metadata. */
function extraArgs(
  context: CantonRegistryChoiceContext,
): Record<string, unknown> {
  const data: unknown = isRecord(context as unknown)
    ? context.choiceContextData
    : undefined;
  // A missing `values` is no values, as node-sdk 0.0.301 reads the registry's answer (`values ?? {}`).
  const raw: unknown = isRecord(data) ? (data.values ?? {}) : undefined;
  if (!isRecord(raw)) {
    throw invalid(
      "choiceContext must be the registry's { choiceContextData: { values }, disclosedContracts }.",
    );
  }
  // A JSON copy: what is signed is plain data the caller can no longer change.
  const values = JSON.parse(JSON.stringify(raw)) as Record<string, unknown>;
  return { context: { values }, meta: { values: {} } };
}

function instrument(value: CantonInstrumentId): CantonInstrumentId {
  if (!isRecord(value as unknown)) {
    throw invalid("instrumentId must be { admin, id }.");
  }
  return { admin: value.admin, id: value.id };
}

function iso(value: Date): string {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    throw invalid("requestedAt and executeBefore must be valid Dates.");
  }
  return value.toISOString();
}

/** The registry's disclosed contracts, checked, in the Ledger API's key order, without `debug*` fields. */
function disclosed(value: unknown): readonly Cip103DisclosedContract[] {
  const contracts = parseCip103DisclosedContracts(value);
  if (contracts === null) {
    throw invalid(
      "choiceContext.disclosedContracts must be the registry's disclosed contracts.",
    );
  }
  return contracts.map((contract) => ({
    ...(contract.templateId !== undefined
      ? { templateId: contract.templateId }
      : {}),
    contractId: contract.contractId,
    createdEventBlob: contract.createdEventBlob,
    ...(contract.synchronizerId !== undefined
      ? { synchronizerId: contract.synchronizerId }
      : {}),
  }));
}

/** The command acts as exactly the options' party and carries exactly what was asked (the reader normalizes nothing). */
function actsAs(
  read: CantonTokenCommand,
  options: BuildCntnRegistryCommandOptions,
): boolean {
  switch (read.action) {
    case "transfer":
      return (
        options.type === "transfer" &&
        read.sender === options.partyId &&
        read.memo === options.memo
      );
    case "burn.request":
      return options.type === "burn.request" && read.holder === options.partyId;
    case "preapproval.create":
      return (
        options.type === "preapproval.create" &&
        read.receiver === options.partyId
      );
    case "preapproval.remove":
      return (
        options.type === "preapproval.remove" && read.actor === options.partyId
      );
    default:
      return true;
  }
}
