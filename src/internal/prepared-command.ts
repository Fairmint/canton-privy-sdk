/**
 * Reads a prepared transaction back as the Ledger API commands that produced it, the registry contracts it consumes and
 * its metadata, for the browser's organization-ticket check, the signers and the Wallet Gateway driver. Not a package
 * entry point. It decodes with `@fairmint/canton-protocol/transaction`'s `decodePreparedTransaction` (the same module
 * that hashes the transaction); only the browser entry and the signers reach it, never the root
 * (`scripts/check-entry-boundaries.mjs`).
 *
 * Call it only on a transaction whose hash was recomputed and matched (`checkPreparedTransaction`): the hashing library
 * refuses any field its scheme does not cover, so everything read here is what the party signs.
 *
 * - The commands are the transaction's root nodes, in order (1 to 32; a fetch or rollback root is refused): an exercise
 *   (consuming or not) as an `ExerciseCommand`, a create as a `CreateCommand`, with the node's own arguments in the
 *   Ledger JSON API's encoding (numerics exactly as the transaction writes them, `100.0000000000`). A template is named
 *   `#<package name>:<module>:<entity>` (the node carries its package name). An interface exercise is named by the
 *   interface, as node-sdk's commands name it: a token-standard interface the token-wallet reader knows by its
 *   `#<package name>` reference, any other by its package ID. The transaction names an interface's package by ID only,
 *   so a known interface is recognised by its module and entity name (as node-sdk recognises registry templates); its
 *   package is the one the confirming participants vetted.
 * - The known contracts are the DA registry contracts among the transaction's input contracts (mint offers, transfer
 *   offers, burn requests, transfer preapprovals), read from their create arguments, which the hash covers: what an
 *   accept, reject, withdraw or cancel acts on, so the approval can say what it moves.
 * - The external calls (hashing scheme V4) are every call of any exercise node, root or not, as canton-protocol reads
 *   them: the approval shows each one (a transaction with one is never signed without it shown).
 */
import {
  decodePreparedTransaction,
  type LedgerJsonValue,
  type PreparedExternalCall,
  type PreparedIdentifier,
  type PreparedInputContract,
  type PreparedNode,
  type PreparedTransactionMetadata,
} from "@fairmint/canton-protocol/transaction";

import {
  MAX_COMMANDS_PER_SUBMISSION,
  type Cip103Command,
} from "../core/cip103-types.js";
import type {
  CantonKnownContracts,
  CantonKnownTransferOffer,
} from "../core/intent.js";
import { isRecord, parseCip103Command } from "./cip103.js";
import {
  DA_BURN_REQUEST_TEMPLATE,
  DA_MINT_OFFER_TEMPLATE,
  DA_TRANSFER_PREAPPROVAL_TEMPLATE,
  ALLOCATION_FACTORY_INTERFACE,
  ALLOCATION_FACTORY_V2_INTERFACE,
  ALLOCATION_INTERFACE,
  ALLOCATION_V2_INTERFACE,
  TRANSFER_FACTORY_INTERFACE,
  TRANSFER_FACTORY_V2_INTERFACE,
  TRANSFER_INSTRUCTION_INTERFACE,
  TRANSFER_INSTRUCTION_V2_INTERFACE,
  TRANSFER_REASON_META_KEY,
} from "@fairmint/canton-protocol/token-standard";
import type { CantonInstrumentId } from "../core/token-actions.js";

/** DA's transfer offer (a token-standard `TransferInstruction`), node-sdk's `DA_REGISTRY_TEMPLATES.transferOffer`. */
const DA_TRANSFER_OFFER_TEMPLATE =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Transfer:TransferOffer";

/** The most input contracts read for known contracts. */
const MAX_INPUT_CONTRACTS = 256;

/** The most root nodes a transaction may have: as many commands as one submission carries. */
export const MAX_PREPARED_ROOTS = MAX_COMMANDS_PER_SUBMISSION;

/**
 * What a transaction says: its commands (one per root node, in order, 1 to {@link MAX_PREPARED_ROOTS}), the registry
 * contracts it consumes, and its metadata.
 */
export interface PreparedCommands {
  readonly commands: readonly [Cip103Command, ...Cip103Command[]];
  readonly knownContracts: CantonKnownContracts;
  readonly metadata: PreparedTransactionMetadata;
  /**
   * Every external call the transaction makes (hashing scheme V4), of any exercise node, root or not, in node order;
   * empty when none. Not commands: the approval shows them besides (`externalCallsToShow`).
   */
  readonly externalCalls: readonly PreparedExternalCall[];
}

/**
 * The prepared transaction (the JSON API's base64) read back as its commands (one per root node, in order), the known
 * contracts it consumes and its metadata, or null when it is not 1 to {@link MAX_PREPARED_ROOTS} root creates and
 * exercises that read as commands: canton-protocol cannot decode it (a root ID that names no node or more than one, a
 * value it cannot write: a record field without its label, a time out of Daml's range, deeper than 101 levels), no
 * root, more than {@link MAX_PREPARED_ROOTS}, a fetch or rollback root (no command produces one), or a command the
 * CIP-0103 parser refuses (deeper than a command the backend accepts). Never throws: each caller maps null to its own
 * refusal. The organization ticket check refuses null as `INVALID_SIGNING_REQUEST` (field `command`) and returns every
 * command; the signers and the Wallet Gateway driver refuse it as `UNSUPPORTED_TRANSACTION`.
 */
export function readPreparedCommands(
  preparedTransaction: string,
): PreparedCommands | null {
  try {
    const decoded = decodePreparedTransaction(preparedTransaction);
    if (
      decoded.roots.length === 0 ||
      decoded.roots.length > MAX_PREPARED_ROOTS
    ) {
      return null;
    }
    const commands: Cip103Command[] = [];
    for (const root of decoded.roots) {
      const command = commandOf(root);
      if (!command) return null;
      commands.push(command);
    }
    const [first, ...rest] = commands;
    if (!first) return null;
    return Object.freeze({
      commands: Object.freeze([first, ...rest] as const),
      knownContracts: knownContractsOf(decoded.inputContracts),
      metadata: decoded.metadata,
      externalCalls: decoded.externalCalls,
    });
  } catch {
    // A transaction canton-protocol cannot decode, or a command the CIP-0103 parser refuses.
    return null;
  }
}

/** A root node as the command that produced it: a create or an exercise; null for a fetch or a rollback. */
function commandOf(node: PreparedNode): Cip103Command | null {
  if (node.kind === "exercise") {
    return parseCip103Command({
      ExerciseCommand: {
        templateId:
          node.interfaceId !== undefined
            ? interfaceReference(node.interfaceId)
            : templateReference(node.packageName, node.templateId),
        contractId: node.contractId,
        choice: node.choice,
        choiceArgument: node.argument,
      },
    });
  }
  if (node.kind === "create") {
    return parseCip103Command({
      CreateCommand: {
        templateId: templateReference(node.packageName, node.templateId),
        createArguments: node.argument,
      },
    });
  }
  return null;
}

function templateReference(
  packageName: string,
  id: PreparedIdentifier,
): string {
  return `#${packageName}:${id.moduleName}:${id.entityName}`;
}

/**
 * The token-standard interfaces the token-wallet reader knows, by `Module:Entity` (each version's module is its own:
 * `...TransferInstructionV1`, `...TransferInstructionV2`): the CIP-56 transfer interfaces and the allocation
 * interfaces, V1 and V2.
 */
const KNOWN_INTERFACES: ReadonlyMap<string, string> = new Map(
  [
    TRANSFER_FACTORY_INTERFACE,
    TRANSFER_INSTRUCTION_INTERFACE,
    TRANSFER_FACTORY_V2_INTERFACE,
    TRANSFER_INSTRUCTION_V2_INTERFACE,
    ALLOCATION_FACTORY_INTERFACE,
    ALLOCATION_INTERFACE,
    ALLOCATION_FACTORY_V2_INTERFACE,
    ALLOCATION_V2_INTERFACE,
  ].map((reference) => [
    reference.slice(reference.indexOf(":") + 1),
    reference,
  ]),
);

function interfaceReference(id: PreparedIdentifier): string {
  const name = `${id.moduleName}:${id.entityName}`;
  return KNOWN_INTERFACES.get(name) ?? `${id.packageId}:${name}`;
}

/** The DA registry contracts among the input contracts, as the describer's known contracts. */
function knownContractsOf(
  inputs: readonly PreparedInputContract[],
): CantonKnownContracts {
  const mintOffers: NonNullable<CantonKnownContracts["mintOffers"]>[number][] =
    [];
  const transferOffers: CantonKnownTransferOffer[] = [];
  const burnRequests: NonNullable<
    CantonKnownContracts["burnRequests"]
  >[number][] = [];
  const transferPreapprovals: NonNullable<
    CantonKnownContracts["transferPreapprovals"]
  >[number][] = [];
  for (const input of inputs.slice(0, MAX_INPUT_CONTRACTS)) {
    const { contractId, packageName, templateId, argument } = input;
    const is = (reference: string) =>
      templateReference(packageName, templateId) === reference;
    if (
      !is(DA_MINT_OFFER_TEMPLATE) &&
      !is(DA_TRANSFER_OFFER_TEMPLATE) &&
      !is(DA_BURN_REQUEST_TEMPLATE) &&
      !is(DA_TRANSFER_PREAPPROVAL_TEMPLATE)
    ) {
      continue;
    }
    const args: LedgerJsonValue = argument;
    if (!isRecord(args)) continue;
    if (is(DA_MINT_OFFER_TEMPLATE) || is(DA_BURN_REQUEST_TEMPLATE)) {
      const body = args[is(DA_MINT_OFFER_TEMPLATE) ? "mint" : "burn"];
      if (!isRecord(body)) continue;
      const instrumentId = instrumentOf(body["instrumentId"]);
      const { amount, reference } = body;
      if (!instrumentId || typeof amount !== "string") continue;
      if (is(DA_MINT_OFFER_TEMPLATE)) {
        mintOffers.push(
          Object.freeze({
            contractId,
            amount,
            instrumentId,
            ...(typeof reference === "string" ? { reference } : {}),
          }),
        );
      } else if (typeof reference === "string") {
        burnRequests.push(
          Object.freeze({ contractId, amount, instrumentId, reference }),
        );
      }
    } else if (is(DA_TRANSFER_OFFER_TEMPLATE)) {
      const transfer = args["transfer"];
      if (!isRecord(transfer)) continue;
      const instrumentId = instrumentOf(transfer["instrumentId"]);
      const { sender, receiver, amount, meta } = transfer;
      if (
        !instrumentId ||
        typeof sender !== "string" ||
        typeof receiver !== "string" ||
        typeof amount !== "string"
      ) {
        continue;
      }
      const values = isRecord(meta) ? meta["values"] : undefined;
      const memo = isRecord(values)
        ? values[TRANSFER_REASON_META_KEY]
        : undefined;
      transferOffers.push(
        Object.freeze({
          contractId,
          sender,
          receiver,
          amount,
          instrumentId,
          memo: typeof memo === "string" ? memo : null,
        }),
      );
    } else {
      const { instrumentAdmin, instrumentAllowances } = args;
      if (
        typeof instrumentAdmin !== "string" ||
        !Array.isArray(instrumentAllowances)
      ) {
        continue;
      }
      const instrumentIds = (instrumentAllowances as readonly unknown[]).map(
        (allowance) =>
          isRecord(allowance) && typeof allowance["id"] === "string"
            ? allowance["id"]
            : null,
      );
      if (instrumentIds.some((id) => id === null)) continue;
      transferPreapprovals.push(
        Object.freeze({
          contractId,
          instrumentAdmin,
          instrumentIds: Object.freeze(instrumentIds as string[]),
        }),
      );
    }
  }
  const offers = Object.freeze(transferOffers);
  return Object.freeze({
    mintOffers: Object.freeze(mintOffers),
    // The describer matches an offer by its direction (the receiver accepts or rejects, the sender withdraws).
    transferOffers: Object.freeze({ incoming: offers, outgoing: offers }),
    burnRequests: Object.freeze(burnRequests),
    transferPreapprovals: Object.freeze(transferPreapprovals),
  });
}

function instrumentOf(value: unknown): CantonInstrumentId | null {
  if (!isRecord(value)) return null;
  const { admin, id } = value;
  return typeof admin === "string" && typeof id === "string"
    ? Object.freeze({ admin, id })
    : null;
}
