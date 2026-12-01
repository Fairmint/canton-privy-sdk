/**
 * Reads a prepared transaction back as the Ledger API commands that produced it, the registry contracts it consumes and
 * its metadata, for the browser's organization-ticket check (and, later, the signer and Wallet Gateway driver). Not a
 * package entry point. Only the browser entry reaches it (it loads `@canton-network/core-ledger-proto`, the protobuf
 * messages `@fairmint/canton-protocol/transaction` already hashes with, at the version canton-protocol pins); the root
 * never does (`scripts/check-entry-boundaries.mjs`).
 *
 * Call it only on a transaction whose hash was recomputed and matched (`checkPreparedTransaction`): the hashing library
 * refuses any field its scheme does not cover, so everything read here is what the party signs.
 *
 * - The commands are the transaction's root nodes, in order (1 to 8; a fetch or rollback root is refused): an exercise
 *   (consuming or not) as an `ExerciseCommand`, a create as a `CreateCommand`, with the node's own arguments in the
 *   Ledger JSON API's encoding. A template is named `#<package name>:<module>:<entity>` (the node carries its package name). An interface exercise is named by the
 *   interface, as node-sdk's commands name it: a token-standard interface the token-wallet reader knows by its
 *   `#<package name>` reference, any other by its package ID. The transaction names an interface's package by ID only,
 *   so a known interface is recognised by its module and entity name (as node-sdk recognises registry templates); its
 *   package is the one the confirming participants vetted.
 * - The known contracts are the DA registry contracts among the transaction's input contracts (mint offers, transfer
 *   offers, burn requests, transfer preapprovals), read from their create arguments, which the hash covers: what an
 *   accept, reject, withdraw or cancel acts on, so the approval can say what it moves.
 *
 * Numerics are written without trailing fractional zeros (`100.0000000000` is `100`), the same number.
 */
import {
  PreparedTransaction,
  type Identifier,
  type Metadata as PreparedTransactionProtoMetadata,
  type Metadata_InputContract,
  type DamlTransaction_Node,
  type Value,
} from "@canton-network/core-ledger-proto";
import type { PreparedTransactionMetadata } from "@fairmint/canton-protocol/transaction";

import type { Cip103Command } from "../core/cip103-types.js";
import { base64ToBytes } from "../core/encoding.js";
import type {
  CantonKnownContracts,
  CantonKnownTransferOffer,
} from "../core/intent.js";
import { isRecord, parseCip103Command } from "./cip103.js";
import {
  DA_BURN_REQUEST_TEMPLATE,
  DA_MINT_OFFER_TEMPLATE,
  DA_TRANSFER_PREAPPROVAL_TEMPLATE,
  TRANSFER_FACTORY_INTERFACE,
  TRANSFER_INSTRUCTION_INTERFACE,
  TRANSFER_REASON_META_KEY,
} from "./token-wallet.js";
import type { CantonInstrumentId } from "../core/token-actions.js";

/** DA's transfer offer (a token-standard `TransferInstruction`), node-sdk's `DA_REGISTRY_TEMPLATES.transferOffer`. */
const DA_TRANSFER_OFFER_TEMPLATE =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Transfer:TransferOffer";

/** As deep as a command the backend accepts (`MAX_COMMAND_DEPTH` of the CIP-0103 parser). */
const MAX_VALUE_DEPTH = 64;
/** The most input contracts read for known contracts. */
const MAX_INPUT_CONTRACTS = 256;

/** Daml's timestamp range, in microseconds since the epoch: 0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999Z. */
const MIN_TIMESTAMP_MICROS = -62_135_596_800_000_000n;
const MAX_TIMESTAMP_MICROS = 253_402_300_799_999_999n;
/** Daml's date range, in days since the epoch: 0001-01-01 to 9999-12-31. */
const MIN_DATE_DAYS = -719_162;
const MAX_DATE_DAYS = 2_932_896;

type Json =
  string | boolean | null | readonly Json[] | { readonly [key: string]: Json };

/** The most root nodes a transaction may have: as many commands as one submission carries. */
export const MAX_PREPARED_ROOTS = 8;

/**
 * What a transaction says: its commands (one per root node, in order, 1 to {@link MAX_PREPARED_ROOTS}), the registry
 * contracts it consumes, and its metadata.
 */
export interface PreparedCommands {
  readonly commands: readonly [Cip103Command, ...Cip103Command[]];
  readonly knownContracts: CantonKnownContracts;
  readonly metadata: PreparedTransactionMetadata;
}

class Unreadable extends Error {}

/**
 * The prepared transaction (the JSON API's base64) read back as its commands (one per root node, in order), the known
 * contracts it consumes and its metadata, or null when it is not 1 to {@link MAX_PREPARED_ROOTS} root creates and
 * exercises whose values read: no root, more than {@link MAX_PREPARED_ROOTS}, a fetch or rollback root (no command
 * produces one), a root ID that names no node or more than one, a value it cannot write (a record field without its
 * label, a time out of Daml's range, deeper than {@link MAX_VALUE_DEPTH}, larger than a command the backend accepts).
 * Never throws: each caller maps null to its own refusal. Today the only caller is the organization ticket check,
 * which refuses null as `INVALID_SIGNING_REQUEST` (field `command`) and, its product allowing one command, checks
 * `commands.length` itself. The signer and Wallet Gateway driver (H3, not yet written) are to refuse null as
 * `UNSUPPORTED_TRANSACTION`. The frozen contract (handoff H2, deliverable 7b) has no null and raises
 * `UNSUPPORTED_TRANSACTION`; which of the two stays is an owner decision.
 *
 * TODO(canton-protocol 0.2.0): decode with canton-protocol's `decodePreparedTransaction` instead of
 * `@canton-network/core-ledger-proto` directly, once it is published.
 */
export function readPreparedCommands(
  preparedTransaction: string,
): PreparedCommands | null {
  try {
    const decoded = PreparedTransaction.fromBinary(
      base64ToBytes(preparedTransaction),
    );
    const transaction = decoded.transaction;
    if (
      !transaction ||
      transaction.roots.length === 0 ||
      transaction.roots.length > MAX_PREPARED_ROOTS ||
      new Set(transaction.roots).size !== transaction.roots.length
    ) {
      return null;
    }
    const commands: Cip103Command[] = [];
    for (const rootId of transaction.roots) {
      const roots = transaction.nodes.filter((node) => node.nodeId === rootId);
      if (roots.length !== 1) return null;
      const command = commandOf(roots[0]?.versionedNode);
      if (!command) return null;
      commands.push(command);
    }
    const [first, ...rest] = commands;
    if (!first) return null;
    return Object.freeze({
      commands: Object.freeze([first, ...rest] as const),
      knownContracts: knownContractsOf(decoded.metadata?.inputContracts ?? []),
      metadata: metadataOf(decoded.metadata),
    });
  } catch {
    // An unreadable value (Unreadable), or bytes the hashing library accepted but this decoder does not.
    return null;
  }
}

/** A root node as the command that produced it: a create or an exercise; null for a fetch, a rollback or anything else. */
function commandOf(
  versioned: DamlTransaction_Node["versionedNode"] | undefined,
): Cip103Command | null {
  if (versioned?.oneofKind !== "v1") return null;
  const node = versioned.v1.nodeType;
  let command: unknown;
  if (node.oneofKind === "exercise") {
    const exercise = node.exercise;
    const templateId =
      exercise.interfaceId !== undefined
        ? interfaceReference(exercise.interfaceId)
        : templateReference(exercise.packageName, exercise.templateId);
    command = {
      ExerciseCommand: {
        templateId,
        contractId: exercise.contractId,
        choice: exercise.choiceId,
        choiceArgument: toJson(exercise.chosenValue, MAX_VALUE_DEPTH),
      },
    };
  } else if (node.oneofKind === "create") {
    const create = node.create;
    command = {
      CreateCommand: {
        templateId: templateReference(create.packageName, create.templateId),
        createArguments: toJson(create.argument, MAX_VALUE_DEPTH),
      },
    };
  } else {
    return null;
  }
  return parseCip103Command(command);
}

/**
 * The transaction's metadata, read as canton-protocol's `verifyPreparedTransaction` reads it (times as int64), so it is
 * the metadata the hash commits to.
 */
function metadataOf(
  metadata: PreparedTransactionProtoMetadata | undefined,
): PreparedTransactionMetadata {
  const maxRecordTime = metadata?.maxRecordTime;
  return Object.freeze({
    actAs: Object.freeze([...(metadata?.submitterInfo?.actAs ?? [])]),
    commandId: metadata?.submitterInfo?.commandId ?? "",
    synchronizerId: metadata?.synchronizerId ?? "",
    preparationTimeMicros: BigInt.asIntN(64, metadata?.preparationTime ?? 0n),
    ...(maxRecordTime !== undefined
      ? { maxRecordTimeMicros: BigInt.asIntN(64, maxRecordTime) }
      : {}),
  });
}

function templateReference(
  packageName: string,
  id: Identifier | undefined,
): string {
  if (!packageName || !id || !id.moduleName || !id.entityName) {
    throw new Unreadable();
  }
  return `#${packageName}:${id.moduleName}:${id.entityName}`;
}

/** The token-standard interfaces the token-wallet reader knows, by `Module:Entity`. */
const KNOWN_INTERFACES: ReadonlyMap<string, string> = new Map(
  [TRANSFER_FACTORY_INTERFACE, TRANSFER_INSTRUCTION_INTERFACE].map(
    (reference) => [reference.slice(reference.indexOf(":") + 1), reference],
  ),
);

function interfaceReference(id: Identifier): string {
  if (!id.packageId || !id.moduleName || !id.entityName) {
    throw new Unreadable();
  }
  const name = `${id.moduleName}:${id.entityName}`;
  return KNOWN_INTERFACES.get(name) ?? `${id.packageId}:${name}`;
}

/** Whether a create node (package name and template) is of `reference` (`#<package name>:<module>:<entity>`). */
function isTemplate(
  packageName: string,
  id: Identifier | undefined,
  reference: string,
): boolean {
  return (
    id !== undefined &&
    `#${packageName}:${id.moduleName}:${id.entityName}` === reference
  );
}

/**
 * A Daml value in the Ledger JSON API's encoding: records as objects (every field labelled), variants as
 * `{ tag, value }`, enums as their constructor, optionals as `null` or the value (`[]` / `[value]` when nested),
 * text maps as objects, generic maps as `[key, value]` pairs, int64, numerics, dates and timestamps as strings.
 */
function toJson(value: Value | undefined, depth: number): Json {
  if (!value || depth <= 0) throw new Unreadable();
  const sum = value.sum;
  switch (sum.oneofKind) {
    case "unit":
      return {};
    case "bool":
      return sum.bool;
    case "int64":
      return String(BigInt(sum.int64));
    case "numeric":
      return numeric(sum.numeric);
    case "party":
      return sum.party;
    case "text":
      return sum.text;
    case "contractId":
      return sum.contractId;
    case "date":
      return isoDate(sum.date);
    case "timestamp":
      return isoTimestamp(BigInt(sum.timestamp));
    case "optional": {
      const inner = sum.optional.value;
      if (inner === undefined) return null;
      if (inner.sum.oneofKind === "optional") {
        const nested = inner.sum.optional.value;
        return nested === undefined ? [] : [toJson(nested, depth - 1)];
      }
      return toJson(inner, depth - 1);
    }
    case "list":
      return sum.list.elements.map((element) => toJson(element, depth - 1));
    case "textMap": {
      const object: Record<string, Json> = {};
      for (const entry of sum.textMap.entries) {
        if (Object.hasOwn(object, entry.key)) throw new Unreadable();
        define(object, entry.key, toJson(entry.value, depth - 1));
      }
      return object;
    }
    case "genMap":
      return sum.genMap.entries.map((entry) => [
        toJson(entry.key, depth - 1),
        toJson(entry.value, depth - 1),
      ]);
    case "record": {
      const object: Record<string, Json> = {};
      for (const field of sum.record.fields) {
        if (!field.label || Object.hasOwn(object, field.label)) {
          throw new Unreadable();
        }
        define(object, field.label, toJson(field.value, depth - 1));
      }
      return object;
    }
    case "variant":
      if (!sum.variant.constructor) throw new Unreadable();
      return {
        tag: sum.variant.constructor,
        value: toJson(sum.variant.value, depth - 1),
      };
    case "enum":
      if (!sum.enum.constructor) throw new Unreadable();
      return sum.enum.constructor;
    default:
      throw new Unreadable();
  }
}

/** Defined, not assigned: an own `__proto__` key must stay a field, never the object's prototype. */
function define(object: Record<string, Json>, key: string, value: Json): void {
  Object.defineProperty(object, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

const NUMERIC_PATTERN = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/u;

/** A Daml numeric without trailing fractional zeros (and without the point when nothing follows it). */
function numeric(value: string): string {
  if (!NUMERIC_PATTERN.test(value)) throw new Unreadable();
  if (!value.includes(".")) return value;
  const trimmed = value.replace(/0+$/u, "").replace(/\.$/u, "");
  return trimmed === "-0" ? "0" : trimmed;
}

function isoDate(days: number): string {
  if (
    !Number.isSafeInteger(days) ||
    days < MIN_DATE_DAYS ||
    days > MAX_DATE_DAYS
  ) {
    throw new Unreadable();
  }
  return new Date(days * 86_400_000).toISOString().slice(0, 10);
}

/** ISO-8601 in UTC, with 0, 3 or 6 fractional digits as needed (as the Ledger JSON API writes an `Instant`). */
function isoTimestamp(micros: bigint): string {
  if (micros < MIN_TIMESTAMP_MICROS || micros > MAX_TIMESTAMP_MICROS) {
    throw new Unreadable();
  }
  // Floored, so a time before 1970 keeps a positive fraction.
  const fraction = ((micros % 1_000_000n) + 1_000_000n) % 1_000_000n;
  const seconds = (micros - fraction) / 1_000_000n;
  const whole = new Date(Number(seconds) * 1_000).toISOString().slice(0, 19);
  if (fraction === 0n) return `${whole}Z`;
  const digits = fraction.toString().padStart(6, "0");
  return `${whole}.${digits.endsWith("000") ? digits.slice(0, 3) : digits}Z`;
}

/** The DA registry contracts among the input contracts, as the describer's known contracts. */
function knownContractsOf(
  inputs: readonly Metadata_InputContract[],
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
    if (input.contract.oneofKind !== "v1") continue;
    const { contractId, packageName, templateId, argument } = input.contract.v1;
    const is = (reference: string) =>
      isTemplate(packageName, templateId, reference);
    if (
      !is(DA_MINT_OFFER_TEMPLATE) &&
      !is(DA_TRANSFER_OFFER_TEMPLATE) &&
      !is(DA_BURN_REQUEST_TEMPLATE) &&
      !is(DA_TRANSFER_PREAPPROVAL_TEMPLATE)
    ) {
      continue;
    }
    let args: Json;
    try {
      args = toJson(argument, MAX_VALUE_DEPTH);
    } catch {
      continue;
    }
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
