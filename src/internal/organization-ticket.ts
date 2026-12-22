/**
 * The browser's check of an organization proposal's ticket before a member approves its Privy intent. Exported by the
 * browser entry; not by the root (it loads `@fairmint/canton-protocol/transaction` and the protobuf messages, about
 * 47 kB gzipped, which an app that never checks a ticket should not pay for). Pure: no network and no Privy SDK.
 *
 * A member approves a raw hash at Privy, so the server that built the proposal is trusted for what the hash means
 * unless the member's own browser checks it. This reads the ticket's binding token (it cannot check the token's HMAC,
 * which only the backend can, and does not need to: the hash is recomputed from the bytes the token carries), recomputes
 * the hash from the prepared transaction (or the party topology), compares it with the hash of the intent the member is
 * about to approve, confirms the wallet and the party, and reads the transaction back as the commands it performs.
 */
import { readPartyNamespace } from "@fairmint/canton-protocol/party";

import type { Cip103Command } from "../core/cip103-types.js";
import { base64ToBytes } from "../core/encoding.js";
import { CantonPrivyError, type CantonPrivyErrorCode } from "../core/errors.js";
import {
  type CantonChoiceDescriber,
  type CantonPrivyIntentDescription,
  describeCantonPrivySigningIntent,
} from "../core/intent.js";
import type { CantonPartyHosting } from "../core/party.js";
import type {
  CantonPrivyExternalCall,
  CantonPrivyPreparedOperation,
  CantonPrivyTopologyHosting,
} from "../core/wire.js";
import type {
  PrivyAuthorizationJson,
  PrivyAuthorizationRequest,
} from "../core/wire-organization.js";
import { parseCantonTokenCommand } from "@fairmint/canton-protocol/token-standard";
import type { CantonTokenCommand } from "../core/token-actions.js";
import { hasOnlyKeys, isRecord } from "./cip103.js";
import { cantonPublicKeyFingerprint } from "./keys.js";
import { parseCantonPrivyPreparedOperation } from "./operation.js";
import {
  readPartyHosting,
  sameHosting,
  singleHosting,
} from "./party-hosting.js";
import { checkPartyTopology } from "./party-topology.js";
import {
  isPrivyHashingScheme,
  type CantonHashingScheme,
} from "./hashing-schemes.js";
import { readPreparedCommands } from "./prepared-command.js";
import {
  checkPreparedTransaction,
  externalCallsToShow,
} from "./prepared-transaction.js";
import { BINDING_TOKEN_PREFIX, MAX_BINDING_TOKEN_LENGTH } from "./schemas.js";

/**
 * Why {@link verifyCantonPrivyOrganizationTicket} refused, in the error's `safeContext.reason`:
 *
 * - `input`: an argument other than the ticket is malformed (the intent, the wallet, the party, the participant).
 * - `ticket`: the ticket is not an organization ticket of this package (shape, version, its binding token, its state),
 *   or its visible operation is not the one its binding token carries, or names other external calls than the
 *   transaction makes or other hosts than the topology states.
 * - `wallet`, `intent`, `party`: it names another wallet, Privy intent or party than the app expects.
 * - `hash`: the intent's hash, the ticket's payload and the hash recomputed from the transaction (or topology) differ.
 * - `transaction`: the prepared transaction cannot be verified (undecodable, too large, a platform without WebCrypto),
 *   or its external calls cannot be shown in full (hashing scheme V4).
 * - `command`: the transaction is not 1 to 32 commands that read back (root creates or exercises, labelled values).
 * - `topology`: the party topology is not this party's onboarding on exactly the hosts the app pinned
 *   (`participantUid` or `partyHosting`) with the wallet's key, or cannot be read.
 * - `expired`: the proposal expired (code `SIGNING_REQUEST_EXPIRED`).
 */
export type CantonPrivyOrganizationTicketRefusal =
  | "input"
  | "ticket"
  | "wallet"
  | "intent"
  | "party"
  | "hash"
  | "transaction"
  | "command"
  | "topology"
  | "expired";

/**
 * The Privy intent the member is about to approve, as the app read it from Privy (Privy's client SDK, or a server that
 * relays Privy's record unchanged): `intent_id`, `resource_id` and `request_details.body.params.hash`. Read it from Privy,
 * not from the server that built the proposal, or the check defends against nothing.
 */
export interface CantonPrivyOrganizationIntent {
  /** Privy's `intent_id`. */
  readonly intentId: string;
  /** The wallet the intent signs with (Privy's `resource_id`). */
  readonly walletId: string;
  /** The hash the wallet signs, hex, with or without `0x`. */
  readonly hashHex: string;
}

/** What {@link verifyCantonPrivyOrganizationTicket} checked: the proposal, read from the bytes the intent signs. */
export type CantonPrivyOrganizationTicketCheck =
  | {
      readonly kind: "transaction";
      readonly walletId: string;
      readonly intentId: string;
      /** The party the transaction acts as. */
      readonly partyId: string;
      /** The submission's command ID: the ledger's completion names it. */
      readonly commandId: string;
      /** The synchronizer the transaction names (its physical form, `<id>::<protocol version>-<serial>`). */
      readonly synchronizerId: string;
      /** The recomputed hash, lowercase hex: what the member's approval lets Privy sign. */
      readonly hashHex: string;
      /** The scheme `hashHex` was computed under. */
      readonly hashingScheme: CantonHashingScheme;
      /** When the proposal (and its Privy intent) expire, in Unix milliseconds. */
      readonly expiresAtMs: number;
      /** The ledger's own deadline for the transaction (hashing scheme V3 or V4), in Unix milliseconds. */
      readonly maxRecordTimeMs?: number;
      /**
       * The transaction's commands, in order, read back from its root nodes (Ledger JSON API encoding): one for an
       * action proposal, 1 to 32 for a raw submission. Approving signs all of them as one transaction.
       */
      readonly commands: readonly [Cip103Command, ...Cip103Command[]];
      /**
       * Every external call the transaction makes (hashing scheme V4), read from its bytes, in node order; empty when
       * none. The description shows each in full.
       */
      readonly externalCalls: readonly CantonPrivyExternalCall[];
      /** The transaction as a token-wallet action when it is exactly one such command, else null. */
      readonly tokenWalletCommand: CantonTokenCommand | null;
      /** The approval prompt (`describeCantonPrivySigningIntent`), with the registry contracts the transaction consumes. */
      readonly description: CantonPrivyIntentDescription;
    }
  | {
      readonly kind: "party";
      readonly walletId: string;
      readonly intentId: string;
      /** The party being created: `partyHint::fingerprint` of the wallet's key. */
      readonly partyId: string;
      /** The party ID's hint, the part before `::`: public and permanent on the ledger. */
      readonly partyHint: string;
      /** The wallet's key, base64 DER: the party's only signing key. */
      readonly publicKeyDer: string;
      /** The recomputed topology multi-hash, lowercase hex: what the member's approval lets Privy sign. */
      readonly multiHashHex: string;
      /** When the proposal (and its Privy intent) expire, in Unix milliseconds. */
      readonly expiresAtMs: number;
      /** The approval prompt (`describeCantonPrivySigningIntent`). */
      readonly description: CantonPrivyIntentDescription;
    };

const INTENT_HASH_HEX = /^(?:0x)?[0-9a-fA-F]{64}(?:[0-9a-fA-F]{4})?$/u;
const MAX_IDENTIFIER_LENGTH = 512;

function refuse(
  code: CantonPrivyErrorCode,
  reason: CantonPrivyOrganizationTicketRefusal,
  message: string,
  cause?: Error,
): CantonPrivyError {
  return new CantonPrivyError(
    code,
    code === "INVALID_SIGNING_REQUEST" ? "input" : "verify",
    message,
    {
      safeContext: { reason },
      ...(cause !== undefined ? { cause } : {}),
    },
  );
}

const invalid = (
  reason: CantonPrivyOrganizationTicketRefusal,
  message: string,
  cause?: Error,
) => refuse("INVALID_SIGNING_REQUEST", reason, message, cause);
const mismatch = (
  reason: CantonPrivyOrganizationTicketRefusal,
  message: string,
  cause?: Error,
) => refuse("SIGNER_PARTY_MISMATCH", reason, message, cause);

/** The options of {@link verifyCantonPrivyOrganizationTicket}. */
export interface VerifyCantonPrivyOrganizationTicketOptions {
  /**
   * The ticket the proposal returned (a `CantonPrivyOrganizationTicket` of kind `transaction` or `party` from
   * `@fairmint/canton-privy-sdk/server`), as JSON from the app's server: untrusted, checked here.
   */
  readonly ticket: unknown;
  /** The intent the member is about to approve, as read from Privy. */
  readonly intent: CantonPrivyOrganizationIntent;
  /** The organization's wallet, as the app knows it. */
  readonly walletId: string;
  /** The organization's party (for a party ticket, the party being created), as the app knows it. */
  readonly partyId: string;
  /**
   * The one participant that must host a party being created (`name::1220…`), confirming. A party ticket takes exactly
   * one of `participantUid` and `partyHosting`, from the app's own configuration: never from the server that made the
   * ticket.
   */
  readonly participantUid?: string;
  /** Every participant that must host a party being created and the threshold: the server's `partyHosting`. */
  readonly partyHosting?: CantonPartyHosting;
  /**
   * The app's describers, as `describeCantonPrivySigningIntent` and `createCantonPrivyConfirmQueue` take them (pass the
   * same list): `description` shows a command a describer matches in the app's words. They are given the commands read
   * from the hashed transaction, never the ticket's own copy, and the SDK still writes the template, choice, contract,
   * external call, party and expiry lines. The transaction names its templates by package name (use the
   * `#name:Module:Entity` form), and the app's own interfaces by package ID (`{ packageId, module, entity }`).
   * Transaction tickets only. Default: none (the SDK's own descriptions, else raw JSON).
   */
  readonly describers?: readonly CantonChoiceDescriber[];
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/**
 * Checks an organization proposal's ticket against the Privy intent a member is about to approve, before the member
 * approves it, and returns what the approval signs: for a transaction ticket (`server.organization(spec).propose()`, kind
 * `transaction`) its commands and approval prompt, for a party ticket (kind `party`) the party. Never
 * calls the network or Privy. Show `description` to the member, then let them approve the intent at Privy.
 *
 * In order, refusing at the first failure (`safeContext.reason`, see {@link CantonPrivyOrganizationTicketRefusal}):
 *
 * 1. `INVALID_SIGNING_REQUEST` for a malformed argument or ticket, a binding token that does not read, or a ticket
 *    whose visible operation is not the one its binding token carries.
 * 2. `SIGNER_PARTY_MISMATCH` when the ticket names another wallet than `walletId` and the intent's, another intent, or
 *    another party than `partyId`; when the intent's hash is not the ticket's payload; and when the payload is not the
 *    hash recomputed from the prepared transaction (with `@fairmint/canton-protocol/transaction`, under the ticket's
 *    hashing scheme) acting as `partyId` alone under the ticket's command ID on its synchronizer, or, for a party, the
 *    multi-hash of a topology that onboards exactly `partyId` with the wallet's key on `participantUid` alone, or on
 *    exactly the hosts of `partyHosting` at its threshold. The prompt names every host the topology states.
 * 3. `SIGNING_REQUEST_EXPIRED` once the proposal expired (by `now`, default `Date.now`).
 * 4. `INVALID_SIGNING_REQUEST` (`command`) for a transaction that is not 1 to 32 commands reading back: every proposal is.
 *
 * What it proves: approving the intent signs exactly the returned commands (or party) for this party, and nothing else.
 * What it does not: the transaction's consequences are computed by the packages the confirming participants vetted
 * (an interface's package is named by ID only, and recognised by its module and entity name); the binding token's HMAC
 * is the backend's to check; and disclosed or other input contracts are authenticated by their contract IDs, not
 * listed. The registry contracts the transaction consumes (DA mint offers, transfer offers, burn requests and transfer
 * preapprovals) are read from the transaction itself, so an accept or reject says what it moves.
 *
 * Needs WebCrypto's `crypto.subtle.digest` (a secure context in a browser) for a transaction ticket.
 */
export async function verifyCantonPrivyOrganizationTicket(
  input: VerifyCantonPrivyOrganizationTicketOptions,
): Promise<CantonPrivyOrganizationTicketCheck> {
  const walletId = identifier(input.walletId, "walletId");
  const partyId = identifier(input.partyId, "partyId");
  if (input.describers !== undefined && !Array.isArray(input.describers)) {
    throw invalid("input", "describers must be an array.");
  }
  const intent = readIntent(input.intent);
  const { kind, ticket } = readTicket(input.ticket);
  const { operation, state } = readBindingToken(ticket.prepared);

  if (ticket.walletId !== walletId || intent.walletId !== walletId) {
    throw mismatch("wallet", "The ticket or the intent is another wallet's.");
  }
  if (ticket.intentId !== intent.intentId) {
    throw mismatch("intent", "The ticket is another intent's.");
  }
  if (
    operation.purpose !==
    (kind === "party" ? "external-party-topology" : "interactive-submission")
  ) {
    throw invalid("ticket", "The ticket's operation is of another kind.");
  }
  if (operation.partyId !== partyId) {
    throw mismatch("party", "The ticket is another party's.");
  }
  let fingerprint: string;
  try {
    fingerprint = cantonPublicKeyFingerprint(operation.publicKeyDer);
  } catch {
    throw invalid("ticket", "The ticket's key is invalid.");
  }
  if (
    readPartyNamespace(partyId) !== fingerprint ||
    operation.publicKeyFingerprint !== fingerprint
  ) {
    throw mismatch("party", "The ticket's party is not its key's.");
  }
  if (intent.hashHex !== operation.payloadHex.toLowerCase()) {
    throw mismatch(
      "hash",
      "The intent is not a signature of the ticket's operation.",
    );
  }

  if (kind === "party") {
    return checkParty(input, operation, state, intent, walletId);
  }
  return checkTransaction(input, operation, state, intent, walletId);
}

async function checkTransaction(
  input: Pick<VerifyCantonPrivyOrganizationTicketOptions, "describers" | "now">,
  operation: CantonPrivyPreparedOperation,
  state: Record<string, unknown>,
  intent: CantonPrivyOrganizationIntent,
  walletId: string,
): Promise<CantonPrivyOrganizationTicketCheck> {
  const { preparedTransaction, hashingSchemeVersion, commandId } = state;
  if (
    // The backend also keeps the commands, disclosed contracts and the caller's synchronizer and package preference,
    // which its execute checks again. They are not covered by the hash, so nothing shown here is read from them: the
    // prompt comes from the prepared transaction alone. A state without them could never execute. `signers` is the
    // digest of the signers it was prepared under, which the backend compares at execute.
    !hasOnlyKeys(state, [
      "preparedTransaction",
      "hashingSchemeVersion",
      "commandId",
      "organization",
      "signers",
      "commands",
      "disclosedContracts",
      "requestedSynchronizerId",
      "packageIdSelectionPreference",
    ]) ||
    state["organization"] !== true ||
    typeof state["signers"] !== "string" ||
    !Array.isArray(state["commands"]) ||
    !Array.isArray(state["disclosedContracts"]) ||
    typeof preparedTransaction !== "string" ||
    typeof commandId !== "string" ||
    !isHashingScheme(hashingSchemeVersion) ||
    commandId !== operation.requestId ||
    operation.context?.["commandId"] !== commandId ||
    operation.context["hashingSchemeVersion"] !== hashingSchemeVersion
  ) {
    throw invalid(
      "ticket",
      "The ticket does not carry an organization's prepared transaction.",
    );
  }
  const checked = await checkPreparedTransaction(
    preparedTransaction,
    hashingSchemeVersion,
    operation.payloadHex,
    {
      partyId: operation.partyId,
      commandId,
      synchronizerId: operation.synchronizerId,
    },
  );
  if (!checked.ok) {
    switch (checked.reason) {
      case "mismatch":
        throw mismatch(
          "hash",
          "The ticket's payload is not the hash of its prepared transaction.",
          checked.cause,
        );
      case "subject":
        throw mismatch(
          checked.field === "actAs" ? "party" : "ticket",
          `The prepared transaction's ${checked.field} is not the ticket's.`,
          checked.cause,
        );
      default:
        throw invalid(
          "transaction",
          "The prepared transaction could not be verified.",
          checked.cause,
        );
    }
  }
  assertUnexpired(input, operation);
  const read = readPreparedCommands(preparedTransaction);
  // Every root is read back and returned (1 to 32: the reader refuses more, and any root it cannot read), never
  // shortened to the first.
  const [first, ...rest] = read?.commands ?? [];
  if (!read || first === undefined) {
    throw invalid(
      "command",
      "The prepared transaction is not commands that can be shown.",
    );
  }
  const commands = Object.freeze([first, ...rest] as const);
  // The external calls come from the bytes too; the ticket's own list must name exactly them.
  const externalCalls = externalCallsToShow(read.externalCalls);
  if (externalCalls === null) {
    throw invalid(
      "transaction",
      "The prepared transaction's external calls are too large to show.",
    );
  }
  if (
    JSON.stringify(externalCalls) !==
    JSON.stringify(operation.externalCalls ?? [])
  ) {
    throw invalid(
      "ticket",
      "The ticket's external calls are not the ones its prepared transaction makes.",
    );
  }
  const {
    bindingToken: _bindingToken,
    externalCalls: _ticketCalls,
    ...shown
  } = operation;
  const description = describeCantonPrivySigningIntent(
    {
      kind: "transaction",
      partyId: operation.partyId,
      commandId,
      commands: read.commands,
      disclosedContracts: [],
      synchronizerId: checked.metadata.synchronizerId,
      prepared: {
        ...shown,
        ...(externalCalls.length > 0 ? { externalCalls } : {}),
      },
    },
    {
      knownContracts: read.knownContracts,
      ...(input.describers !== undefined
        ? { describers: input.describers }
        : {}),
    },
  );
  const maxRecordTime = checked.metadata.maxRecordTimeMicros;
  return Object.freeze({
    kind: "transaction",
    walletId,
    intentId: intent.intentId,
    partyId: operation.partyId,
    commandId,
    synchronizerId: checked.metadata.synchronizerId,
    hashHex: checked.hashHex,
    hashingScheme: hashingSchemeVersion,
    expiresAtMs: Date.parse(operation.expiresAt),
    ...(maxRecordTime !== undefined
      ? { maxRecordTimeMs: msOfMicros(maxRecordTime) }
      : {}),
    commands,
    externalCalls,
    tokenWalletCommand:
      rest.length === 0 ? parseCantonTokenCommand(first) : null,
    description,
  });
}

function checkParty(
  input: Pick<
    VerifyCantonPrivyOrganizationTicketOptions,
    "participantUid" | "partyHosting" | "now"
  >,
  operation: CantonPrivyPreparedOperation,
  state: Record<string, unknown>,
  intent: CantonPrivyOrganizationIntent,
  walletId: string,
): CantonPrivyOrganizationTicketCheck {
  const pinned = readPinnedHosting(input);
  const { topologyTransactions, partyHint } = state;
  if (
    !hasOnlyKeys(state, [
      "topologyTransactions",
      "partyHint",
      "organization",
      "signers",
    ]) ||
    state["organization"] !== true ||
    typeof state["signers"] !== "string" ||
    typeof partyHint !== "string" ||
    !Array.isArray(topologyTransactions) ||
    !topologyTransactions.every(
      (transaction): transaction is string => typeof transaction === "string",
    ) ||
    operation.context?.["partyHint"] !== partyHint ||
    operation.partyId !== `${partyHint}::${operation.publicKeyFingerprint}`
  ) {
    throw invalid(
      "ticket",
      "The ticket does not carry an organization's party topology.",
    );
  }
  const checked = checkPartyTopology(
    topologyTransactions,
    operation.payloadHex,
    {
      partyId: operation.partyId,
      publicKeyDer: operation.publicKeyDer,
      hosting: pinned,
    },
  );
  if (!checked.ok) {
    switch (checked.reason) {
      case "mismatch":
        throw mismatch(
          "hash",
          "The ticket's payload is not the multi-hash of its party topology.",
          checked.cause,
        );
      case "unexpected":
        throw mismatch(
          "topology",
          "The party topology is not this party's onboarding on the expected hosts.",
          checked.cause,
        );
      default:
        throw invalid(
          "topology",
          "The party topology could not be read.",
          checked.cause,
        );
    }
  }
  // The server's `partyHosting` travels with the operation; without it the party is on one participant.
  if (
    operation.hosting === undefined
      ? checked.hosting.participants.length !== 1
      : !sameHosting(operation.hosting, checked.hosting)
  ) {
    throw invalid(
      "ticket",
      "The ticket's hosts are not the ones its party topology states.",
    );
  }
  assertUnexpired(input, operation);
  const { bindingToken: _bindingToken, ...shown } = operation;
  return Object.freeze({
    kind: "party",
    walletId,
    intentId: intent.intentId,
    partyId: operation.partyId,
    partyHint,
    publicKeyDer: operation.publicKeyDer,
    multiHashHex: checked.multiHashHex,
    expiresAtMs: Date.parse(operation.expiresAt),
    description: describeCantonPrivySigningIntent({
      kind: "party",
      partyId: operation.partyId,
      partyHint,
      publicKeyDer: operation.publicKeyDer,
      hosting: checked.hosting,
      prepared: shown,
    }),
  });
}

/** The hosting the member's own app pins for a party ticket: exactly one of `participantUid` and `partyHosting`. */
function readPinnedHosting(
  input: Pick<
    VerifyCantonPrivyOrganizationTicketOptions,
    "participantUid" | "partyHosting"
  >,
): CantonPrivyTopologyHosting {
  if (
    (input.participantUid === undefined) ===
    (input.partyHosting === undefined)
  ) {
    throw invalid(
      "input",
      "A party ticket needs exactly one of participantUid and partyHosting.",
    );
  }
  if (input.partyHosting === undefined) {
    return singleHosting(identifier(input.participantUid, "participantUid"));
  }
  try {
    return readPartyHosting(input.partyHosting);
  } catch (error) {
    throw invalid(
      "input",
      "partyHosting is invalid.",
      error instanceof Error ? error : undefined,
    );
  }
}

function assertUnexpired(
  input: { readonly now?: () => number },
  operation: CantonPrivyPreparedOperation,
): void {
  const now = (input.now ?? Date.now)();
  if (!(now < Date.parse(operation.expiresAt))) {
    throw refuse(
      "SIGNING_REQUEST_EXPIRED",
      "expired",
      "The proposal has expired.",
    );
  }
}

function identifier(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > MAX_IDENTIFIER_LENGTH ||
    value.trim() !== value
  ) {
    throw invalid("input", `${label} is invalid.`);
  }
  return value;
}

function readIntent(value: unknown): CantonPrivyOrganizationIntent {
  if (!isRecord(value)) throw invalid("input", "intent is invalid.");
  const hashHex = value["hashHex"];
  if (typeof hashHex !== "string" || !INTENT_HASH_HEX.test(hashHex)) {
    throw invalid("input", "intent.hashHex is invalid.");
  }
  return {
    intentId: identifier(value["intentId"], "intent.intentId"),
    walletId: identifier(value["walletId"], "intent.walletId"),
    hashHex: hashHex.replace(/^0x/u, "").toLowerCase(),
  };
}

function readTicket(value: unknown): {
  readonly kind: "transaction" | "party";
  readonly ticket: {
    readonly walletId: unknown;
    readonly intentId: unknown;
    readonly prepared: CantonPrivyPreparedOperation;
  };
} {
  const kind = isRecord(value) ? value["kind"] : undefined;
  if (
    !isRecord(value) ||
    value["version"] !== 1 ||
    (kind === "party"
      ? !hasOnlyKeys(value, [
          "version",
          "kind",
          "walletId",
          "intentId",
          "prepared",
        ])
      : kind !== "transaction" ||
        !hasOnlyKeys(value, [
          "version",
          "kind",
          "walletId",
          "intentId",
          "action",
          "prepared",
        ]) ||
        (value["action"] !== undefined && typeof value["action"] !== "string"))
  ) {
    throw invalid("ticket", "The ticket is not an organization ticket.");
  }
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = parseCantonPrivyPreparedOperation(value["prepared"]);
  } catch {
    throw invalid("ticket", "The ticket's prepared operation is invalid.");
  }
  return {
    kind: kind === "party" ? "party" : "transaction",
    ticket: {
      walletId: value["walletId"],
      intentId: value["intentId"],
      prepared,
    },
  };
}

/**
 * The state a prepared operation's binding token carries, unauthenticated (the backend checks its MAC), or null when
 * the token does not read or its operation is not exactly `prepared`. The server reads it only for an operation the
 * backend has just authenticated.
 */
export function bindingTokenState(
  prepared: CantonPrivyPreparedOperation,
): Readonly<Record<string, unknown>> | null {
  try {
    return readBindingToken(prepared).state;
  } catch {
    return null;
  }
}

/**
 * The operation and state the binding token carries (`cpb1.<body>.<mac>`), unauthenticated: the backend checks the MAC.
 * The ticket's visible operation must be exactly the token's.
 */
function readBindingToken(prepared: CantonPrivyPreparedOperation): {
  readonly operation: CantonPrivyPreparedOperation;
  readonly state: Record<string, unknown>;
} {
  const token = prepared.bindingToken;
  const parts = token.split(".");
  if (
    token.length > MAX_BINDING_TOKEN_LENGTH ||
    parts.length !== 3 ||
    parts[0] !== BINDING_TOKEN_PREFIX
  ) {
    throw invalid("ticket", "The ticket's binding token is malformed.");
  }
  let decoded: unknown;
  try {
    decoded = JSON.parse(
      new TextDecoder().decode(base64ToBytes(parts[1] ?? "")),
    );
  } catch {
    throw invalid("ticket", "The ticket's binding token is malformed.");
  }
  if (
    !isRecord(decoded) ||
    !hasOnlyKeys(decoded, ["operation", "state"]) ||
    !isRecord(decoded["operation"]) ||
    !isRecord(decoded["state"])
  ) {
    throw invalid("ticket", "The ticket's binding token is malformed.");
  }
  let operation: CantonPrivyPreparedOperation;
  try {
    operation = parseCantonPrivyPreparedOperation({
      ...decoded["operation"],
      bindingToken: token,
    });
  } catch {
    throw invalid("ticket", "The ticket's binding token is malformed.");
  }
  if (!sameJson(operation, prepared)) {
    throw invalid(
      "ticket",
      "The ticket's operation is not the one its binding token carries.",
    );
  }
  return { operation, state: decoded["state"] };
}

function isHashingScheme(value: unknown): value is CantonHashingScheme {
  return isPrivyHashingScheme(value);
}

/** Microseconds since the epoch as ISO-8601 (millisecond precision, floored); a time no `Date` holds is refused. */
function msOfMicros(micros: bigint): number {
  const ms = micros / 1_000n - (micros % 1_000n < 0n ? 1n : 0n);
  if (ms > 8_640_000_000_000_000n || ms < -8_640_000_000_000_000n) {
    throw invalid(
      "transaction",
      "The prepared transaction's maxRecordTime is out of range.",
    );
  }
  return Number(ms);
}

/** Deep equality of two JSON values, whatever their key order. */
export function sameJson(left: unknown, right: unknown): boolean {
  if (Array.isArray(left) || Array.isArray(right)) {
    return (
      Array.isArray(left) &&
      Array.isArray(right) &&
      left.length === right.length &&
      left.every((item: unknown, index) => sameJson(item, right[index]))
    );
  }
  if (isRecord(left) || isRecord(right)) {
    if (!isRecord(left) || !isRecord(right)) return false;
    const keys = Object.keys(left);
    return (
      keys.length === Object.keys(right).length &&
      keys.every(
        (key) => Object.hasOwn(right, key) && sameJson(left[key], right[key]),
      )
    );
  }
  return Object.is(left, right);
}

/**
 * A {@link PrivyAuthorizationRequest} read from untrusted JSON (an adapter's answer, or the app server's in a browser):
 * its exact shape, an intent ID that is one bounded line and the input's own, a JSON body, an `https:` URL and a
 * base64 payload. Never quotes a value. `INVALID_SIGNING_REQUEST` (`safeContext.reason: "input"`) otherwise.
 */
export function readPrivyAuthorizationRequest(
  value: unknown,
): PrivyAuthorizationRequest {
  const bad = () =>
    invalid(
      "input",
      "The approval request is not a Privy authorization request.",
    );
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["intentId", "input", "payloadBase64", "signBeforeMs"])
  ) {
    throw bad();
  }
  const { intentId, input, payloadBase64, signBeforeMs } = value;
  if (
    typeof intentId !== "string" ||
    intentId.length === 0 ||
    intentId.length > MAX_IDENTIFIER_LENGTH ||
    /\s/u.test(intentId) ||
    typeof payloadBase64 !== "string" ||
    !/^[A-Za-z0-9+/]{4,174764}={0,2}$/u.test(payloadBase64) ||
    typeof signBeforeMs !== "number" ||
    !Number.isSafeInteger(signBeforeMs) ||
    !isRecord(input) ||
    !hasOnlyKeys(input, [
      "version",
      "method",
      "url",
      "body",
      "timestamp",
      "intent_id",
      "headers",
    ])
  ) {
    throw bad();
  }
  const { method, url, body, timestamp, headers } = input;
  if (
    input["version"] !== 1 ||
    (method !== "POST" &&
      method !== "PUT" &&
      method !== "PATCH" &&
      method !== "DELETE") ||
    typeof url !== "string" ||
    url.length > 2_048 ||
    !url.startsWith("https://") ||
    !isRecord(body) ||
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    input["intent_id"] !== intentId ||
    !isRecord(headers) ||
    !hasOnlyKeys(headers, ["privy-app-id", "privy-request-expiry"]) ||
    typeof headers["privy-app-id"] !== "string" ||
    headers["privy-app-id"].length === 0 ||
    headers["privy-app-id"].length > 128 ||
    (headers["privy-request-expiry"] !== undefined &&
      (typeof headers["privy-request-expiry"] !== "string" ||
        !/^\d{1,16}$/u.test(headers["privy-request-expiry"])))
  ) {
    throw bad();
  }
  let plainBody: PrivyAuthorizationJson;
  try {
    plainBody = JSON.parse(JSON.stringify(body)) as PrivyAuthorizationJson;
  } catch {
    throw bad();
  }
  const appId = headers["privy-app-id"];
  const expiry = headers["privy-request-expiry"];
  return Object.freeze({
    intentId,
    input: Object.freeze({
      version: 1 as const,
      method,
      url,
      body: plainBody,
      timestamp,
      intent_id: intentId,
      headers: Object.freeze({
        "privy-app-id": appId,
        ...(typeof expiry === "string"
          ? { "privy-request-expiry": expiry }
          : {}),
      }),
    }),
    payloadBase64,
    signBeforeMs,
  });
}

/** The hash a raw-sign request signs (`body.params.hash`), lowercase hex without `0x`, or undefined. */
export function authorizationRequestHash(
  request: PrivyAuthorizationRequest,
): string | undefined {
  const { body } = request.input;
  const params =
    isRecord(body) && isRecord(body["params"]) ? body["params"] : undefined;
  const hash = params?.["hash"];
  return typeof hash === "string" && INTENT_HASH_HEX.test(hash)
    ? hash.toLowerCase().replace(/^0x/u, "")
    : undefined;
}
