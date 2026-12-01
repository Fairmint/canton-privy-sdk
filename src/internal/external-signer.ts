/**
 * Standalone Canton signers (H3): the checks every one runs before a signature and the signer built on them, shared by
 * `/privy-node`'s `createPrivyCantonSigner` and Wallet Gateway driver, a server wallet's `signer()` and `/browser`'s
 * `createCantonPrivyBrowserSigner`. Not a package entry point. Browser-safe: no server code, no Privy SDK; it loads
 * canton-protocol's `/transaction` entry and the protobuf messages, so only the server, browser and Privy node entries
 * reach it.
 *
 * A standalone signer receives a prepared transaction and its hash, or a party's topology and its multi-hash, never the
 * commands that produced them. It follows the frozen "External signer expectations": it recomputes the hash from the
 * bytes and compares it with the participant's; it binds the metadata to `expected` or, field by field when absent, to
 * the fallback (the transaction acts as exactly one party, whose namespace is the signer's key fingerprint; the command
 * and synchronizer IDs are read from the metadata and given to the approver, not compared; a topology is hosted on the
 * signer's configured participant alone with `CONFIRMATION`, threshold 1 and Canton's three key usages, and with no
 * participant configured the signer refuses); it reads the transaction back as its commands (`readPreparedCommands`)
 * and refuses one it cannot read (`UNSUPPORTED_TRANSACTION`, never signed blind); it asks its approver (the app's
 * policy, or the user's confirmation) with the `CantonPrivySigningIntent` built from what it read; it signs; and it
 * verifies the signature against its key before it returns it.
 */
import {
  parsePartyId,
  readPartyNamespace,
} from "@fairmint/canton-protocol/party";
import {
  isCantonProtocolError,
  isParticipantUid,
  verifyPartyOnboardingTopology,
  type HostingParticipantExpectation,
  type ParticipantPermission,
  type SigningKeyUsage,
} from "@fairmint/canton-protocol/topology";
import {
  verifyPreparedTransaction,
  type HashingScheme,
} from "@fairmint/canton-protocol/transaction";
import { PreparedTransaction } from "@canton-network/core-ledger-proto";

import { base64ToBytes, bytesToBase64 } from "../core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorCode,
  type CantonPrivyErrorPhase,
} from "../core/errors.js";
import type {
  CantonKnownContracts,
  CantonPrivySigningIntent,
} from "../core/intent.js";
import { MAX_MESSAGE_DISPLAY_LENGTH } from "../core/intent-text.js";
import { deriveCantonPrivyStableId } from "../core/privy-keys.js";
import {
  PROTOCOL_VERSION,
  RPC_PROTOCOL,
  type CantonPrivyPreparedOperation,
} from "../core/wire.js";
import { hasOnlyKeys, isRecord } from "./cip103.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
  decodeCantonPublicKey,
} from "./keys.js";
import { MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH } from "./party-topology.js";
import { readPreparedCommands } from "./prepared-command.js";
import { MAX_BINDING_TOKEN_LENGTH } from "./schemas.js";
import { verifyHashSignature, verifyMessageSignature } from "./signature.js";

// TODO(H2): switch CantonPublicKey, CantonExternalSigner and its input types to `@fairmint/canton-protocol/signature`
// once canton-protocol 0.2.0 is on npm; these are the frozen contract's shape, structurally.

/** An Ed25519 public key in the three forms Canton tools take. */
export interface CantonPublicKey {
  /** Canton's DER X.509 SubjectPublicKeyInfo, standard base64 (this package's `publicKeyDer`). */
  readonly der: string;
  /** The raw 32-byte key, standard base64: what DA's wallet SDK takes (`sdk.party.external.create(publicKey.raw)`). */
  readonly raw: string;
  /** The key's Canton fingerprint, `1220` and 64 lowercase hex characters: every party of the key has it as namespace. */
  readonly fingerprint: string;
}

/** What a transaction must be, when the caller knows it; each absent field falls back (see the module notes). */
export interface CantonPreparedTransactionExpectation {
  /** The exact set of parties the transaction acts as. Default: exactly one party, whose namespace is the signer's key. */
  readonly actAs?: readonly string[];
  /** Default: read from the metadata and given to the approver. */
  readonly commandId?: string;
  /** The logical or physical synchronizer ID. Default: read from the metadata and given to the approver. */
  readonly synchronizerId?: string;
}

/** {@link CantonExternalSigner.signPreparedTransaction}'s input: the participant's prepare answer, as it returned it. */
export interface CantonSignPreparedTransactionInput {
  /** The prepared transaction, canonical standard base64 (the JSON API's `preparedTransaction`). */
  readonly preparedTransaction: string;
  /** The participant's hash of it, base64 or hex (the JSON API's `preparedTransactionHash`). Recomputed and compared. */
  readonly preparedTransactionHash: string;
  /** The scheme the participant hashed under: `HASHING_SCHEME_VERSION_V2` or `_V3`; anything else is refused. */
  readonly hashingSchemeVersion: string;
  readonly expected?: CantonPreparedTransactionExpectation;
}

/** What a party's onboarding topology must state, when the caller knows it; each absent field falls back. */
export interface CantonTopologyExpectation {
  /** Every hosting participant and its permission. Default: the signer's configured participant, `CONFIRMATION`. */
  readonly participants?: readonly HostingParticipantExpectation[];
  /** How many hosting participants must confirm. Default 1. */
  readonly threshold?: number;
  /** The key's usages. Default: `NAMESPACE`, `PROTOCOL`, `PROOF_OF_OWNERSHIP`. */
  readonly keyUsages?: readonly SigningKeyUsage[];
}

/**
 * {@link CantonExternalSigner.signTopology}'s input: the participant's generate-topology answer (DA's wallet SDK's
 * `draft.topology()` and node-sdk's alike; other fields, such as `publicKeyFingerprint`, are ignored).
 */
export interface CantonSignTopologyInput {
  /** The party being onboarded, `hint::fingerprint`: its namespace must be the signer's key fingerprint. */
  readonly partyId: string;
  /** The generated topology transactions, base64 (exactly one: Canton 3.4 and later generate one). */
  readonly topologyTransactions: readonly string[];
  /** The participant's multi-hash, base64 or hex. Recomputed and compared. */
  readonly multiHash: string;
  readonly expected?: CantonTopologyExpectation;
}

export interface CantonSignOptions {
  readonly signal?: AbortSignal;
}

/**
 * An external party's signer, structurally canton-protocol's `CantonExternalSigner`: it signs a prepared transaction's
 * hash or a party topology's multi-hash only after recomputing it from the bytes and checking them (see the module
 * notes), and returns the Ed25519 signature as standard base64, verified against {@link publicKey}.
 */
export interface CantonExternalSigner {
  readonly publicKey: CantonPublicKey;
  signPreparedTransaction(
    input: CantonSignPreparedTransactionInput,
    options?: CantonSignOptions,
  ): Promise<string>;
  signTopology(
    input: CantonSignTopologyInput,
    options?: CantonSignOptions,
  ): Promise<string>;
}

/**
 * The payload `@fairmint/canton-node-sdk`'s external signing hands its `CantonEd25519Signer` (structurally its
 * `CantonEd25519SigningRequest`). It names a hash, not the bytes, so the signer recomputes nothing from it alone: the
 * app passes the bytes in `context` (see {@link CantonPrivySigner.signCantonPayload}).
 */
export interface CantonEd25519PayloadRequest {
  readonly purpose: "external-party-topology" | "interactive-submission";
  readonly operationId: string;
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly publicKeyFingerprint: string;
  readonly synchronizerId: string;
  readonly payloadHex: string;
  readonly payloadBase64: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly context?: Readonly<Record<string, string | number | boolean | null>>;
}

/** What {@link CantonPrivySigner.submit} prepares: DA wallet SDK's `sdk.ledger.prepare` options. */
export interface CantonWalletSdkPrepareOptions {
  /** The party submitting: one of the signer's key (its namespace is the key fingerprint). */
  readonly partyId: string;
  /** The commands, as the wallet SDK takes them (its builders' output). */
  readonly commands: unknown;
  readonly commandId?: string;
  readonly synchronizerId?: string;
  readonly disclosedContracts?: readonly unknown[];
}

/** The participant's prepare answer, as DA's wallet SDK returns it. */
export interface CantonWalletSdkPrepareResponse {
  readonly preparedTransaction: string;
  readonly preparedTransactionHash: string;
  readonly hashingSchemeVersion: string;
}

/**
 * DA's wallet SDK (`@canton-network/wallet-sdk`'s `SDK.create(...)` result), structurally: the two calls a submission
 * needs, `sdk.ledger.prepare` and `sdk.ledger.fromSignature(...).execute`.
 */
export interface WalletSdkLike {
  readonly ledger: {
    prepare(options: CantonWalletSdkPrepareOptions): {
      readonly preparedPromise: PromiseLike<CantonWalletSdkPrepareResponse>;
    };
    fromSignature(
      response: CantonWalletSdkPrepareResponse,
      signature: string,
    ): {
      execute(options: { partyId: string }): PromiseLike<{ updateId: string }>;
    };
  };
}

/**
 * A single-key signer: {@link CantonExternalSigner}, plus messages, node-sdk's signer seam and DA wallet SDK's
 * submission. Every method throws only `CantonPrivyError`.
 */
export interface CantonPrivySigner extends CantonExternalSigner {
  readonly kind: "key";
  /** {@link publicKey}'s DER form: node-sdk's `CantonEd25519Signer.publicKeyBase64`. */
  readonly publicKeyBase64: string;
  /**
   * Signs `message`'s UTF-8 bytes, only when the approver allows message signing (a server signer's policy must name
   * `allowMessage`; a browser signer asks the user). Returns the signature, standard base64, verified.
   */
  signMessage(message: string, options?: CantonSignOptions): Promise<string>;
  /**
   * node-sdk's `CantonEd25519Signer.signCantonPayload`. node-sdk hands only the hash, so the bytes must come in the
   * request's `context` (node-sdk's `signingContext`): `preparedTransaction` and `hashingSchemeVersion` for an
   * interactive submission, `topologyTransaction` (the one generated transaction) for a party topology. The signer then
   * checks them as {@link signPreparedTransaction} or {@link signTopology} does (acting as `request.partyId`) and refuses
   * a `payloadHex` that is not their hash. Without them it is `UNSUPPORTED_TRANSACTION`: never a blind signature.
   */
  signCantonPayload(
    request: CantonEd25519PayloadRequest,
    options?: CantonSignOptions,
  ): Promise<{ readonly signatureBase64: string }>;
  /**
   * Prepares `options` with DA's wallet SDK, signs the answer (acting as exactly `options.partyId`, and the command and
   * synchronizer IDs when given) and executes it. Resolves the update ID.
   */
  submit(
    sdk: WalletSdkLike,
    options: CantonWalletSdkPrepareOptions,
    signOptions?: CantonSignOptions,
  ): Promise<{ readonly updateId: string }>;
}

/** A signature a key quorum's members still have to approve: Privy's intent. */
export interface CantonPrivyPendingSignature {
  readonly status: "pending";
  readonly intentId: string;
  /** What the members approve: the recomputed hash (or multi-hash), lowercase hex. */
  readonly hashHex: string;
  /** When the intent expires, ISO-8601. */
  readonly expiresAt: string;
}

/** A quorum signature's state. A `signed` one carries the signature, verified against the key over `hashHex`. */
export type CantonPrivyQuorumSignatureStatus =
  | { readonly status: "pending"; readonly intentId: string }
  | {
      readonly status: "signed";
      readonly intentId: string;
      readonly hashHex: string;
      /** Standard base64. */
      readonly signature: string;
    }
  | {
      readonly status: "rejected" | "expired" | "failed";
      readonly intentId: string;
      readonly code: CantonPrivyErrorCode;
    };

/**
 * A key-quorum wallet's signer: every check of {@link CantonExternalSigner} and the approver's decision, then a Privy
 * intent the quorum's members approve (as an organization's proposals do), instead of a signature. Read the signature
 * with {@link signature} once the members approved.
 */
export interface CantonPrivyQuorumSigner {
  readonly kind: "quorum";
  readonly publicKey: CantonPublicKey;
  signPreparedTransaction(
    input: CantonSignPreparedTransactionInput,
    options?: CantonSignOptions,
  ): Promise<CantonPrivyPendingSignature>;
  signTopology(
    input: CantonSignTopologyInput,
    options?: CantonSignOptions,
  ): Promise<CantonPrivyPendingSignature>;
  /** The intent's state; an executed intent's signature is verified against the key before it is returned. */
  signature(options: {
    readonly intentId: string;
    readonly signal?: AbortSignal;
  }): Promise<CantonPrivyQuorumSignatureStatus>;
}

/** A checked signing request: what the approver is asked about, and the exact bytes signed. */
export interface ExternalSigningRequest {
  readonly intent: CantonPrivySigningIntent;
  /** What is signed: a prepared transaction's hash, a topology's multi-hash, or a message's UTF-8 bytes, hex. */
  readonly payloadHex: string;
  /** The registry contracts the transaction consumes, read from its bytes, for a description. */
  readonly knownContracts?: CantonKnownContracts;
  /** The transaction's `maxRecordTime` (milliseconds), when its scheme carries one: no signature is asked after it. */
  readonly expiresAtMs?: number;
}

/** The audience a standalone signer's intents name in `prepared.audience` (no backend prepared them). */
export const EXTERNAL_SIGNER_AUDIENCE = "canton-privy-external-signer";

/** The key usages Canton gives an external party's key, the fallback of {@link CantonTopologyExpectation.keyUsages}. */
const DEFAULT_KEY_USAGES: readonly SigningKeyUsage[] = Object.freeze([
  "NAMESPACE",
  "PROTOCOL",
  "PROOF_OF_OWNERSHIP",
]);

const PERMISSIONS: readonly ParticipantPermission[] = [
  "SUBMISSION",
  "CONFIRMATION",
  "OBSERVATION",
];

const KEY_USAGES: readonly SigningKeyUsage[] = [
  "NAMESPACE",
  "SEQUENCER_AUTHENTICATION",
  "PROTOCOL",
  "PROOF_OF_OWNERSHIP",
];

/** The longest hash accepted in any encoding (a 34-byte multi-hash is 68 hex characters). */
const MAX_HASH_LENGTH = 128;

/** The most parties `expected.actAs` may name, and the most hosting participants. */
const MAX_LISTED = 64;

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}

function unsupported(message: string, cause?: unknown): CantonPrivyError {
  return new CantonPrivyError(
    "UNSUPPORTED_TRANSACTION",
    "verify",
    message,
    cause === undefined ? {} : { cause },
  );
}

/** A public key (raw or DER, base64) in the three forms; `INVALID_SIGNING_REQUEST` when it is not an Ed25519 key. */
export function cantonPublicKeyOf(publicKey: string): CantonPublicKey {
  return Object.freeze({
    der: canonicalCantonPublicKey(publicKey),
    raw: bytesToBase64(decodeCantonPublicKey(publicKey)),
    fingerprint: cantonPublicKeyFingerprint(publicKey),
  });
}

export function isHashingScheme(value: unknown): value is HashingScheme {
  return (
    value === "HASHING_SCHEME_VERSION_V2" ||
    value === "HASHING_SCHEME_VERSION_V3"
  );
}

function boundedString(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

function readStringList(value: unknown, label: string): readonly string[] {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > MAX_LISTED ||
    !value.every((entry: unknown) => boundedString(entry, 1024))
  ) {
    throw invalid(`${label} must be a non-empty list of strings.`);
  }
  return Object.freeze([...(value as string[])]);
}

function readTransactionExpectation(
  value: unknown,
): CantonPreparedTransactionExpectation {
  if (value === undefined) return {};
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["actAs", "commandId", "synchronizerId"])
  ) {
    throw invalid("expected takes only actAs, commandId and synchronizerId.");
  }
  const { actAs, commandId, synchronizerId } = value;
  for (const [field, given] of [
    ["commandId", commandId],
    ["synchronizerId", synchronizerId],
  ] as const) {
    if (given !== undefined && !boundedString(given, 1024)) {
      throw invalid(`expected.${field} must be a non-empty string.`);
    }
  }
  return {
    ...(actAs !== undefined
      ? { actAs: readStringList(actAs, "expected.actAs") }
      : {}),
    ...(commandId !== undefined ? { commandId: commandId as string } : {}),
    ...(synchronizerId !== undefined
      ? { synchronizerId: synchronizerId as string }
      : {}),
  };
}

/** The metadata the transaction declares, read before its hash is recomputed (only to fill the fallback). */
function declaredSubject(preparedTransaction: string): {
  readonly actAs: readonly string[];
  readonly commandId: string;
  readonly synchronizerId: string;
} {
  try {
    const metadata = PreparedTransaction.fromBinary(
      base64ToBytes(preparedTransaction),
    ).metadata;
    const submitter = metadata?.submitterInfo;
    if (metadata && submitter) {
      return {
        actAs: submitter.actAs,
        commandId: submitter.commandId,
        synchronizerId: metadata.synchronizerId,
      };
    }
  } catch {
    // Refused below.
  }
  throw unsupported("The prepared transaction cannot be read.");
}

/** canton-protocol's refusal of a prepared transaction as this package's error; never a value. */
function transactionRefusal(error: unknown): CantonPrivyError {
  if (!isCantonProtocolError(error)) {
    return unsupported("The prepared transaction could not be verified.");
  }
  switch (error.code) {
    case "HASH_MISMATCH":
      return new CantonPrivyError(
        "HASH_MISMATCH",
        "verify",
        "The participant's hash is not the hash of its prepared transaction.",
        { cause: error },
      );
    case "UNEXPECTED":
      return error.field === "actAs" || error.field?.startsWith("actAs[")
        ? new CantonPrivyError(
            "SIGNER_PARTY_MISMATCH",
            "verify",
            "The prepared transaction does not act as the expected parties.",
            { cause: error },
          )
        : new CantonPrivyError(
            "HASH_MISMATCH",
            "verify",
            `The prepared transaction's ${error.field ?? "metadata"} is not the expected one.`,
            { cause: error },
          );
    case "INVALID_INPUT":
      return error.field === "preparedTransaction"
        ? unsupported("The prepared transaction cannot be read.", error)
        : new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            `The signing request's ${error.field ?? "input"} is malformed.`,
            { cause: error },
          );
    default:
      // UNDECODABLE (the hashing library refused the transaction), UNSUPPORTED (no WebCrypto) and any other code.
      return unsupported(
        "The prepared transaction cannot be verified under its hashing scheme.",
        error,
      );
  }
}

/** The one party of `actAs` whose namespace is the key's fingerprint: the party the signature is for. */
function signerParty(
  key: CantonPublicKey,
  actAs: readonly string[],
  expected: boolean,
): string {
  const own = actAs.filter(
    (party) => readPartyNamespace(party) === key.fingerprint,
  );
  // The fallback: exactly one party, the signer's. With `expected`, the transaction acts as exactly the expected set,
  // which must hold one party of the key.
  const [party] = own;
  if (
    party === undefined ||
    own.length !== 1 ||
    (!expected && actAs.length !== 1)
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "verify",
      expected
        ? "The prepared transaction does not act as exactly one party of the signer's key."
        : "The prepared transaction does not act as exactly one party, of the signer's key: pass expected.actAs for a multi-party submission.",
    );
  }
  return party;
}

function isoOfMicros(micros: bigint | undefined): string {
  if (micros === undefined) return "";
  const ms = Number(micros / 1000n);
  return Number.isFinite(ms) && Math.abs(ms) <= 8.64e15
    ? new Date(ms).toISOString()
    : "";
}

function preparedOf(input: {
  readonly purpose: CantonPrivyPreparedOperation["purpose"];
  readonly requestId: string;
  readonly partyId: string;
  readonly key: CantonPublicKey;
  readonly synchronizerId: string;
  readonly payloadHex: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}): Omit<CantonPrivyPreparedOperation, "bindingToken"> {
  return Object.freeze({
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    audience: EXTERNAL_SIGNER_AUDIENCE,
    operationId: deriveCantonPrivyStableId("external_signer", [
      input.purpose,
      input.payloadHex,
    ]),
    requestId: input.requestId,
    purpose: input.purpose,
    partyId: input.partyId,
    publicKeyDer: input.key.der,
    publicKeyFingerprint: input.key.fingerprint,
    synchronizerId: input.synchronizerId,
    payloadHex: input.payloadHex,
    payloadBase64: bytesToBase64(hexBytes(input.payloadHex)),
    issuedAt: input.issuedAt,
    expiresAt: input.expiresAt,
  });
}

function hexBytes(hex: string): Uint8Array {
  return Uint8Array.from({ length: hex.length / 2 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16),
  );
}

/**
 * Checks a prepared transaction for `key` under the external signer rule and reads it back. The intent is the
 * transaction variant: `partyId` the key's party, the metadata's command and synchronizer IDs, the commands read from
 * the bytes, no disclosed contracts (their contents are among the hashed input contracts), and a `prepared` whose
 * `audience` is {@link EXTERNAL_SIGNER_AUDIENCE}, `payloadHex` the recomputed hash, `issuedAt` the preparation time and
 * `expiresAt` the max record time (empty when the scheme carries none, V2).
 */
export async function checkExternalTransaction(
  key: CantonPublicKey,
  input: unknown,
): Promise<ExternalSigningRequest> {
  if (
    !isRecord(input) ||
    !boundedString(input["preparedTransaction"], MAX_BINDING_TOKEN_LENGTH) ||
    !boundedString(input["preparedTransactionHash"], MAX_HASH_LENGTH)
  ) {
    throw invalid(
      "signPreparedTransaction takes { preparedTransaction, preparedTransactionHash, hashingSchemeVersion, expected? }.",
    );
  }
  const preparedTransaction = input["preparedTransaction"];
  const scheme = input["hashingSchemeVersion"];
  if (!isHashingScheme(scheme)) {
    throw invalid(
      "hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2 or HASHING_SCHEME_VERSION_V3.",
    );
  }
  const expected = readTransactionExpectation(input["expected"]);
  const declared = declaredSubject(preparedTransaction);
  let verified: Awaited<ReturnType<typeof verifyPreparedTransaction>>;
  try {
    verified = await verifyPreparedTransaction({
      preparedTransaction,
      hashingScheme: scheme,
      hash: input["preparedTransactionHash"],
      expected: {
        actAs: expected.actAs ?? declared.actAs,
        commandId: expected.commandId ?? declared.commandId,
        synchronizerId: expected.synchronizerId ?? declared.synchronizerId,
      },
    });
  } catch (error) {
    throw transactionRefusal(error);
  }
  const { metadata, hash } = verified;
  const partyId = signerParty(
    key,
    metadata.actAs,
    expected.actAs !== undefined,
  );
  // Read back only once the hash matched: everything read is what the party signs.
  const read = readPreparedCommands(preparedTransaction);
  if (read === null) {
    throw unsupported(
      "The prepared transaction is not one the signer can read as commands (a fetch or rollback root, or more roots than it reads): it is never signed blind.",
    );
  }
  const expiresAt = isoOfMicros(metadata.maxRecordTimeMicros);
  const intent: CantonPrivySigningIntent = Object.freeze({
    kind: "transaction",
    partyId,
    commandId: metadata.commandId,
    commands: read.commands,
    disclosedContracts: Object.freeze([]),
    synchronizerId: metadata.synchronizerId,
    prepared: preparedOf({
      purpose: "interactive-submission",
      requestId: metadata.commandId,
      partyId,
      key,
      synchronizerId: metadata.synchronizerId,
      payloadHex: hash,
      issuedAt: isoOfMicros(metadata.preparationTimeMicros),
      expiresAt,
    }),
  });
  return Object.freeze({
    intent,
    payloadHex: hash,
    knownContracts: read.knownContracts,
    ...(expiresAt !== "" ? { expiresAtMs: Date.parse(expiresAt) } : {}),
  });
}

function readTopologyExpectation(
  value: unknown,
  participantId: string | undefined,
): {
  readonly participants: readonly HostingParticipantExpectation[];
  readonly threshold: number;
  readonly keyUsages: readonly SigningKeyUsage[];
} {
  if (
    value !== undefined &&
    (!isRecord(value) ||
      !hasOnlyKeys(value, ["participants", "threshold", "keyUsages"]))
  ) {
    throw invalid("expected takes only participants, threshold and keyUsages.");
  }
  const given = value ?? {};
  let participants: readonly HostingParticipantExpectation[];
  if (given["participants"] !== undefined) {
    const list: unknown = given["participants"];
    if (
      !Array.isArray(list) ||
      list.length === 0 ||
      list.length > MAX_LISTED ||
      !list.every(
        (entry: unknown) =>
          isRecord(entry) &&
          hasOnlyKeys(entry, ["participantUid", "permission"]) &&
          isParticipantUid(entry["participantUid"]) &&
          PERMISSIONS.includes(entry["permission"] as ParticipantPermission),
      )
    ) {
      throw invalid(
        "expected.participants must list { participantUid, permission } entries.",
      );
    }
    participants = Object.freeze(
      (list as HostingParticipantExpectation[]).map((entry) =>
        Object.freeze({
          participantUid: entry.participantUid,
          permission: entry.permission,
        }),
      ),
    );
  } else if (participantId !== undefined) {
    participants = Object.freeze([
      Object.freeze({
        participantUid: participantId,
        permission: "CONFIRMATION" as const,
      }),
    ]);
  } else {
    // Fail closed: without a participant, the topology could host the party anywhere.
    throw invalid(
      "The signer has no participant configured (participantId): pass expected.participants to sign a party topology.",
    );
  }
  const threshold = given["threshold"] ?? 1;
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > participants.length
  ) {
    throw invalid(
      "expected.threshold must be a positive integer, at most the number of participants.",
    );
  }
  const usages = given["keyUsages"] ?? DEFAULT_KEY_USAGES;
  if (
    !Array.isArray(usages) ||
    usages.length === 0 ||
    !usages.every((usage: unknown) =>
      KEY_USAGES.includes(usage as SigningKeyUsage),
    )
  ) {
    throw invalid("expected.keyUsages must list Canton signing key usages.");
  }
  return {
    participants,
    threshold,
    keyUsages: Object.freeze([...(usages as SigningKeyUsage[])]),
  };
}

/** canton-protocol's refusal of a topology as this package's error; never a value. */
function topologyRefusal(error: unknown): CantonPrivyError {
  if (!isCantonProtocolError(error)) {
    return unsupported("The party topology could not be read.");
  }
  if (error.code === "HASH_MISMATCH") {
    return new CantonPrivyError(
      "HASH_MISMATCH",
      "verify",
      "The participant's multi-hash is not the hash of its topology transactions.",
      { cause: error },
    );
  }
  if (error.code === "INVALID_INPUT") {
    return error.field === "expected.partyId"
      ? new CantonPrivyError(
          "SIGNER_PARTY_MISMATCH",
          "verify",
          "The party is not one of the signer's key (its namespace must be the key fingerprint).",
          { cause: error },
        )
      : new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          `The signing request's ${error.field ?? "input"} is malformed.`,
          { cause: error },
        );
  }
  if (error.code === "UNEXPECTED") {
    return new CantonPrivyError(
      "HASH_MISMATCH",
      "verify",
      `The party topology's ${error.field ?? "content"} is not the expected onboarding.`,
      { cause: error },
    );
  }
  return unsupported("The party topology cannot be read.", error);
}

/**
 * Checks a party's onboarding topology for `key` under the external signer rule: exactly the party being onboarded
 * (its namespace the key's fingerprint), hosted on `expected.participants` (or `participantId` with `CONFIRMATION`),
 * the key alone with its usages, and the participant's multi-hash recomputed. The intent is the party variant.
 */
export function checkExternalTopology(
  key: CantonPublicKey,
  input: unknown,
  participantId: string | undefined,
  now: () => number,
): ExternalSigningRequest {
  if (
    !isRecord(input) ||
    !boundedString(input["partyId"], 255) ||
    !boundedString(input["multiHash"], MAX_HASH_LENGTH)
  ) {
    throw invalid(
      "signTopology takes { partyId, topologyTransactions, multiHash, expected? }.",
    );
  }
  const transactions: unknown = input["topologyTransactions"];
  if (
    !Array.isArray(transactions) ||
    transactions.length === 0 ||
    transactions.length > MAX_LISTED ||
    !transactions.every((transaction: unknown) =>
      boundedString(transaction, MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH),
    )
  ) {
    throw invalid(
      "topologyTransactions must be the participant's base64 topology transactions.",
    );
  }
  const partyId = input["partyId"];
  const parsed = parsePartyId(partyId);
  if (parsed === null) throw invalid("partyId must be a Canton party ID.");
  const expected = readTopologyExpectation(input["expected"], participantId);
  let multiHash: string;
  try {
    ({ multiHash } = verifyPartyOnboardingTopology({
      transactions: transactions as string[],
      multiHash: input["multiHash"],
      expected: { partyId, publicKey: key.der, ...expected },
    }));
  } catch (error) {
    throw topologyRefusal(error);
  }
  const payloadHex = multiHash.toLowerCase();
  const intent: CantonPrivySigningIntent = Object.freeze({
    kind: "party",
    partyId,
    partyHint: parsed.partyHint,
    publicKeyDer: key.der,
    prepared: preparedOf({
      purpose: "external-party-topology",
      requestId: partyId,
      partyId,
      key,
      synchronizerId: "",
      payloadHex,
      issuedAt: new Date(now()).toISOString(),
      expiresAt: "",
    }),
  });
  return Object.freeze({ intent, payloadHex });
}

/** A message's checked request: its UTF-8 bytes, hex. The intent names the key's fingerprint as its party. */
export function checkExternalMessage(
  key: CantonPublicKey,
  message: unknown,
): ExternalSigningRequest {
  if (
    typeof message !== "string" ||
    message.length === 0 ||
    message.length > MAX_MESSAGE_DISPLAY_LENGTH ||
    /\p{Cs}/u.test(message)
  ) {
    throw invalid(
      `The message must be well-formed text of at most ${String(MAX_MESSAGE_DISPLAY_LENGTH)} characters.`,
    );
  }
  const bytes = new TextEncoder().encode(message);
  return Object.freeze({
    intent: Object.freeze({
      kind: "message",
      partyId: key.fingerprint,
      message,
    }),
    payloadHex: Array.from(bytes, (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join(""),
  });
}

/** How a single-key signer approves and signs; the checks and the verification are the signer's. */
export interface ExternalSignerParts {
  readonly publicKey: CantonPublicKey;
  /** Where errors of signing are reported: `raw-sign` (a server) or `browser-sign`. */
  readonly phase: CantonPrivyErrorPhase;
  /** The participant hosting the key's parties, for a topology given no `expected.participants`. */
  readonly participantId: () => Promise<string | undefined>;
  /** Whether a message may be signed at all (before the approver is asked). */
  readonly allowMessage: (message: string) => boolean;
  /** Asks the approver (the app's policy, or the user); throws to refuse. */
  readonly approve: (
    request: ExternalSigningRequest,
    signal: AbortSignal | undefined,
  ) => Promise<void>;
  /** Signs `request.payloadHex`: the 64 signature bytes, verified by the signer afterwards. */
  readonly sign: (
    request: ExternalSigningRequest,
    signal: AbortSignal | undefined,
  ) => Promise<Uint8Array>;
  readonly now: () => number;
}

function aborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new CantonPrivyError(
      "SIGNING_ABORTED",
      "input",
      "Signing was cancelled.",
    );
  }
}

function signalOf(options: unknown): AbortSignal | undefined {
  if (options === undefined) return undefined;
  if (!isRecord(options) || !hasOnlyKeys(options, ["signal"])) {
    throw invalid("The sign options take only signal.");
  }
  const signal = options["signal"];
  if (signal !== undefined && !(signal instanceof AbortSignal)) {
    throw invalid("signal must be an AbortSignal.");
  }
  return signal;
}

/** A topology request checked with the signer's participant (read only when `expected.participants` is absent). */
async function topologyRequest(
  parts: Pick<ExternalSignerParts, "publicKey" | "participantId" | "now">,
  input: unknown,
): Promise<ExternalSigningRequest> {
  const needsParticipant =
    !isRecord(input) ||
    !isRecord(input["expected"]) ||
    input["expected"]["participants"] === undefined;
  const participantId = needsParticipant
    ? await parts.participantId()
    : undefined;
  return checkExternalTopology(
    parts.publicKey,
    input,
    participantId,
    parts.now,
  );
}

/** A single-key signer over `parts`: check, approve, sign, verify. */
export function createExternalSigner(
  parts: ExternalSignerParts,
): CantonPrivySigner {
  const { publicKey } = parts;

  async function signChecked(
    request: ExternalSigningRequest,
    signal: AbortSignal | undefined,
    message: boolean,
  ): Promise<string> {
    aborted(signal);
    if (
      request.expiresAtMs !== undefined &&
      request.expiresAtMs <= parts.now()
    ) {
      throw new CantonPrivyError(
        "SIGNING_REQUEST_EXPIRED",
        "input",
        "The prepared transaction's max record time has passed.",
      );
    }
    await parts.approve(request, signal);
    aborted(signal);
    const signature = await parts.sign(request, signal);
    const signatureBase64 = bytesToBase64(signature);
    const valid = message
      ? await verifyMessageSignature({
          publicKeyDer: publicKey.der,
          message: hexBytes(request.payloadHex),
          signatureBase64,
        })
      : await verifyHashSignature({
          publicKeyDer: publicKey.der,
          payloadHex: request.payloadHex,
          signatureBase64,
        });
    if (!valid) {
      throw new CantonPrivyError(
        "PRIVY_SIGNATURE_INVALID",
        "verify",
        "The signature does not verify against the signer's key; it is not returned.",
      );
    }
    return signatureBase64;
  }

  const signer: CantonPrivySigner = {
    kind: "key",
    publicKey,
    publicKeyBase64: publicKey.der,
    async signPreparedTransaction(input, options) {
      const signal = signalOf(options);
      aborted(signal);
      return signChecked(
        await checkExternalTransaction(publicKey, input),
        signal,
        false,
      );
    },
    async signTopology(input, options) {
      const signal = signalOf(options);
      aborted(signal);
      return signChecked(await topologyRequest(parts, input), signal, false);
    },
    async signMessage(message, options) {
      const signal = signalOf(options);
      const request = checkExternalMessage(publicKey, message);
      let allowed: unknown;
      try {
        allowed = parts.allowMessage(message);
      } catch {
        allowed = false;
      }
      if (allowed !== true) {
        throw new CantonPrivyError(
          "MANAGED_POLICY_DENIED",
          "policy",
          "This signer does not sign messages (its policy has no allowMessage, or it refused this one).",
        );
      }
      return signChecked(request, signal, true);
    },
    async signCantonPayload(request, options) {
      const signal = signalOf(options);
      aborted(signal);
      const checked = await payloadRequest(parts, request);
      return Object.freeze({
        signatureBase64: await signChecked(checked, signal, false),
      });
    },
    async submit(sdk, options, signOptions) {
      const signal = signalOf(signOptions);
      if (
        !isRecord(sdk) ||
        !isRecord(sdk.ledger) ||
        typeof sdk.ledger.prepare !== "function" ||
        typeof sdk.ledger.fromSignature !== "function"
      ) {
        throw invalid("submit takes DA's wallet SDK (sdk.ledger).");
      }
      if (!isRecord(options) || !boundedString(options.partyId, 255)) {
        throw invalid("submit's options need the submitting partyId.");
      }
      if (readPartyNamespace(options.partyId) !== publicKey.fingerprint) {
        throw new CantonPrivyError(
          "SIGNER_PARTY_MISMATCH",
          "input",
          "The submitting party is not one of the signer's key.",
        );
      }
      aborted(signal);
      let response: CantonWalletSdkPrepareResponse;
      try {
        response = await sdk.ledger.prepare(options).preparedPromise;
      } catch (cause) {
        throw new CantonPrivyError(
          "LEDGER_REJECTED",
          "backend",
          "The wallet SDK could not prepare the transaction.",
          { cause, outcome: "not-submitted" },
        );
      }
      if (!isRecord(response)) {
        throw new CantonPrivyError(
          "TRANSPORT_INVALID_RESPONSE",
          "backend",
          "The wallet SDK's prepare answer is not a prepared transaction.",
          { outcome: "not-submitted" },
        );
      }
      const signature = await signer.signPreparedTransaction(
        {
          preparedTransaction: response.preparedTransaction,
          preparedTransactionHash: response.preparedTransactionHash,
          hashingSchemeVersion: response.hashingSchemeVersion,
          expected: {
            actAs: [options.partyId],
            ...(options.commandId !== undefined
              ? { commandId: options.commandId }
              : {}),
            ...(options.synchronizerId !== undefined
              ? { synchronizerId: options.synchronizerId }
              : {}),
          },
        },
        signal === undefined ? {} : { signal },
      );
      let executed: unknown;
      try {
        executed = await sdk.ledger
          .fromSignature(response, signature)
          .execute({ partyId: options.partyId });
      } catch (cause) {
        // Submitted with a valid signature: the ledger may have executed it.
        throw new CantonPrivyError(
          "LEDGER_OUTCOME_UNKNOWN",
          "backend",
          "The wallet SDK's execute failed; the transaction may have executed. Look its outcome up before resubmitting.",
          { cause },
        );
      }
      if (!isRecord(executed) || typeof executed["updateId"] !== "string") {
        throw new CantonPrivyError(
          "LEDGER_OUTCOME_UNKNOWN",
          "backend",
          "The wallet SDK's execute answered no update ID; the transaction may have executed.",
        );
      }
      return Object.freeze({ updateId: executed["updateId"] });
    },
  };
  return Object.freeze(signer);
}

/** node-sdk's payload request, checked from the bytes its `context` carries. */
async function payloadRequest(
  parts: Pick<ExternalSignerParts, "publicKey" | "participantId" | "now">,
  request: unknown,
): Promise<ExternalSigningRequest> {
  if (
    !isRecord(request) ||
    !boundedString(request["partyId"], 255) ||
    typeof request["payloadHex"] !== "string" ||
    typeof request["publicKeyBase64"] !== "string"
  ) {
    throw invalid(
      "signCantonPayload takes node-sdk's CantonEd25519SigningRequest.",
    );
  }
  let fingerprint: string;
  try {
    fingerprint = cantonPublicKeyFingerprint(request["publicKeyBase64"]);
  } catch {
    throw invalid("The request's publicKeyBase64 is not an Ed25519 key.");
  }
  if (fingerprint !== parts.publicKey.fingerprint) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "input",
      "The request names another key than the signer's.",
    );
  }
  const context = isRecord(request["context"]) ? request["context"] : {};
  const partyId = request["partyId"];
  let checked: ExternalSigningRequest;
  if (
    request["purpose"] === "interactive-submission" &&
    typeof context["preparedTransaction"] === "string"
  ) {
    checked = await checkExternalTransaction(parts.publicKey, {
      preparedTransaction: context["preparedTransaction"],
      preparedTransactionHash: request["payloadHex"],
      hashingSchemeVersion: context["hashingSchemeVersion"],
      expected: { actAs: [partyId] },
    });
  } else if (
    request["purpose"] === "external-party-topology" &&
    typeof context["topologyTransaction"] === "string"
  ) {
    checked = await topologyRequest(parts, {
      partyId,
      topologyTransactions: [context["topologyTransaction"]],
      multiHash: request["payloadHex"],
    });
  } else {
    throw unsupported(
      "node-sdk passes only the hash: put the bytes in its signingContext (preparedTransaction and hashingSchemeVersion, or topologyTransaction) to sign; a hash is never signed blind.",
    );
  }
  if (checked.payloadHex !== request["payloadHex"].toLowerCase()) {
    throw new CantonPrivyError(
      "HASH_MISMATCH",
      "verify",
      "The payload is not the hash of the bytes in the request's context.",
    );
  }
  return checked;
}

/** How a quorum signer approves and opens intents; the checks and the verification are the signer's. */
export interface ExternalQuorumSignerParts extends Pick<
  ExternalSignerParts,
  "publicKey" | "participantId" | "approve" | "now"
> {
  /**
   * Opens Privy's intent for `request.payloadHex`, expiring at `expiresAtMs`, or answers with one already open for it.
   * Returns the intent's own expiry, which a reused intent may set up to the expiry skew earlier; it must still leave
   * {@link MIN_INTENT_TTL_MS} from now.
   */
  readonly open: (
    request: ExternalSigningRequest,
    expiresAtMs: number,
    signal: AbortSignal | undefined,
  ) => Promise<{ readonly intentId: string; readonly expiresAtMs: number }>;
  /** Reads an intent of this wallet. */
  readonly read: (
    intentId: string,
    signal: AbortSignal | undefined,
  ) => Promise<{
    readonly status: "pending" | "signed" | "rejected" | "expired" | "failed";
    readonly hashHex: string;
    readonly signatureHex?: string;
    readonly code?: CantonPrivyErrorCode;
  }>;
  /** The longest an intent stays open, and the default without a max record time. */
  readonly maxIntentTtlMs: number;
  readonly defaultIntentTtlMs: number;
}

/** The least time a quorum's members get to approve. */
export const MIN_INTENT_TTL_MS = 60_000;

/** A quorum signer over `parts`: check, approve, open an intent; `signature` reads and verifies its result. */
export function createExternalQuorumSigner(
  parts: ExternalQuorumSignerParts,
): CantonPrivyQuorumSigner {
  const { publicKey } = parts;

  async function propose(
    request: ExternalSigningRequest,
    signal: AbortSignal | undefined,
  ): Promise<CantonPrivyPendingSignature> {
    const now = parts.now();
    const latest = now + parts.maxIntentTtlMs;
    const expiresAtMs = Math.min(
      request.expiresAtMs ?? now + parts.defaultIntentTtlMs,
      latest,
    );
    if (expiresAtMs < now + MIN_INTENT_TTL_MS) {
      throw new CantonPrivyError(
        "SIGNING_REQUEST_EXPIRED",
        "input",
        "The prepared transaction expires before the quorum could approve it.",
      );
    }
    aborted(signal);
    await parts.approve(request, signal);
    aborted(signal);
    const opened = await parts.open(request, expiresAtMs, signal);
    // The intent's own deadline (a reused one may close earlier), and never one too close to approve in time.
    if (opened.expiresAtMs < parts.now() + MIN_INTENT_TTL_MS) {
      throw new CantonPrivyError(
        "PRIVY_INVALID_RESPONSE",
        "raw-sign",
        "Privy's intent expires before the quorum could approve it.",
      );
    }
    return Object.freeze({
      status: "pending",
      intentId: opened.intentId,
      hashHex: request.payloadHex,
      expiresAt: new Date(opened.expiresAtMs).toISOString(),
    });
  }

  const signer: CantonPrivyQuorumSigner = {
    kind: "quorum",
    publicKey,
    async signPreparedTransaction(input, options) {
      const signal = signalOf(options);
      aborted(signal);
      return propose(await checkExternalTransaction(publicKey, input), signal);
    },
    async signTopology(input, options) {
      const signal = signalOf(options);
      aborted(signal);
      return propose(await topologyRequest(parts, input), signal);
    },
    async signature(options) {
      if (
        !isRecord(options) ||
        !hasOnlyKeys(options, ["intentId", "signal"]) ||
        !boundedString(options.intentId, 256)
      ) {
        throw invalid("signature takes { intentId, signal? }.");
      }
      const signal = signalOf(
        options.signal === undefined ? undefined : { signal: options.signal },
      );
      const { intentId } = options;
      const state = await parts.read(intentId, signal);
      if (state.status === "pending") {
        return Object.freeze({ status: "pending", intentId });
      }
      if (state.status !== "signed") {
        return Object.freeze({
          status: state.status,
          intentId,
          code: state.code ?? "PRIVY_SIGNING_FAILED",
        });
      }
      const hex = (state.signatureHex ?? "").trim().replace(/^0x/iu, "");
      if (!/^[0-9a-f]{128}$/iu.test(hex)) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "verify",
          "Privy's executed intent carries no 64-byte signature.",
        );
      }
      const signature = bytesToBase64(hexBytes(hex.toLowerCase()));
      const hashHex = state.hashHex.trim().replace(/^0x/iu, "").toLowerCase();
      if (
        !(await verifyHashSignature({
          publicKeyDer: publicKey.der,
          payloadHex: hashHex,
          signatureBase64: signature,
        }))
      ) {
        throw new CantonPrivyError(
          "PRIVY_SIGNATURE_INVALID",
          "verify",
          "The intent's signature does not verify against the wallet's key; it is not returned.",
        );
      }
      return Object.freeze({ status: "signed", intentId, hashHex, signature });
    },
  };
  return Object.freeze(signer);
}
