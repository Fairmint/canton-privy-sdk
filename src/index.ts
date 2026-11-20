import { sha256 } from "@noble/hashes/sha2.js";

import { INVISIBLE_CHARACTERS } from "./internal/token-wallet.js";
import { payloadHexSchema } from "./internal/schemas.js";
import {
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyInstrumentId,
  type CantonPrivyTokenWalletCommand,
} from "./internal/token-wallet.js";

export type CantonSigningPurpose =
  "external-party-topology" | "interactive-submission";

/** A value of a prepared operation's `context`. */
type ContextValue = string | number | boolean | null;

export interface CantonPrivyApprovalPrompt {
  readonly title: string;
  readonly description: string;
  readonly buttonText: string;
  /** The description's facts as labelled lines, for an app's own dialog. Privy's modal shows `description`. */
  readonly details?: readonly CantonPrivyApprovalDetail[];
}

export interface CantonPrivyPreparedOperation {
  readonly protocol: "canton-privy";
  readonly version: 1;
  readonly audience: string;
  readonly operationId: string;
  readonly requestId: string;
  readonly purpose: CantonSigningPurpose;
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly publicKeyFingerprint: string;
  readonly synchronizerId: string;
  readonly payloadHex: string;
  readonly payloadBase64: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly bindingToken: string;
  readonly context?: Readonly<Record<string, ContextValue>>;
}

export interface CantonPrivyOperationReceipt {
  readonly operationId: string;
  readonly requestId: string;
  readonly partyId: string;
  readonly outcome: "created" | "already-existed";
  readonly completedAt: string;
  readonly result?: unknown;
}

/** What the browser posts to finish a prepared operation: the binding token and the signature over its payload. */
export interface CantonPrivySignedSubmission {
  readonly operationId: string;
  readonly requestId: string;
  readonly bindingToken: string;
  readonly publicKeyBase64: string;
  readonly signatureBase64: string;
}

export type CantonPrivyErrorPhase =
  | "input"
  | "identity"
  | "browser-sign"
  | "state"
  | "authorization-key"
  | "wallet"
  | "policy"
  | "raw-sign"
  | "verify"
  | "transport";

export type CantonPrivyErrorCode =
  | "INVALID_SIGNING_REQUEST"
  | "SIGNING_REQUEST_EXPIRED"
  | "SIGNER_PARTY_MISMATCH"
  | "PRIVY_IDENTITY_REQUIRED"
  | "PRIVY_LINKED_WALLET_REQUIRED"
  | "USER_REJECTED"
  | "SIGNING_ABORTED"
  | "SIGNING_TIMEOUT"
  | "PRIVY_SIGNING_FAILED"
  | "PRIVY_SIGNATURE_INVALID"
  | "MANAGED_POLICY_DENIED"
  | "MANAGED_POLICY_INVALID"
  | "MANAGED_WALLET_REQUIRES_RECOVERY"
  | "AUTHORIZATION_KEY_UNAVAILABLE"
  | "WALLET_OWNERSHIP_MISMATCH"
  | "WALLET_POLICY_MISMATCH"
  | "WALLET_PUBLIC_KEY_MISMATCH"
  | "STATE_CONFLICT"
  | "PRIVY_UNAVAILABLE"
  | "PRIVY_INVALID_RESPONSE"
  | "TRANSPORT_FAILED"
  | "TRANSPORT_INVALID_RESPONSE"
  | "WALLET_KIND_UNSUPPORTED";

export type CantonPrivySafeContext = Readonly<
  Record<string, string | number | boolean>
>;

export class CantonPrivyError extends Error {
  readonly code: CantonPrivyErrorCode;
  readonly phase: CantonPrivyErrorPhase;
  readonly retryable: boolean;
  readonly safeContext: CantonPrivySafeContext;
  declare readonly cause?: unknown;

  constructor(
    code: CantonPrivyErrorCode,
    phase: CantonPrivyErrorPhase,
    message: string,
    options: {
      readonly retryable?: boolean;
      readonly safeContext?: CantonPrivySafeContext;
      readonly cause?: unknown;
    } = {},
  ) {
    super(
      message,
      options.cause === undefined ? undefined : { cause: options.cause },
    );
    this.name = "CantonPrivyError";
    this.code = code;
    this.phase = phase;
    this.retryable = options.retryable ?? false;
    this.safeContext = Object.freeze({ ...(options.safeContext ?? {}) });
    if (options.cause !== undefined) {
      Object.defineProperty(this, "cause", {
        configurable: true,
        enumerable: false,
        value: options.cause,
      });
    }
  }
}

export function isCantonPrivyError(value: unknown): value is CantonPrivyError {
  return value instanceof CantonPrivyError;
}

export function toSafeCantonPrivyError(error: unknown): {
  readonly code: CantonPrivyErrorCode;
  readonly phase: CantonPrivyErrorPhase;
  readonly retryable: boolean;
  readonly message: string;
  readonly safeContext: CantonPrivySafeContext;
} {
  if (isCantonPrivyError(error)) {
    return {
      code: error.code,
      phase: error.phase,
      retryable: error.retryable,
      message: error.message,
      safeContext: error.safeContext,
    };
  }
  return {
    code: "PRIVY_UNAVAILABLE",
    phase: "transport",
    retryable: true,
    message: "The Privy-backed Canton operation failed.",
    safeContext: {},
  };
}

/**
 * Upper bound for an opaque binding token. The backend may carry its own signed state (for example a prepared Canton
 * transaction) in the token, so the bound is generous.
 */
export { CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH } from "./internal/schemas.js";

export function deriveCantonEd25519PublicKeyFingerprint(
  publicKeyBase64: string,
): string {
  const raw = decodeEd25519PublicKey(publicKeyBase64);
  const purpose = new Uint8Array(4);
  new DataView(purpose.buffer).setInt32(0, 12, false);
  const payload = new Uint8Array(purpose.length + raw.length);
  payload.set(purpose);
  payload.set(raw, purpose.length);
  return `1220${bytesToHex(sha256(payload))}`;
}

export function solanaAddressToEd25519PublicKeyBase64(address: string): string {
  const bytes = base58ToBytes(address.trim());
  if (bytes.length !== 32) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Privy Solana wallet address is not a 32-byte Ed25519 key.",
    );
  }
  return normalizeEd25519PublicKeyForCanton(bytesToBase64(bytes));
}

/** Returns the canonical Canton DER/X.509 encoding for a raw or DER Ed25519 public key. */
export function normalizeEd25519PublicKeyForCanton(value: string): string {
  const raw = decodeEd25519PublicKey(value);
  const derPrefix = hexToBytes("302a300506032b6570032100");
  const der = new Uint8Array(derPrefix.length + raw.length);
  der.set(derPrefix);
  der.set(raw, derPrefix.length);
  return bytesToBase64(der);
}

export function ed25519PublicKeyBase64ToSolanaAddress(
  publicKeyBase64: string,
): string {
  return bytesToBase58(decodeEd25519PublicKey(publicKeyBase64));
}

/** Converts a raw or DER Ed25519 public key to a Stellar StrKey public address. */
export function ed25519PublicKeyBase64ToStellarAddress(
  publicKeyBase64: string,
): string {
  const raw = decodeEd25519PublicKey(publicKeyBase64);
  const versioned = new Uint8Array(1 + raw.length);
  versioned[0] = 6 << 3;
  versioned.set(raw, 1);
  const checksum = crc16Xmodem(versioned);
  const encoded = new Uint8Array(versioned.length + 2);
  encoded.set(versioned);
  encoded[versioned.length] = checksum & 0xff;
  encoded[versioned.length + 1] = checksum >> 8;
  return bytesToBase32(encoded);
}

export async function verifyCantonEd25519Signature(input: {
  readonly publicKeyBase64: string;
  readonly payloadHex: string;
  readonly signatureBase64: string;
}): Promise<boolean> {
  const publicKey = decodeEd25519PublicKey(input.publicKeyBase64);
  const payload = hexToBytes(input.payloadHex);
  const signature = base64ToBytes(input.signatureBase64);
  if (signature.length !== 64) return false;
  try {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      toArrayBuffer(publicKey),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return globalThis.crypto.subtle.verify(
      { name: "Ed25519" },
      cryptoKey,
      toArrayBuffer(signature),
      toArrayBuffer(payload),
    );
  } catch {
    return false;
  }
}

export function normalizePrivySignatureBytes(value: unknown): Uint8Array {
  const seen = new Set<object>();
  let candidate = value;
  try {
    for (let depth = 0; depth < 8; depth += 1) {
      if (isRecord(candidate)) {
        if (seen.has(candidate)) break;
        seen.add(candidate);
        if ("signature" in candidate) {
          candidate = candidate.signature;
          continue;
        }
        if ("data" in candidate) {
          candidate = candidate.data;
          continue;
        }
      }
      if (candidate instanceof Uint8Array) {
        return new Uint8Array(candidate);
      }
      if (candidate instanceof ArrayBuffer) return new Uint8Array(candidate);
      if (
        Array.isArray(candidate) &&
        candidate.every(
          (item) =>
            typeof item === "number" &&
            Number.isInteger(item) &&
            item >= 0 &&
            item <= 255,
        )
      ) {
        return Uint8Array.from(candidate);
      }
      if (typeof candidate === "string") return base64ToBytes(candidate);
      break;
    }
  } catch (cause) {
    throw invalidPrivySignatureResponse(cause);
  }
  throw invalidPrivySignatureResponse();
}

function invalidPrivySignatureResponse(cause?: unknown): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "verify",
    "Privy did not return signature bytes.",
    cause === undefined ? {} : { cause },
  );
}

export function deriveCantonPrivyStableId(
  prefix: string,
  parts: readonly string[],
): string {
  const normalizedPrefix = prefix
    .trim()
    .replace(/[^A-Za-z0-9_-]+/gu, "_")
    .slice(0, 20);
  if (!normalizedPrefix) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A stable identifier prefix is required.",
    );
  }
  const chunks: Uint8Array[] = [];
  for (const part of parts) {
    const bytes = new TextEncoder().encode(part);
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, bytes.length, false);
    chunks.push(length, bytes);
  }
  const size = chunks.reduce((total, chunk) => total + chunk.length, 0);
  const input = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    input.set(chunk, offset);
    offset += chunk.length;
  }
  const digest = bytesToBase64Url(sha256(input));
  return `${normalizedPrefix}_${digest}`;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function base64ToBytes(value: string): Uint8Array {
  const normalized = value.trim().replace(/-/gu, "+").replace(/_/gu, "/");
  if (!normalized || !/^[A-Za-z0-9+/]+={0,2}$/u.test(normalized)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a base64-encoded value.",
    );
  }
  const unpadded = normalized.replace(/=+$/u, "");
  if (unpadded.length % 4 === 1) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a valid base64-encoded value.",
    );
  }
  const padded = unpadded.padEnd(
    unpadded.length + ((4 - (unpadded.length % 4)) % 4),
    "=",
  );
  let binary: string;
  try {
    binary = atob(padded);
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a valid base64-encoded value.",
      { cause },
    );
  }
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export function hexToBytes(value: string): Uint8Array {
  const parsed = payloadHexSchema.safeParse(value);
  if (!parsed.success) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected even-length hexadecimal bytes.",
      { cause: parsed.error },
    );
  }
  return Uint8Array.from({ length: parsed.data.length / 2 }, (_, index) =>
    Number.parseInt(parsed.data.slice(index * 2, index * 2 + 2), 16),
  );
}

function decodeEd25519PublicKey(value: string): Uint8Array {
  const bytes = base64ToBytes(value);
  if (bytes.length === 32) {
    assertCanonicalEd25519PublicKey(bytes);
    return bytes;
  }
  const derPrefix = hexToBytes("302a300506032b6570032100");
  if (
    bytes.length === 44 &&
    derPrefix.every((byte, index) => bytes[index] === byte)
  ) {
    const raw = bytes.slice(derPrefix.length);
    assertCanonicalEd25519PublicKey(raw);
    return raw;
  }
  throw new CantonPrivyError(
    "INVALID_SIGNING_REQUEST",
    "input",
    "Ed25519 public keys must contain 32 raw bytes or 44 DER bytes.",
  );
}

const ED25519_FIELD_PRIME_LE = hexToBytes(
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
);
const ED25519_SMALL_ORDER_PUBLIC_KEYS_HEX = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39cccecfd7792ac037a900",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39cccecfd7792ac037a980",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
]);

function assertCanonicalEd25519PublicKey(raw: Uint8Array): void {
  if (ED25519_SMALL_ORDER_PUBLIC_KEYS_HEX.has(bytesToHex(raw))) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Ed25519 public key is not safe for Canton signing.",
    );
  }
  const encodedY = Uint8Array.from(raw);
  encodedY[31] = (encodedY[31] ?? 0) & 0x7f;
  if (compareLittleEndian(encodedY, ED25519_FIELD_PRIME_LE) >= 0) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Ed25519 public key is not canonically encoded.",
    );
  }
}

function compareLittleEndian(left: Uint8Array, right: Uint8Array): number {
  for (
    let index = Math.max(left.length, right.length) - 1;
    index >= 0;
    index -= 1
  ) {
    const leftByte = left[index] ?? 0;
    const rightByte = right[index] ?? 0;
    if (leftByte !== rightByte) return leftByte - rightByte;
  }
  return 0;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");
}

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58ToBytes(value: string): Uint8Array {
  if (!value) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A Privy Solana wallet address is required.",
    );
  }
  const output: number[] = [];
  for (const character of value) {
    const digit = BASE58_ALPHABET.indexOf(character);
    if (digit < 0) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The Privy Solana wallet address is not valid base58.",
      );
    }
    let carry = digit;
    for (let index = 0; index < output.length; index += 1) {
      const current = output[index] ?? 0;
      const next = current * 58 + carry;
      output[index] = next & 0xff;
      carry = next >> 8;
    }
    while (carry > 0) {
      output.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (const character of value) {
    if (character !== "1") break;
    output.push(0);
  }
  return Uint8Array.from(output.reverse());
}

function bytesToBase58(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  const digits: number[] = [];
  for (const byte of bytes) {
    let carry = byte;
    for (let index = 0; index < digits.length; index += 1) {
      const current = digits[index] ?? 0;
      const next = current * 256 + carry;
      digits[index] = next % 58;
      carry = Math.floor(next / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let leadingZeroes = 0;
  while (leadingZeroes < bytes.length && bytes[leadingZeroes] === 0) {
    leadingZeroes += 1;
  }
  return (
    "1".repeat(leadingZeroes) +
    digits
      .reverse()
      .map((digit) => BASE58_ALPHABET[digit])
      .join("")
  );
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function bytesToBase32(bytes: Uint8Array): string {
  let output = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32_ALPHABET[(buffer >> bits) & 31];
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(buffer << (5 - bits)) & 31];
  return output;
}

function crc16Xmodem(bytes: Uint8Array): number {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc =
        (crc & 0x8000) !== 0
          ? ((crc << 1) ^ 0x1021) & 0xffff
          : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

// ---------------------------------------------------------------------------
// CIP-0103 (Canton dApp API): types and codes the browser provider and the server backend share.

/** This package's version, reported by the CIP-0103 provider's `status`. */
export const CANTON_PRIVY_SDK_VERSION = "0.1.0-rc.5";

/** CIP-0103 error codes (EIP-1193 and EIP-1474), as `ProviderRpcError.code`. */
export const CANTON_PRIVY_CIP103_ERROR_CODES = {
  userRejected: 4001,
  unauthorized: 4100,
  unsupportedMethod: 4200,
  disconnected: 4900,
  chainDisconnected: 4901,
  parseError: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  internalError: -32603,
  invalidInput: -32000,
  resourceNotFound: -32001,
  resourceUnavailable: -32002,
  transactionRejected: -32003,
  methodNotSupported: -32004,
  limitExceeded: -32005,
} as const;

const CIP103_CODES: ReadonlySet<number> = new Set(
  Object.values(CANTON_PRIVY_CIP103_ERROR_CODES),
);

/** Whether `value` is one of the CIP-0103 error codes. */
export function isCantonPrivyCip103ErrorCode(value: unknown): value is number {
  return typeof value === "number" && CIP103_CODES.has(value);
}

/**
 * Why the backend failed, in `error.data.category` (a bounded, safe value; the real error reaches only the backend's
 * `onError` hook):
 *
 * - `not-allowed`: the command policy refused the command or its arguments.
 * - `invalid-command`: the ledger found the command malformed (Canton `INVALID_ARGUMENT`).
 * - `ledger-rejected`: the ledger refused it (a contract not found, a Daml error, an unvetted package, permissions).
 * - `duplicate`: the ledger already has this command (`DUPLICATE_COMMAND`): it was submitted before.
 * - `rate-limited`, `timeout`, `unavailable`: the participant throttled, did not answer in time, or was unreachable.
 * - `schema`: the ledger client refused the request or the answer it got (`@fairmint/canton-node-sdk`'s
 *   `ValidationError`): usually a version mismatch between the client and the participant.
 * - `unknown`: anything else.
 */
export type CantonPrivyCip103ErrorCategory =
  | "not-allowed"
  | "invalid-command"
  | "ledger-rejected"
  | "duplicate"
  | "rate-limited"
  | "timeout"
  | "unavailable"
  | "schema"
  | "unknown";

/** A CIP-0103 provider error (`ProviderRpcError`): what every rejected `request` and every backend error carries. */
export class CantonPrivyCip103Error extends Error {
  readonly code: number;
  declare readonly data?: Readonly<Record<string, unknown>>;

  constructor(
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
  ) {
    super(message);
    this.name = "CantonPrivyCip103Error";
    this.code = code;
    if (data !== undefined) {
      Object.defineProperty(this, "data", {
        configurable: true,
        enumerable: true,
        value: Object.freeze({ ...data }),
      });
    }
  }
}

/** One Ledger JSON API v2 command, as CIP-0103 `prepareExecuteAndWait` carries it: exactly one of these keys. */
export type CantonPrivyCip103CommandKind =
  | "CreateCommand"
  | "ExerciseCommand"
  | "CreateAndExerciseCommand"
  | "ExerciseByKeyCommand";

export type CantonPrivyCip103Command = Readonly<
  Partial<
    Record<CantonPrivyCip103CommandKind, Readonly<Record<string, unknown>>>
  >
>;

/** A contract disclosed with a submission (Ledger JSON API v2 `DisclosedContract`). */
export interface CantonPrivyCip103DisclosedContract {
  readonly templateId?: string;
  readonly contractId?: string;
  readonly createdEventBlob: string;
  readonly synchronizerId?: string;
}

/** The account the browser acts as, sent with every backend call. The backend pins every call to it. */
export interface CantonPrivyCip103Account {
  readonly partyId: string;
  /** The party's Ed25519 key, base64 (raw or DER); its Canton fingerprint is the party's namespace. */
  readonly publicKeyBase64: string;
}

export const CANTON_PRIVY_CIP103_PROTOCOL = "canton-privy-cip103";
export const CANTON_PRIVY_CIP103_PROTOCOL_VERSION = 1;

/**
 * The wire protocol between the browser provider and the app's backend: one JSON POST route.
 *
 * Request: `{ protocol: "canton-privy-cip103", version: 1, op, account, params }`. Response: `200 { result }`, or
 * `{ error: { code, message, data? } }` with a CIP-0103 `code`.
 */
export interface CantonPrivyCip103Wire {
  readonly prepare: {
    readonly params: {
      readonly commandId: string;
      readonly command: CantonPrivyCip103Command;
      readonly disclosedContracts?: readonly CantonPrivyCip103DisclosedContract[];
      readonly synchronizerId?: string;
      readonly packageIdSelectionPreference?: readonly string[];
    };
    /** Purpose `interactive-submission`, `requestId` = `commandId`, context `{ commandId, hashingSchemeVersion }`. */
    readonly result: CantonPrivyPreparedOperation;
  };
  readonly execute: {
    readonly params: CantonPrivySignedSubmission;
    readonly result: {
      readonly commandId: string;
      readonly updateId: string;
      readonly completionOffset: number;
    };
  };
  readonly ledgerApi: {
    readonly params: {
      readonly requestMethod: "get" | "post";
      readonly resource: string;
      readonly body?: unknown;
    };
    readonly result: unknown;
  };
  /**
   * Party onboarding (external-party topology, outside CIP-0103). The account is the party to create: `partyHint` and
   * the key's fingerprint. Purpose `external-party-topology`, `requestId` as given, payload the topology multi-hash.
   */
  readonly prepareParty: {
    readonly params: { readonly requestId: string; readonly partyHint: string };
    readonly result: CantonPrivyPreparedOperation;
  };
  /** Allocates the party once its topology multi-hash is signed. */
  readonly allocateParty: {
    readonly params: CantonPrivySignedSubmission;
    readonly result: CantonPrivyOperationReceipt;
  };
}

/** How a provider reaches the app's backend (see {@link CantonPrivyCip103Wire}). */
export interface CantonPrivyCip103Client {
  readonly call: <K extends keyof CantonPrivyCip103Wire>(
    op: K,
    account: CantonPrivyCip103Account,
    params: CantonPrivyCip103Wire[K]["params"],
    options: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyCip103Wire[K]["result"]>;
}

// ---------------------------------------------------------------------------
// Wallet kinds and what each signature is for.

/**
 * Which Privy wallet holds the party's key. Required, and checked, everywhere a provider or a party is created.
 *
 * - `user-signed`: the user's Privy embedded wallet in the browser; the user approves every signature.
 * - `privy-managed`: a wallet Privy holds and signs with for the app's server, under an application policy and
 *   authorization key, with no user in the loop. Server only.
 */
export type CantonPrivyWalletKind = "user-signed" | "privy-managed";

/**
 * What one signature is for, shown to whoever approves it: the user (`user-signed`) or the app's policy
 * (`privy-managed`). Transactions and parties are approved after the backend prepared them, so `prepared` is the exact
 * operation that will be signed.
 */
export type CantonPrivySigningIntent =
  | {
      readonly kind: "transaction";
      readonly partyId: string;
      readonly commandId: string;
      /** Exactly one command (Canton's interactive submission takes one). */
      readonly command: CantonPrivyCip103Command;
      readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
      /** The synchronizer the caller asked for, when it named one. */
      readonly synchronizerId?: string;
      /**
       * The vetted package IDs the caller asked the ledger to prefer, when it named any. A preference can pin which
       * vetted version a `#pkg:Module:Entity` reference resolves to, so a policy that does not expect one should deny.
       */
      readonly packageIdSelectionPreference?: readonly string[];
      readonly prepared: Omit<CantonPrivyPreparedOperation, "bindingToken">;
    }
  | {
      readonly kind: "message";
      readonly partyId: string;
      readonly message: string;
    }
  | {
      readonly kind: "party";
      /** The party being created: `partyHint::fingerprint`. */
      readonly partyId: string;
      readonly partyHint: string;
      readonly publicKeyBase64: string;
      readonly prepared: Omit<CantonPrivyPreparedOperation, "bindingToken">;
    };

/** What onboarding a party returns, for either wallet kind. */
export interface CantonPrivyPartyResult {
  readonly walletKind: CantonPrivyWalletKind;
  readonly partyId: string;
  /** The party's key, base64 DER. */
  readonly publicKeyBase64: string;
  readonly outcome: "created" | "already-existed";
  readonly receipt: CantonPrivyOperationReceipt;
}

/** One labelled line of an approval prompt, for an app's own dialog. */
export interface CantonPrivyApprovalDetail {
  readonly label: string;
  readonly value: string;
}

/**
 * Contracts the app already read, so an approval that only names a contract (accept, reject, withdraw, cancel) can say
 * what it is. Structurally `@fairmint/canton-node-sdk`'s `WalletState` (`await wallet.loadState()`); any part may be
 * left out.
 */
export interface CantonPrivyKnownContracts {
  readonly mintOffers?: readonly {
    readonly contractId: string;
    readonly amount: string;
    readonly instrumentId: CantonPrivyInstrumentId;
    readonly reference?: string;
  }[];
  readonly transferOffers?: {
    readonly incoming?: readonly CantonPrivyKnownTransferOffer[];
    readonly outgoing?: readonly CantonPrivyKnownTransferOffer[];
  };
  readonly burnRequests?: readonly {
    readonly contractId: string;
    readonly amount: string;
    readonly instrumentId: CantonPrivyInstrumentId;
    readonly reference: string;
  }[];
  readonly transferPreapprovals?: readonly {
    readonly contractId: string;
    readonly instrumentAdmin: string;
    readonly instrumentIds: readonly string[];
  }[];
}

export interface CantonPrivyKnownTransferOffer {
  readonly contractId: string;
  readonly sender: string;
  readonly receiver: string;
  readonly amount: string;
  readonly instrumentId: CantonPrivyInstrumentId;
  readonly memo?: string | null;
}

export {
  CANTON_PRIVY_TOKEN_WALLET_ACTIONS,
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyInstrumentId,
  type CantonPrivyTokenWalletAction,
  type CantonPrivyTokenWalletCommand,
} from "./internal/token-wallet.js";

/**
 * A plain-language prompt for a signing intent, for Privy's modal (`privy-prompt`) or the app's own dialog
 * (`app-confirm`, where it is the only consent). Every token-wallet action `@fairmint/canton-node-sdk` builds is
 * described with what it moves and to whom: amounts, instruments (with their admin), the sender or receiver in full,
 * the memo or burn reference, a preapproval's admin and instruments. Pass `knownContracts` (node-sdk's
 * `wallet.loadState()`) to describe an accept, reject, withdraw or cancel by the contract it acts on. Any other command
 * shows its raw JSON, so an unrecognized command is never shown as something harmless.
 *
 * `details` has the same content as labelled lines, for an app's own dialog.
 */
export function describeCantonPrivySigningIntent(
  intent: CantonPrivySigningIntent,
  options: { readonly knownContracts?: CantonPrivyKnownContracts } = {},
): CantonPrivyApprovalPrompt {
  if (intent.kind === "message") {
    // Lossless like the generic command: no trim, no collapse, no truncation. The wallet signs the exact bytes, so a
    // message too large to show in full is refused instead of cut.
    if (intent.message.length > MAX_MESSAGE_DISPLAY_LENGTH) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The message is too large to show in full, so it cannot be approved.",
      );
    }
    const shown = markMessage(intent.message);
    const hidden = escapeHidden(intent.message, true) !== intent.message;
    return prompt(
      "Sign a message",
      `Sign this message as ${display(intent.partyId)}. It is not a transaction.`,
      [
        { label: "Party", value: display(intent.partyId) },
        ...(hidden
          ? [{ label: "Warning", value: HIDDEN_WARNING }]
          : shown !== intent.message
            ? [{ label: "Warning", value: MARKED_WARNING }]
            : []),
        { label: "Message", value: shown },
      ],
      "Sign message",
    );
  }
  if (intent.kind === "party") {
    return prompt(
      "Create Canton party",
      "Create a Canton party controlled by this wallet's key.",
      [
        { label: "Party", value: display(intent.partyId) },
        { label: "Party hint", value: display(intent.partyHint) },
      ],
      "Create party",
    );
  }
  const described = describeTokenWalletCommand(
    parseCantonPrivyTokenWalletCommand(intent.command),
    intent.partyId,
    options.knownContracts,
  );
  if (described) {
    return prompt(
      described.title,
      described.summary,
      [
        ...described.details,
        { label: "Party", value: display(intent.partyId) },
        { label: "Expires", value: display(intent.prepared.expiresAt) },
      ],
      described.buttonText,
    );
  }
  let raw: string;
  try {
    raw = JSON.stringify(intent.command) ?? "null";
  } catch {
    raw = "(unreadable command)";
  }
  // Never strip and never truncate: hidden characters are shown as \u{XXXX}, and the whole command is shown (in the
  // description and in `details`), so two different commands can never read the same. A command too large to show in
  // full is refused instead.
  if (raw.length > MAX_GENERIC_COMMAND_LENGTH) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The command is too large to show in full, so it cannot be approved.",
    );
  }
  const escaped = escapeHidden(raw);
  const hidden = escaped !== raw;
  return prompt(
    "Approve Canton transaction",
    hidden
      ? "The wallet cannot describe this command, and it contains hidden characters (shown as \\u{...}). Review it before you approve."
      : "The wallet cannot describe this command. Review it before you approve.",
    [
      { label: "Party", value: display(intent.partyId) },
      ...(hidden ? [{ label: "Warning", value: HIDDEN_WARNING }] : []),
      { label: "Command", value: escaped },
      {
        label: "Disclosed contracts",
        value: String(intent.disclosedContracts.length),
      },
      { label: "Expires", value: display(intent.prepared.expiresAt) },
    ],
    "Approve",
  );
}

interface DescribedCommand {
  readonly title: string;
  readonly summary: string;
  readonly buttonText: string;
  readonly details: readonly CantonPrivyApprovalDetail[];
}

function describeTokenWalletCommand(
  command: CantonPrivyTokenWalletCommand | null,
  partyId: string,
  known: CantonPrivyKnownContracts | undefined,
): DescribedCommand | null {
  if (!command) return null;
  const party = (value: string) => (value === partyId ? "you" : display(value));
  switch (command.action) {
    case "transfer": {
      const self = command.receiver === command.sender;
      return {
        title: self ? "Move your own tokens" : "Send tokens",
        summary: `Send ${amountOf(command.amount, command.instrumentId)} to ${party(command.receiver)}.`,
        buttonText: "Send",
        details: [
          { label: "Amount", value: display(command.amount) },
          ...instrumentLines(command.instrumentId),
          { label: "From", value: party(command.sender) },
          { label: "To", value: party(command.receiver) },
          ...(command.memo !== undefined
            ? [{ label: "Memo", value: display(command.memo, 300) }]
            : []),
          { label: "Offer expires", value: display(command.executeBefore) },
        ],
      };
    }
    case "acceptTransferOffer":
    case "rejectTransferOffer":
    case "withdrawTransferOffer": {
      const verb =
        command.action === "acceptTransferOffer"
          ? "Accept"
          : command.action === "rejectTransferOffer"
            ? "Reject"
            : "Withdraw";
      const offer = [
        ...(known?.transferOffers?.incoming ?? []),
        ...(known?.transferOffers?.outgoing ?? []),
      ].find((candidate) => candidate.contractId === command.contractId);
      const what = offer
        ? amountOf(offer.amount, offer.instrumentId)
        : "a transfer offer";
      return {
        title: `${verb} transfer offer`,
        summary:
          command.action === "withdrawTransferOffer"
            ? offer
              ? `Withdraw your offer of ${what} to ${party(offer.receiver)}; the tokens come back to you.`
              : "Withdraw your transfer offer; the tokens come back to you."
            : `${verb} ${what}${offer ? ` from ${party(offer.sender)}` : ""}.`,
        buttonText: verb,
        details: offer
          ? [
              { label: "Amount", value: display(offer.amount) },
              ...instrumentLines(offer.instrumentId),
              { label: "From", value: party(offer.sender) },
              { label: "To", value: party(offer.receiver) },
              ...(offer.memo
                ? [{ label: "Memo", value: display(offer.memo, 300) }]
                : []),
              { label: "Offer", value: display(command.contractId) },
            ]
          : [{ label: "Offer", value: display(command.contractId) }],
      };
    }
    case "acceptMintOffer":
    case "rejectMintOffer": {
      const accept = command.action === "acceptMintOffer";
      const offer = known?.mintOffers?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      const what = offer
        ? amountOf(offer.amount, offer.instrumentId)
        : "newly minted tokens";
      return {
        title: accept ? "Accept mint offer" : "Reject mint offer",
        summary: accept ? `Receive ${what}.` : `Decline ${what}.`,
        buttonText: accept ? "Accept" : "Reject",
        details: [
          ...(offer
            ? [
                { label: "Amount", value: display(offer.amount) },
                ...instrumentLines(offer.instrumentId),
                ...(offer.reference
                  ? [{ label: "Reference", value: display(offer.reference) }]
                  : []),
              ]
            : []),
          ...(command.action === "rejectMintOffer"
            ? [{ label: "Reason", value: display(command.reason) }]
            : []),
          { label: "Mint offer", value: display(command.contractId) },
        ],
      };
    }
    case "requestBurn":
      return {
        title: "Request a burn",
        summary: `Ask the registrar to burn ${amountOf(command.amount, command.instrumentId)}. The amount is locked until the registrar acts or you cancel.`,
        buttonText: "Request burn",
        details: [
          { label: "Amount", value: display(command.amount) },
          ...instrumentLines(command.instrumentId),
          { label: "Holder", value: party(command.holder) },
          { label: "Reference", value: display(command.reference) },
          { label: "Request expires", value: display(command.executeBefore) },
        ],
      };
    case "cancelBurnRequest": {
      const request = known?.burnRequests?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      return {
        title: "Cancel burn request",
        summary: request
          ? `Cancel the burn of ${amountOf(request.amount, request.instrumentId)}; the amount is unlocked.`
          : "Cancel a burn request; its amount is unlocked.",
        buttonText: "Cancel burn",
        details: [
          ...(request
            ? [
                { label: "Amount", value: display(request.amount) },
                ...instrumentLines(request.instrumentId),
                { label: "Reference", value: display(request.reference) },
              ]
            : []),
          { label: "Burn request", value: display(command.contractId) },
        ],
      };
    }
    case "createTransferPreapproval":
      return {
        title: "Create transfer preapproval",
        summary: `Let transfers of ${instrumentsOf(command.instrumentIds)} from ${display(command.instrumentAdmin)} complete without asking you each time.`,
        buttonText: "Create preapproval",
        details: [
          { label: "Receiver", value: party(command.receiver) },
          {
            label: "Instrument admin",
            value: display(command.instrumentAdmin),
          },
          { label: "Instruments", value: instrumentsOf(command.instrumentIds) },
          { label: "Operator", value: display(command.operator) },
        ],
      };
    case "removeTransferPreapproval": {
      const preapproval = known?.transferPreapprovals?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      return {
        title: "Remove transfer preapproval",
        summary:
          "Stop accepting transfers automatically; later transfers arrive as offers.",
        buttonText: "Remove preapproval",
        details: [
          ...(preapproval
            ? [
                {
                  label: "Instrument admin",
                  value: display(preapproval.instrumentAdmin),
                },
                {
                  label: "Instruments",
                  value: instrumentsOf(preapproval.instrumentIds),
                },
              ]
            : []),
          { label: "Preapproval", value: display(command.contractId) },
        ],
      };
    }
  }
}

function prompt(
  title: string,
  summary: string,
  details: readonly CantonPrivyApprovalDetail[],
  buttonText: string,
): CantonPrivyApprovalPrompt {
  return {
    title,
    description: [
      summary,
      "",
      ...details.map(({ label, value }) => `${label}: ${value}`),
    ].join("\n"),
    buttonText,
    details: Object.freeze(details.map((detail) => Object.freeze(detail))),
  };
}

function amountOf(amount: string, instrumentId: CantonPrivyInstrumentId) {
  return `${display(amount, 40)} ${displayId(instrumentId.id, 60)}`;
}

function instrumentLines(
  instrumentId: CantonPrivyInstrumentId,
): CantonPrivyApprovalDetail[] {
  return [
    { label: "Instrument", value: displayId(instrumentId.id) },
    { label: "Instrument admin", value: display(instrumentId.admin) },
  ];
}

function instrumentsOf(ids: readonly string[]): string {
  return ids.length === 0
    ? "every instrument"
    : shorten(ids.map((id) => displayId(id)).join(", "), 5_300);
}

/** The longest unrecognised command shown in full; a larger one is refused rather than cut. */
const MAX_GENERIC_COMMAND_LENGTH = 16_384;
const HIDDEN_WARNING = "Contains hidden characters";
const MARKED_WARNING = "Contains marked whitespace";
/** A signed message is at most 8 KiB of UTF-8 (the provider's cap), so this bounds its characters too. */
const MAX_MESSAGE_DISPLAY_LENGTH = 8_192;

/**
 * A message shown losslessly: real line breaks are kept, and every tab, carriage return, other whitespace character
 * and hidden character is written as `\u{XXXX}`. A space is marked (`\u{20}`) when it leads or trails a line or sits in
 * a run of two or more, so " a", "a ", "a  b" and "a b" never read the same. A literal `\u{` is written `\u{5C}u{` so
 * typed text cannot imitate an escape. Nothing is trimmed, collapsed or cut.
 */
function markMessage(message: string): string {
  const code = (char: string) =>
    `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`;
  return escapeHidden(message.replace(/\\u\{/gu, "\\u{5C}u{"), true)
    .replace(/[^\S\n ]/gu, code)
    .split("\n")
    .map((line) =>
      line.replace(/^ +| +$| {2,}/gu, (run) => run.replace(/ /gu, "\\u{20}")),
    )
    .join("\n");
}

/** `value` with every hidden character written out as `\u{XXXX}` (line breaks and tabs in plain text are kept). */
function escapeHidden(value: string, keepWhitespace = false): string {
  return value.replace(INVISIBLE_CHARACTERS, (char) =>
    keepWhitespace && /[\n\r\t]/u.test(char)
      ? char
      : `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`,
  );
}

/** The token-wallet reader's longest identifier (`MAX_TEXT_LENGTH`). */
const DISPLAY_IDENTIFIER_LENGTH = 512;

/**
 * Text safe to show in an approval: control and bidirectional-override characters removed (they could make a dialog
 * show something other than what is signed), on one line, and at most `max` characters. The default holds a whole
 * identifier: the token-wallet reader accepts up to 512 characters, so a party, contract or instrument admin is never
 * cut in `details` (only the short summary fragments pass a smaller `max`).
 */
function display(value: string, max = DISPLAY_IDENTIFIER_LENGTH): string {
  const text = value
    .replace(
      /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/gu,
      " ",
    )
    .replace(/\s+/gu, " ")
    .trim();
  return shorten(text, max);
}

/**
 * An instrument identifier shown losslessly: as is when it holds no whitespace but single inner spaces, otherwise
 * quoted with every other space and whitespace character marked (`\u{20}` for a space), so two different ids never
 * read the same. The token-wallet reader already refuses such ids; this keeps the text honest for any other source.
 */
function displayId(value: string, max = DISPLAY_IDENTIFIER_LENGTH): string {
  if (!/[^\S ]|^ | $|  /u.test(value)) return display(value, max);
  const marked = escapeHidden(value).replace(
    /\s/gu,
    (char) => `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`,
  );
  return shorten(`"${marked}"`, max);
}

function shorten(value: string, max = 120): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}
