import { sha256 } from "@noble/hashes/sha2.js";

import { payloadHexSchema } from "./internal/schemas.js";

export type CantonSigningPurpose =
  "external-party-topology" | "interactive-submission";

/** A value of a prepared operation's `context`. */
type ContextValue = string | number | boolean | null;

export interface CantonPrivyApprovalPrompt {
  readonly title: string;
  readonly description: string;
  readonly buttonText: string;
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
export const CANTON_PRIVY_SDK_VERSION = "0.1.0-rc.4";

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

/** A plain-language default prompt for a signing intent. Apps usually write their own. */
export function describeCantonPrivySigningIntent(
  intent: CantonPrivySigningIntent,
): CantonPrivyApprovalPrompt {
  if (intent.kind === "message") {
    return {
      title: "Sign a message",
      description: `Sign this message as ${shorten(intent.partyId)}. It is not a transaction.\n\n${shorten(intent.message, 600)}`,
      buttonText: "Sign message",
    };
  }
  if (intent.kind === "party") {
    return {
      title: "Create Canton party",
      description: `Create the Canton party ${shorten(intent.partyId)} controlled by this wallet's key.`,
      buttonText: "Create party",
    };
  }
  const kinds = isRecord(intent.command) ? Object.keys(intent.command) : [];
  const kind = kinds.length === 1 ? kinds[0] : undefined;
  const rawBody: unknown =
    kind === undefined
      ? undefined
      : (intent.command as Record<string, unknown>)[kind];
  const body = isRecord(rawBody) ? rawBody : {};
  const action =
    typeof body["choice"] === "string"
      ? body["choice"]
      : kind === "CreateCommand"
        ? "Create"
        : (kind ?? "Command");
  const target =
    typeof body["templateId"] === "string" ? body["templateId"] : "a contract";
  return {
    title: "Approve Canton transaction",
    description: `Sign ${action} on ${shorten(target)} as ${shorten(intent.partyId)}.`,
    buttonText: "Approve",
  };
}

function shorten(value: string, max = 120): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}
