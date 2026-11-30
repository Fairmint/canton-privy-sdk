import { sha256 } from "@noble/hashes/sha2.js";
import { buildExternalPartyId } from "@fairmint/canton-protocol/party";
import {
  asInputError,
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "./internal/keys.js";
import {
  DEFAULT_PARTY_HINT,
  suggestPartyHint,
} from "./internal/party-hints.js";

import { normalizeIdentifier } from "./internal/identifier.js";
import { INVISIBLE_CHARACTERS } from "./internal/token-wallet.js";
import { payloadHexSchema } from "./internal/schemas.js";
import {
  CANTON_PRIVY_CIP103_MAX_REASON_LENGTH,
  readCip103Reason,
} from "./internal/reason.js";
import {
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyInstrumentId,
  type CantonPrivyTokenWalletCommand,
} from "./internal/token-wallet.js";

export { isCantonPrivyProvider } from "./internal/registry.js";
export { CANTON_PRIVY_CIP103_MAX_REASON_LENGTH };
export type { CantonPrivyCip103Provider } from "./internal/provider.js";

export type CantonSigningPurpose =
  "external-party-topology" | "interactive-submission";

/** A value of a prepared operation's `context`. */
type ContextValue = string | number | boolean | null;

export interface CantonPrivyApprovalPrompt {
  readonly title: string;
  readonly description: string;
  readonly buttonText: string;
  /** The description's facts as labelled lines, for the app's own dialog. */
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
  | "WALLET_KIND_UNSUPPORTED"
  | "QUORUM_APPROVALS_INSUFFICIENT";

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

/** Prepared-operation lifetime: the 5-minute default and the 24-hour ceiling (CIP-0107's end-user CC window). */
export {
  CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
  CANTON_PRIVY_MAX_PREPARED_TTL_MS,
} from "./internal/lifetime.js";

/**
 * The canonical DER base64 of a Privy `canton` wallet's Ed25519 public key, as Privy reports it (`public_key` from
 * `@privy-io/node`, `publicKey` on a linked account in `@privy-io/react-auth`): hex, with or without `0x`, either Privy's
 * 33 bytes (a `00` byte, then the 32-byte key) or the raw 32 bytes. Refuses anything else, and small-order or
 * non-canonical keys, as `INVALID_SIGNING_REQUEST`.
 */
export function privyCantonPublicKeyToBase64(publicKey: string): string {
  const invalid = () =>
    new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A Privy canton wallet public key must be hex: 00 and the 32-byte Ed25519 key, or the 32-byte key.",
    );
  if (typeof publicKey !== "string") throw invalid();
  const hex = publicKey.trim().replace(/^0x/iu, "");
  if (!/^(?:00)?[0-9a-f]{64}$/iu.test(hex)) throw invalid();
  const raw = hexToBytes(hex.length === 66 ? hex.slice(2) : hex);
  return canonicalCantonPublicKey(bytesToBase64(raw));
}

/**
 * A Privy `canton` wallet's Ed25519 key (canonical DER base64), checked against its address: Privy's `canton` address is
 * the key's Canton fingerprint (`1220` and a 32-byte SHA-256 digest, lowercase hex), so the address must equal the
 * key's fingerprint (`fingerprintEd25519PublicKey` in `@fairmint/canton-protocol/party`) exactly. A missing key is
 * `INVALID_SIGNING_REQUEST`; a key whose fingerprint is not the address is `WALLET_PUBLIC_KEY_MISMATCH`.
 */
export function privyCantonWalletPublicKeyBase64(wallet: {
  readonly address: string;
  readonly publicKey?: string | null | undefined;
}): string {
  if (!isRecord(wallet) || typeof wallet.address !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A Privy canton wallet address is required.",
    );
  }
  if (typeof wallet.publicKey !== "string" || wallet.publicKey === "") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Privy canton wallet's public key is required (publicKey on its linked account).",
    );
  }
  const publicKeyBase64 = privyCantonPublicKeyToBase64(wallet.publicKey);
  if (cantonPublicKeyFingerprint(publicKeyBase64) !== wallet.address) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The Privy canton wallet address is not its public key's Canton fingerprint.",
    );
  }
  return publicKeyBase64;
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// CIP-0103 (Canton dApp API): types and codes the browser provider and the server backend share.

/** This package's version, reported by the CIP-0103 provider's `status`. */
export const CANTON_PRIVY_SDK_VERSION = "0.1.0-rc.18";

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

/**
 * A CIP-0103 provider error (`ProviderRpcError`): what every rejected `request` and every backend error carries.
 *
 * `reason` is the app's own reason for a refusal, when the backend sent one in `data.reason` (for example the server's
 * `CantonPrivyPartyRefusedError` with a `reason`): a non-empty single-line string of at most
 * {@link CANTON_PRIVY_CIP103_MAX_REASON_LENGTH} characters, else left out. It is the app's value (a code or a
 * sentence), shown or mapped by the app; the SDK never writes one.
 */
export class CantonPrivyCip103Error extends Error {
  readonly code: number;
  declare readonly data?: Readonly<Record<string, unknown>>;
  declare readonly reason?: string;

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
      const reason = readCip103Reason(data["reason"]);
      if (reason !== undefined) {
        Object.defineProperty(this, "reason", {
          configurable: true,
          enumerable: true,
          value: reason,
        });
      }
    }
  }
}

/**
 * Whether `error` is the user declining a signature, a normal outcome rather than a failure: a
 * {@link CantonPrivyCip103Error} (or any error object) with code 4001 (the provider's decline: the app's `appConfirm`
 * resolving false, or the user cancelling Privy's MFA step), or a {@link CantonPrivyError} `USER_REJECTED` (onboarding's decline). A managed
 * policy denial (4001 with `data.backendCode: "MANAGED_POLICY_DENIED"`) is not the user, so it is false; so is any
 * other code, a string code `"4001"`, or a message that only reads like a decline.
 */
export function isCantonPrivyUserRejection(error: unknown): boolean {
  if (error instanceof CantonPrivyError) return error.code === "USER_REJECTED";
  if (typeof error !== "object" || error === null) return false;
  if (
    Reflect.get(error, "code") !== CANTON_PRIVY_CIP103_ERROR_CODES.userRejected
  ) {
    return false;
  }
  const data: unknown = Reflect.get(error, "data");
  return !(
    typeof data === "object" &&
    data !== null &&
    Reflect.get(data, "backendCode") === "MANAGED_POLICY_DENIED"
  );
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

/**
 * A contract disclosed with a submission (Ledger JSON API v2 `DisclosedContract`). `contractId` is required here (the
 * ledger makes it optional): it authenticates the blob, and the approval names each disclosed contract by it.
 */
export interface CantonPrivyCip103DisclosedContract {
  readonly templateId?: string;
  readonly contractId: string;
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
      /**
       * An organization (key-quorum) wallet's operation: the backend asks its `organization.authorizeActor` hook
       * (`propose`, and `execute` later), and `ttlMs` (for approval that waits on several people) may be longer than the
       * backend's own `ttlMs`, up to its `organization.maxTtlMs`. Refused by a backend without `organization`.
       */
      readonly organization?: { readonly ttlMs?: number };
    };
    /** Purpose `interactive-submission`, `requestId` = `commandId`, context `{ commandId, hashingSchemeVersion }`. */
    readonly result: CantonPrivyPreparedOperation;
  };
  readonly execute: {
    readonly params: CantonPrivySignedSubmission & {
      /**
       * Set (true) by the organization functions: the binding token must be an organization operation's (prepared with
       * `organization`), so the backend's `organization.authorizeActor` hook is asked for `execute`. Refused (-32602,
       * `submitted: false`) otherwise, before the replay claim.
       */
      readonly organization?: true;
    };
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
    readonly params: {
      readonly requestId: string;
      readonly partyHint: string;
      /**
       * An organization's party proposal (a key-quorum wallet's party, approved over time): the backend asks its
       * `organization.authorizeActor` hook (`propose`, kind `party`), and `ttlMs` may be up to its
       * `organization.maxPartyTtlMs` (7 days at most). Refused by a backend without `organization`.
       */
      readonly organization?: { readonly ttlMs?: number };
    };
    readonly result: CantonPrivyPreparedOperation;
  };
  /** Allocates the party once its topology multi-hash is signed. */
  readonly allocateParty: {
    readonly params: CantonPrivySignedSubmission & {
      /**
       * Set (true) by the organization party functions: the binding token must be an organization's party proposal, so
       * the backend asks `organization.authorizeActor` (`execute`, kind `party`) and claims the proposal in its replay
       * store, allocating it at most once. An organization's proposal sent without it is refused (-32602).
       */
      readonly organization?: true;
    };
    readonly result: CantonPrivyOperationReceipt;
  };
  /**
   * Looks up the exact party `partyHint::fingerprint` of the account's key on the participant, so onboarding can
   * recover an existing party without signing anything. The account is `{ partyId: partyHint::fingerprint,
   * publicKeyBase64 }`. A read: it creates nothing.
   */
  readonly findParty: {
    readonly params: { readonly partyHint: string };
    readonly result: { readonly partyId: string; readonly exists: boolean };
  };
  /**
   * Asks the backend whether the caller may approve, reject or close an organization operation it prepared: it checks the
   * binding token (this backend's, this account's, unexpired, an organization operation) and then its
   * `organization.authorizeActor` hook. Nothing is signed or submitted. Server only: the organization functions call it
   * in-process, and `createCantonPrivyServer` does not serve it. The result carries the operation as the binding token
   * authenticates it, so the caller acts only on that operation's payload, never on fields it was handed alongside.
   */
  readonly organizationAction: {
    readonly params: {
      /**
       * `close`: the operation's Privy intent ended unsigned, so the backend claims the operation in its replay store.
       * Before it claims an operation that has not expired by its clock, it asks `organization.authorizeActor` for
       * `close` (the backend cannot see Privy's end, only the caller's word); an expired operation closes without
       * asking. Answered only when that claim was the first; -32002 when the operation was already claimed.
       * `inspect`: returns the authenticated operation, expired or not (no hook asked, nothing decided), for a resume.
       */
      readonly action: "approve" | "reject" | "inspect" | "close";
      /** `party` for an organization's party proposal (a prepared topology); absent for a transaction. */
      readonly kind?: "party";
      readonly operationId: string;
      readonly requestId: string;
      readonly bindingToken: string;
      /** For `close` only: the hash Privy's intent was over, which must be the operation's payload. */
      readonly payloadHex?: string;
      /**
       * For `close` only: the unsigned intent's status. A `pending` or `processing` one closes the operation only once
       * the authenticated operation expired by the backend's clock.
       */
      readonly intentStatus?:
        | "pending"
        | "processing"
        | "rejected"
        | "expired"
        | "failed"
        | "dismissed";
    };
    readonly result: {
      readonly operationId: string;
      readonly action: "approve" | "reject" | "inspect" | "close";
      /** The prepared operation the binding token authenticates (its payload is what Privy's intent must sign). */
      readonly operation: CantonPrivyPreparedOperation;
      /**
       * For `approve`, `reject` and `inspect`: true when the replay store's read-only `isClaimed` reports the operation already
       * claimed (closed or submitted). Absent otherwise, including when the store cannot tell.
       */
      readonly claimed?: true;
    };
  };
  /**
   * Every party of the account's key that this participant knows: the parties whose namespace is the key's
   * fingerprint (parties of the key on other participants are not visible). The account is any party ID in that
   * namespace (the browser sends its first requested hint's party ID, `hints[0]::fingerprint`); only its key counts,
   * so `resolveAccount` must not require the app's own party record for it. `hints` (at most 8) are looked up exactly
   * as well when the participant's list does not show them, so a hint the app is about to suggest or recover is never
   * missed. A read: it creates and records nothing.
   */
  readonly listParties: {
    readonly params: { readonly hints?: readonly string[] };
    readonly result: CantonPrivyPartyList;
  };
}

/** One party of a key, as `listParties` found it. */
export interface CantonPrivyKnownParty {
  /** `partyHint::fingerprint`. */
  readonly partyId: string;
  readonly partyHint: string;
  /** Whether this participant hosts the party. Only a hosted party can be recovered and used here. */
  readonly hostedHere: boolean;
}

/** What `listParties` answers: the key's parties, sorted by hint. */
export interface CantonPrivyPartyList {
  readonly parties: readonly CantonPrivyKnownParty[];
  /**
   * True when the participant's whole party list was read. False when its pages or time ran out: `parties` then holds
   * what was read plus the exact lookups of the requested hints.
   */
  readonly complete: boolean;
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

/**
 * What onboarding a party returns, for either wallet kind. A party found on the ledger is `recovered`: nothing was
 * signed or submitted, so there is no receipt. Check `recovered` (or `outcome === "recovered"`) before reading
 * `receipt`.
 */
export type CantonPrivyPartyResult =
  | {
      readonly walletKind: CantonPrivyWalletKind;
      readonly partyId: string;
      /** The party's key, base64 DER. */
      readonly publicKeyBase64: string;
      /** `created` is reported at most once per party, as the backend observed it; a repeat is `already-existed`. */
      readonly outcome: "created" | "already-existed";
      readonly recovered: false;
      readonly receipt: CantonPrivyOperationReceipt;
    }
  | {
      readonly walletKind: CantonPrivyWalletKind;
      readonly partyId: string;
      /** The party's key, base64 DER. */
      readonly publicKeyBase64: string;
      readonly outcome: "recovered";
      readonly recovered: true;
    };

/**
 * What `listCantonPrivyParties` answers before onboarding: the key's parties on the participant (show them as "found"),
 * and a short hint for creating another one.
 */
export interface CantonPrivyPartyDiscovery extends CantonPrivyPartyList {
  /** A hint unique among `parties`: pass it (or the user's own) to `onboardCantonPrivyParty` to create another party. */
  readonly suggestedHint: string;
}

/** The hint `suggestCantonPrivyPartyHint` uses when the app gives no base name. */
export const CANTON_PRIVY_DEFAULT_PARTY_HINT: string = DEFAULT_PARTY_HINT;

/**
 * A short, readable party hint, unique among the key's parties: `base` reduced to lowercase letters, digits and dashes
 * (at most 24 characters), or `wallet`, then `-2`, `-3`, ... until it is not one of `taken` (the hints `listParties`
 * found). A party ID already carries the key's fingerprint, so the hint only has to be unique within that key's own
 * parties. The hint is public and permanent on the Canton ledger (every
 * counterparty, Scan and explorers see the party ID): pass an app label or a nickname the user picks as `base`, never a
 * name, email or other personal data.
 */
export function suggestCantonPrivyPartyHint(
  options: {
    readonly base?: string;
    readonly taken?: Iterable<string>;
  } = {},
): string {
  return suggestPartyHint({
    ...(typeof options.base === "string" ? { base: options.base } : {}),
    ...(options.taken !== undefined ? { taken: options.taken } : {}),
  });
}

/**
 * The party ID `partyHint::fingerprint` of a key. The hint is required (a party ID is not derivable from the key alone),
 * and is trimmed and checked exactly as onboarding does, so the ID is the one onboarding with the same hint allocates.
 */
export function deriveCantonPrivyPartyId(
  publicKeyBase64: string,
  partyHint: string,
): string {
  const hint = normalizeIdentifier(partyHint);
  if (hint === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint is invalid.",
    );
  }
  if (hint.includes("::")) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint must not contain the Canton party separator (::).",
    );
  }
  try {
    return buildExternalPartyId(
      hint,
      cantonPublicKeyFingerprint(publicKeyBase64),
    );
  } catch (error) {
    throw asInputError(error);
  }
}

/** One labelled line of an approval prompt, for an app's own dialog. */
export interface CantonPrivyApprovalDetail {
  readonly label: string;
  readonly value: string;
}

/**
 * What {@link describeCantonPrivySigningIntent} returns: the prompt, always with `details`, and the same lines as
 * `[label, value]` pairs for a dialog that renders rows. Every value is shown in full (never shortened): the app's
 * dialog is the only consent, so render each value whole. A label may repeat (a `Warning` line); the order is
 * fixed.
 */
export interface CantonPrivyIntentDescription extends CantonPrivyApprovalPrompt {
  readonly details: readonly CantonPrivyApprovalDetail[];
  readonly lines: readonly (readonly [label: string, value: string])[];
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
  /**
   * The party's Canton NFT Profile items (structurally node-sdk's `WalletState.nfts`): a transfer that spends a soulbound
   * one is never described as a transfer (it is shown raw; the registry refuses it).
   */
  readonly nfts?: readonly {
    readonly contractId: string;
    readonly nft: { readonly mode: string };
  }[];
  /**
   * The party's holdings (node-sdk's `WalletState.holdings`): a locked one describes the release of its expired lock
   * (`reclaimLockedTokens`) by its amount and expiry.
   */
  readonly holdings?: readonly {
    readonly contractId: string;
    readonly owner: string;
    readonly amount: string;
    readonly instrumentId: CantonPrivyInstrumentId;
    readonly locked: boolean;
    readonly lockExpiresAt?: string;
  }[];
}

export interface CantonPrivyKnownTransferOffer {
  readonly contractId: string;
  readonly sender: string;
  readonly receiver: string;
  readonly amount: string;
  readonly instrumentId: CantonPrivyInstrumentId;
  readonly memo?: string | null;
  /**
   * Set when the offer is for one Canton NFT Profile item (an amount of exactly 1), such as an equity certificate: the
   * approval then names the item ("Accept equity certificate ...") instead of an amount of an instrument. The app sets
   * it from what it knows of the registry; an offer with an unknown `kind` or `mode`, or another amount, is described as
   * an unknown offer.
   */
  readonly item?: CantonPrivyKnownItem;
}

/** What an offer's item is (see {@link CantonPrivyKnownTransferOffer.item}). */
export interface CantonPrivyKnownItem {
  /** `equity-certificate` reads "equity certificate"; `nft` reads "NFT". */
  readonly kind: "equity-certificate" | "nft";
  /** The item's `Nft` view mode. A soulbound item is never described as a transfer. */
  readonly mode: "soulbound" | "transferable";
}

export {
  CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH,
  cantonPrivyCreatePartyBlocker,
  cantonPrivyPartyChoices,
  preferredCantonPrivyParty,
  validateCantonPrivyPartyHint,
  type CantonPrivyPartyChoice,
  type CantonPrivyPartyHintError,
  type CantonPrivyPartyPolicy,
} from "./internal/party-choice.js";

export {
  CANTON_PRIVY_TOKEN_WALLET_ACTIONS,
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyInstrumentId,
  type CantonPrivyTokenWalletAction,
  type CantonPrivyTokenWalletCommand,
} from "./internal/token-wallet.js";

/**
 * A plain-language prompt for a signing intent, for the app's own approval dialog (`appConfirm`, the only consent: Privy
 * shows no approval UI for a `canton` wallet's raw-hash signature). Every token-wallet action `@fairmint/canton-node-sdk` builds is
 * described with what it moves and to whom: amounts, instruments (with their admin), the sender or receiver in full,
 * the memo or burn reference, a preapproval's admin and instruments. Pass `knownContracts` (node-sdk's
 * `wallet.loadState()`) to describe an accept, reject, withdraw, cancel or lock release by the contract it acts on.
 * Any other command shows its raw JSON, so an unrecognized command is never shown as something harmless.
 *
 * `details` has the same content as labelled lines, for an app's own dialog, and `lines` the same again as
 * `[label, value]` pairs.
 */
export function describeCantonPrivySigningIntent(
  intent: CantonPrivySigningIntent,
  options: { readonly knownContracts?: CantonPrivyKnownContracts } = {},
): CantonPrivyIntentDescription {
  // Every value shown, in the description and in `details`, goes through one lossless function: nothing is trimmed,
  // collapsed or cut, so two different signed commands or messages never read the same. A value too large to show in
  // full is refused instead. Anything marked adds a `Warning` line. `details` opens with an `Action` line (the title), so
  // an app's dialog built from `details` alone still tells accepting an offer from rejecting or withdrawing it.
  const marks: Marks = { hidden: false, escaped: false, marked: false };
  const show: Show = (value, options) => lossless(value, marks, options);
  if (intent.kind === "message") {
    // The wallet signs the message's UTF-8 bytes, and UTF-8 has no lone surrogate (it is encoded as U+FFFD), so such a
    // message would show code points it does not sign: it is refused.
    if (/\p{Cs}/u.test(intent.message)) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The message is not well-formed text (it has a lone surrogate), so it cannot be approved.",
      );
    }
    // The wallet signs the exact bytes, so a message too large to show in full is refused instead of cut.
    if (intent.message.length > MAX_MESSAGE_DISPLAY_LENGTH) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The message is too large to show in full, so it cannot be approved.",
      );
    }
    const party = show(intent.partyId);
    return prompt(
      "Sign a message",
      `Sign this message as ${party}. It is not a transaction.`,
      [
        { label: "Party", value: party },
        {
          label: "Message",
          value: lossless(intent.message, marks, {
            multiline: true,
            max: MAX_MESSAGE_DISPLAY_LENGTH,
          }),
        },
      ],
      "Sign message",
      marks,
    );
  }
  if (intent.kind === "party") {
    return prompt(
      "Create Canton party",
      "Create a Canton party controlled by this wallet's key.",
      [
        { label: "Party", value: show(intent.partyId) },
        { label: "Party hint", value: show(intent.partyHint) },
      ],
      "Create party",
      marks,
    );
  }
  const described = describeTokenWalletCommand(
    parseCantonPrivyTokenWalletCommand(intent.command),
    intent.partyId,
    options.knownContracts,
    show,
  );
  if (described) {
    return prompt(
      described.title,
      described.summary,
      [
        ...described.details,
        ...submissionLines(intent, show),
        { label: "Party", value: show(intent.partyId) },
        { label: "Expires", value: show(intent.prepared.expiresAt) },
      ],
      described.buttonText,
      marks,
    );
  }
  let raw: string;
  try {
    raw = JSON.stringify(intent.command) ?? "null";
  } catch {
    raw = "(unreadable command)";
  }
  // The whole command is shown (in the description and in `details`), with hidden characters and unusual whitespace
  // marked. A command too large to show in full is refused (`lossless` throws).
  const command = lossless(raw, marks, {
    max: MAX_GENERIC_COMMAND_LENGTH,
    tooLarge:
      "The command is too large to show in full, so it cannot be approved.",
  });
  return prompt(
    "Approve Canton transaction",
    marks.hidden
      ? "The wallet cannot describe this command, and it contains hidden characters (shown as \\u{...}). Review it before you approve."
      : "The wallet cannot describe this command. Review it before you approve.",
    [
      { label: "Party", value: show(intent.partyId) },
      { label: "Command", value: command },
      {
        label: "Disclosed contracts",
        value: String(intent.disclosedContracts.length),
      },
      ...submissionLines(intent, show),
      { label: "Expires", value: show(intent.prepared.expiresAt) },
    ],
    "Approve",
    marks,
  );
}

/**
 * The parts of a transaction intent besides its command that change what is signed: each disclosed contract (its
 * contract id, required, authenticates its blob), the synchronizer and the package preference, when the caller named them.
 */
function submissionLines(
  intent: Extract<CantonPrivySigningIntent, { readonly kind: "transaction" }>,
  show: Show,
): CantonPrivyApprovalDetail[] {
  // A blob is named by the contract id that authenticates it; a blob without one would read like any other blob.
  for (const { contractId } of intent.disclosedContracts as readonly {
    readonly contractId?: unknown;
  }[]) {
    if (typeof contractId !== "string" || contractId.length === 0) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "A disclosed contract has no contract id, so it cannot be approved.",
      );
    }
  }
  return [
    ...intent.disclosedContracts.map(
      ({ contractId, templateId, synchronizerId }, index) => ({
        label: `Disclosed contract ${String(index + 1)}`,
        value: show(JSON.stringify({ contractId, templateId, synchronizerId })),
      }),
    ),
    ...(intent.synchronizerId !== undefined
      ? [{ label: "Synchronizer", value: show(intent.synchronizerId) }]
      : []),
    ...(intent.packageIdSelectionPreference !== undefined &&
    intent.packageIdSelectionPreference.length > 0
      ? [
          {
            label: "Package preference",
            value: show(JSON.stringify(intent.packageIdSelectionPreference)),
          },
        ]
      : []),
  ];
}

/** The registry's choice context, shown in full when it is not empty (it is signed). */
function contextLines(
  show: Show,
  context: Readonly<Record<string, unknown>>,
): CantonPrivyApprovalDetail[] {
  if (Object.keys(context).length === 0) return [];
  const json = JSON.stringify(context) as string | undefined;
  return [
    {
      label: "Choice context",
      value: show(json ?? "null", {
        max: MAX_GENERIC_COMMAND_LENGTH,
        tooLarge:
          "The command is too large to show in full, so it cannot be approved.",
      }),
    },
  ];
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
  show: Show,
): DescribedCommand | null {
  if (!command) return null;
  const party = (value: string) => (value === partyId ? "you" : show(value));
  switch (command.action) {
    case "transfer": {
      // The factory checks the admin it is asked to expect; one that is not the instrument's is shown raw.
      if (command.expectedAdmin !== command.instrumentId.admin) return null;
      // A soulbound item is never described as something sent: a transfer spending one is shown raw.
      if (
        known?.nfts?.some(
          (item) =>
            item.nft.mode === "soulbound" &&
            command.inputHoldingCids.includes(item.contractId),
        )
      ) {
        return null;
      }
      // "Your own" only when the signer is both sender and receiver; tokens of another sender are named as theirs.
      const mine = command.sender === partyId;
      const self = mine && command.receiver === partyId;
      return {
        title: self
          ? "Move your own tokens"
          : mine
            ? "Send tokens"
            : "Send another party's tokens",
        summary: `Send ${amountOf(show, command.amount, command.instrumentId)}${mine ? "" : ` from ${party(command.sender)}`} to ${party(command.receiver)}.`,
        buttonText: "Send",
        details: [
          { label: "Amount", value: show(command.amount) },
          ...instrumentLines(show, command.instrumentId),
          { label: "From", value: party(command.sender) },
          { label: "To", value: party(command.receiver) },
          ...(command.memo !== undefined
            ? [{ label: "Memo", value: show(command.memo) }]
            : []),
          { label: "Requested at", value: show(command.requestedAt) },
          { label: "Offer expires", value: show(command.executeBefore) },
          { label: "Factory", value: show(command.factoryId) },
          {
            label: "Input holdings",
            value: show(command.inputHoldingCids.join(", ")),
          },
          ...contextLines(show, command.choiceContext),
        ],
      };
    }
    case "acceptTransferOffer":
    case "rejectTransferOffer":
    case "withdrawTransferOffer":
    case "acceptTransferOfferV2":
    case "rejectTransferOfferV2":
    case "withdrawTransferOfferV2": {
      // A V2 choice acting with anyone besides the signer is not the wallet's own answer: it is shown raw.
      if (
        "actors" in command &&
        (command.actors.length !== 1 || command.actors[0] !== partyId)
      ) {
        return null;
      }
      const verb =
        command.action === "acceptTransferOffer" ||
        command.action === "acceptTransferOfferV2"
          ? "Accept"
          : command.action === "rejectTransferOffer" ||
              command.action === "rejectTransferOfferV2"
            ? "Reject"
            : "Withdraw";
      // An offer is described only in the direction the action takes: the receiver accepts or rejects an incoming offer,
      // the sender withdraws an outgoing one. Any other match reads as an unknown offer.
      const withdraw = verb === "Withdraw";
      const match = (
        withdraw
          ? known?.transferOffers?.outgoing
          : known?.transferOffers?.incoming
      )?.find(
        (candidate) =>
          candidate.contractId === command.contractId &&
          (withdraw ? candidate.sender : candidate.receiver) === partyId,
      );
      // An offer the app marks as an item is described as one only when the mark reads and the amount is one item.
      const item = match?.item === undefined ? null : knownItem(match);
      const offer =
        match?.item !== undefined && item === null ? undefined : match;
      if (offer && item) {
        return describeItemOffer(show, party, verb, command, offer, item);
      }
      const what = offer
        ? amountOf(show, offer.amount, offer.instrumentId)
        : "a transfer offer";
      return {
        title: `${verb} transfer offer`,
        summary: withdraw
          ? offer
            ? `Withdraw your offer of ${what} to ${party(offer.receiver)}; the tokens come back to you.`
            : "Withdraw your transfer offer; the tokens come back to you."
          : `${verb} ${what}${offer ? ` from ${party(offer.sender)}` : ""}.`,
        buttonText: verb,
        details: offer
          ? [
              { label: "Amount", value: show(offer.amount) },
              ...instrumentLines(show, offer.instrumentId),
              { label: "From", value: party(offer.sender) },
              { label: "To", value: party(offer.receiver) },
              ...(offer.memo
                ? [{ label: "Memo", value: show(offer.memo) }]
                : []),
              { label: "Offer", value: show(command.contractId) },
              ...contextLines(show, command.choiceContext),
            ]
          : [
              { label: "Offer", value: show(command.contractId) },
              ...contextLines(show, command.choiceContext),
            ],
      };
    }
    case "acceptMintOffer":
    case "rejectMintOffer": {
      const accept = command.action === "acceptMintOffer";
      const offer = known?.mintOffers?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      const what = offer
        ? amountOf(show, offer.amount, offer.instrumentId)
        : "newly minted tokens";
      return {
        title: accept ? "Accept mint offer" : "Reject mint offer",
        summary: accept ? `Receive ${what}.` : `Decline ${what}.`,
        buttonText: accept ? "Accept" : "Reject",
        details: [
          ...(offer
            ? [
                { label: "Amount", value: show(offer.amount) },
                ...instrumentLines(show, offer.instrumentId),
                ...(offer.reference
                  ? [{ label: "Reference", value: show(offer.reference) }]
                  : []),
              ]
            : []),
          ...(command.action === "rejectMintOffer"
            ? [{ label: "Reason", value: show(command.reason) }]
            : []),
          { label: "Mint offer", value: show(command.contractId) },
          ...(command.action === "acceptMintOffer"
            ? contextLines(show, command.choiceContext)
            : []),
        ],
      };
    }
    case "requestBurn":
      if (command.expectedAdmin !== command.instrumentId.admin) return null;
      return {
        title: "Request a burn",
        summary: `Ask the registrar to burn ${amountOf(show, command.amount, command.instrumentId)}. The amount is locked until the registrar acts or you cancel.`,
        buttonText: "Request burn",
        details: [
          { label: "Amount", value: show(command.amount) },
          ...instrumentLines(show, command.instrumentId),
          { label: "Holder", value: party(command.holder) },
          { label: "Reference", value: show(command.reference) },
          { label: "Requested at", value: show(command.requestedAt) },
          { label: "Request expires", value: show(command.executeBefore) },
          { label: "Factory", value: show(command.factoryId) },
          { label: "Holdings", value: show(command.holdingCids.join(", ")) },
          ...contextLines(show, command.choiceContext),
        ],
      };
    case "cancelBurnRequest": {
      const request = known?.burnRequests?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      return {
        title: "Cancel burn request",
        summary: request
          ? `Cancel the burn of ${amountOf(show, request.amount, request.instrumentId)}; the amount is unlocked.`
          : "Cancel a burn request; its amount is unlocked.",
        buttonText: "Cancel burn",
        details: [
          ...(request
            ? [
                { label: "Amount", value: show(request.amount) },
                ...instrumentLines(show, request.instrumentId),
                { label: "Reference", value: show(request.reference) },
              ]
            : []),
          { label: "Burn request", value: show(command.contractId) },
        ],
      };
    }
    case "createTransferPreapproval":
      return {
        title: "Create transfer preapproval",
        summary: `Let transfers of ${instrumentCount(command.instrumentIds)} from ${show(command.instrumentAdmin)} complete without asking you each time.`,
        buttonText: "Create preapproval",
        details: [
          { label: "Receiver", value: party(command.receiver) },
          {
            label: "Instrument admin",
            value: show(command.instrumentAdmin),
          },
          ...instrumentScope(show, command.instrumentIds),
          { label: "Operator", value: show(command.operator) },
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
                  value: show(preapproval.instrumentAdmin),
                },
                ...instrumentScope(show, preapproval.instrumentIds),
              ]
            : []),
          { label: "Preapproval", value: show(command.contractId) },
          { label: "Actor", value: party(command.actor) },
        ],
      };
    }
    case "releaseExpiredLock": {
      // Only the signer's own locked holding is described by its amount; the ledger refuses anyone else's.
      const holding = known?.holdings?.find(
        (candidate) =>
          candidate.contractId === command.contractId &&
          candidate.owner === partyId &&
          candidate.locked === true,
      );
      return {
        title: "Unlock expired lock",
        summary: holding
          ? `Unlock ${amountOf(show, holding.amount, holding.instrumentId)}, your Canton Coin whose lock has expired; it becomes spendable again.`
          : "Unlock your Canton Coin whose lock has expired; it becomes spendable again.",
        buttonText: "Unlock",
        details: [
          ...(holding
            ? [
                { label: "Amount", value: show(holding.amount) },
                ...instrumentLines(show, holding.instrumentId),
                ...(holding.lockExpiresAt !== undefined
                  ? [
                      {
                        label: "Lock expired",
                        value: show(holding.lockExpiresAt),
                      },
                    ]
                  : []),
              ]
            : []),
          { label: "Locked holding", value: show(command.contractId) },
        ],
      };
    }
  }
}

/** The known offer's item, or null when its mark does not read or the offer is not of exactly one item. */
function knownItem(
  offer: CantonPrivyKnownTransferOffer,
): CantonPrivyKnownItem | null {
  const { item } = offer;
  if (
    typeof item !== "object" ||
    item === null ||
    (item.kind !== "equity-certificate" && item.kind !== "nft") ||
    (item.mode !== "soulbound" && item.mode !== "transferable") ||
    !/^1(?:\.0+)?$/u.test(offer.amount)
  ) {
    return null;
  }
  return item;
}

/**
 * An offer of one Canton NFT Profile item, named as the item ("Accept equity certificate "<id>" from <admin>"), never
 * as an amount. A soulbound item's prompt never speaks of a transfer: accepting or rejecting it takes or declines the
 * item, and withdrawing its offer only stops it being delivered.
 */
function describeItemOffer(
  show: Show,
  party: (value: string) => string,
  verb: "Accept" | "Reject" | "Withdraw",
  command: {
    readonly contractId: string;
    readonly choiceContext: Readonly<Record<string, unknown>>;
  },
  offer: CantonPrivyKnownTransferOffer,
  item: CantonPrivyKnownItem,
): DescribedCommand {
  const noun =
    item.kind === "equity-certificate" ? "equity certificate" : "NFT";
  const Noun =
    item.kind === "equity-certificate" ? "Equity certificate" : "NFT";
  const soulbound = item.mode === "soulbound";
  const named = `${noun} ${show(offer.instrumentId.id, { quote: true, ascii: true })}`;
  return {
    title: verb === "Withdraw" ? `Withdraw ${noun} offer` : `${verb} ${noun}`,
    summary:
      verb === "Withdraw"
        ? soulbound
          ? `Withdraw the offer of ${named} to ${party(offer.receiver)}; it is not delivered.`
          : `Withdraw your offer of ${named} to ${party(offer.receiver)}; it comes back to you.`
        : `${verb} ${named} from ${party(offer.sender)}.`,
    buttonText: verb,
    details: [
      {
        label: "Item",
        value: soulbound
          ? `${Noun}, soulbound (it cannot be transferred)`
          : `${Noun}, transferable`,
      },
      ...instrumentLines(show, offer.instrumentId),
      { label: "From", value: party(offer.sender) },
      { label: "To", value: party(offer.receiver) },
      ...(offer.memo ? [{ label: "Memo", value: show(offer.memo) }] : []),
      { label: "Offer", value: show(command.contractId) },
      ...contextLines(show, command.choiceContext),
    ],
  };
}

function prompt(
  title: string,
  summary: string,
  details: readonly CantonPrivyApprovalDetail[],
  buttonText: string,
  marks: Marks,
): CantonPrivyIntentDescription {
  const lines = [
    { label: "Action", value: title },
    ...(marks.hidden
      ? [{ label: "Warning", value: HIDDEN_WARNING }]
      : marks.escaped
        ? [{ label: "Warning", value: ESCAPED_WARNING }]
        : marks.marked
          ? [{ label: "Warning", value: MARKED_WARNING }]
          : []),
    ...details,
  ];
  return {
    title,
    // A multi-line value (a message) continues on indented lines. `lossless` marks every space that leads a line, so
    // no line of a value starts with one, and its text cannot pose as another `Label: value` line.
    description: [
      summary,
      "",
      ...lines.map(
        ({ label, value }) => `${label}: ${value.replace(/\n/gu, "\n  ")}`,
      ),
    ].join("\n"),
    buttonText,
    details: Object.freeze(lines.map((detail) => Object.freeze(detail))),
    lines: Object.freeze(
      lines.map(({ label, value }) => Object.freeze([label, value] as const)),
    ),
  };
}

function amountOf(
  show: Show,
  amount: string,
  instrumentId: CantonPrivyInstrumentId,
) {
  // The id may hold spaces, digits and any punctuation, so it is quoted (a quote in it escaped): "1" of "000 USDC" never
  // reads as 1000 USDC, and an id cannot continue the sentence ("USDC to you. Fee").
  return `${show(amount)} of instrument ${show(instrumentId.id, { quote: true, ascii: true })}`;
}

function instrumentLines(
  show: Show,
  instrumentId: CantonPrivyInstrumentId,
): CantonPrivyApprovalDetail[] {
  return [
    { label: "Instrument", value: show(instrumentId.id, { ascii: true }) },
    { label: "Instrument admin", value: show(instrumentId.admin) },
  ];
}

/** How many instruments a preapproval covers, in words no instrument id can imitate (ids are listed separately). */
function instrumentCount(ids: readonly string[]): string {
  return ids.length === 0
    ? "every instrument"
    : ids.length === 1
      ? "1 instrument (listed below)"
      : `${String(ids.length)} instruments (listed below)`;
}

/**
 * A preapproval's instruments, one line per id (`Instrument 1`, `Instrument 2`, ...), or a `Scope` line when it covers
 * every instrument of the admin: no list of ids, joined or not, reads like another list or like "every instrument".
 */
function instrumentScope(
  show: Show,
  ids: readonly string[],
): CantonPrivyApprovalDetail[] {
  return ids.length === 0
    ? [{ label: "Scope", value: "Every instrument of this admin" }]
    : ids.map((id, index) => ({
        label: `Instrument ${String(index + 1)}`,
        value: show(id, { ascii: true }),
      }));
}

/** The longest unrecognised command shown in full; a larger one is refused rather than cut. */
const MAX_GENERIC_COMMAND_LENGTH = 16_384;
const HIDDEN_WARNING = "Contains hidden characters";
const MARKED_WARNING = "Contains marked whitespace";
const ESCAPED_WARNING =
  "Contains right-to-left, look-alike or non-ASCII characters, or quotes (shown as \\u{...})";
/**
 * The writing systems one value may mix and still be shown as typed (UTS #39 "highly restrictive"): a single script, or
 * Latin with Han and Japanese kana, with Han and Bopomofo, or with Han and Hangul. Latin with Cyrillic (`USD` + Cyrillic
 * `С`) or Greek is not among them, so a homoglyph mixed into a Latin value is written as escapes.
 */
const SCRIPT_SETS: readonly RegExp[] = [
  ...[
    "Latin",
    "Greek",
    "Cyrillic",
    "Armenian",
    "Georgian",
    "Hebrew",
    "Arabic",
    "Syriac",
    "Thaana",
    "Nko",
    "Devanagari",
    "Bengali",
    "Gurmukhi",
    "Gujarati",
    "Oriya",
    "Tamil",
    "Telugu",
    "Kannada",
    "Malayalam",
    "Sinhala",
    "Thai",
    "Lao",
    "Tibetan",
    "Myanmar",
    "Khmer",
    "Mongolian",
    "Ethiopic",
    "Cherokee",
    "Han",
    "Hangul",
  ].map((script) => [script]),
  ["Latin", "Han", "Hiragana", "Katakana"],
  ["Latin", "Han", "Bopomofo"],
  ["Latin", "Han", "Hangul"],
].map(
  (scripts) =>
    new RegExp(
      `^[${scripts.map((script) => `\\p{Script_Extensions=${script}}`).join("")}]$`,
      "u",
    ),
);

/**
 * Letters of other writing systems that read as a Latin letter (the Latin prototypes of UTS #39 confusables): Cyrillic
 * `А В Е К М Н О Р С Т Х` and `а е о р с у х`, Greek capitals, Armenian `օ ս հ ո`, Cherokee capitals, and the like. Text
 * whose every letter is ASCII Latin or one of these reads as Latin text: Cyrillic `ТАХ` as `TAX`.
 */
const LATIN_CONFUSABLE_LETTERS = new RegExp(
  "[" +
    // Cyrillic.
    "\u0405\u0406\u0408\u0410\u0412\u0415\u041A\u041C\u041D\u041E\u0420\u0421\u0422\u0425" +
    "\u0430\u0435\u043E\u0440\u0441\u0443\u0445\u0455\u0456\u0458\u0474\u0475\u04AE\u04AF" +
    "\u04BA\u04BB\u04C0\u04CF\u0500\u0501\u051A\u051B\u051C\u051D" +
    // Greek.
    "\u037F\u0391\u0392\u0395\u0396\u0397\u0399\u039A\u039C\u039D\u039F\u03A1\u03A4\u03A5\u03A7" +
    "\u03B1\u03B3\u03B9\u03BD\u03BF\u03C1\u03C5\u03F2\u03F3\u03F9" +
    // Armenian.
    "\u054D\u0555\u0566\u0570\u0578\u057D\u0581\u0585" +
    // Cherokee.
    "\u13A0\u13A1\u13A2\u13AA\u13AB\u13AC\u13B3\u13B7\u13BB\u13C0\u13C3\u13D9\u13DA\u13DE\u13DF" +
    "\u13E2\u13E6\u13F4" +
    "]",
  "u",
);

/**
 * Whether `value` can read like other text: it changes under NFKC (fullwidth `ＵＳＤＣ`, ligatures, superscripts), its
 * letters and non-ASCII digits come from writing systems no entry of {@link SCRIPT_SETS} allows together, every letter
 * reads as a Latin letter though some are not (a whole-script look-alike: Cyrillic `ТАХ-2026` as `TAX-2026`), or it
 * holds a combining mark that no precomposed character absorbed: a generic (Script=Inherited) diacritic such as the
 * overlay in `x̶` or the slash in `o̸` (next to `ø`), or a mark repeated, which draws in the same place (`x̶̶`).
 */
function isLookAlike(value: string): boolean {
  // Whitespace other than a plain space (a no-break or em space) is already written as an escape and marked.
  const text = value.replace(/[^\S ]/gu, "");
  if (text.normalize("NFKC") !== text) return true;
  if (/(?=\p{M})\p{Script=Inherited}|(\p{M})\1/u.test(text)) return true;
  const letters = text.match(/\p{L}|(?![0-9])\p{Nd}/gu) ?? [];
  if (
    letters.some((char) => LATIN_CONFUSABLE_LETTERS.test(char)) &&
    letters.every(
      (char) => /^[A-Za-z]$/u.test(char) || LATIN_CONFUSABLE_LETTERS.test(char),
    )
  ) {
    return true;
  }
  return !SCRIPT_SETS.some((set) => letters.every((char) => set.test(char)));
}
/**
 * Strong right-to-left code points (Hebrew, Arabic, Syriac, Thaana, NKo, ... and their presentation forms and the
 * supplementary right-to-left blocks: the ranges Unicode's bidi class defaults to R or AL). The bidi algorithm reorders
 * them and the digits next to them, so `TOKEN-\u{639}1` and `TOKEN-1\u{639}` render alike; they are written as escapes.
 */
const RIGHT_TO_LEFT_CHARACTERS =
  /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFE\u{10800}-\u{10FFF}\u{1E800}-\u{1EFFF}]/gu;
/** A signed message is at most 8 KiB of UTF-8 (the provider's cap), so this bounds its characters too. */
const MAX_MESSAGE_DISPLAY_LENGTH = 8_192;
/**
 * The longest single value (party, contract, instrument, memo, reference, ...) shown in an approval. The token-wallet
 * reader accepts at most 512 characters; known contracts and intent fields come from elsewhere, so a larger value is
 * refused rather than cut.
 */
const MAX_FIELD_DISPLAY_LENGTH = 8_192;

/**
 * What `lossless` marked across one approval: hidden characters; right-to-left, look-alike or non-ASCII identifier
 * characters, or quotes; or whitespace.
 */
interface Marks {
  hidden: boolean;
  escaped: boolean;
  marked: boolean;
}

type Show = (value: string, options?: LosslessOptions) => string;

interface LosslessOptions {
  readonly multiline?: boolean;
  /** Wrap the value in `"`, writing a `"` inside it as `\u{22}`. */
  readonly quote?: boolean;
  /** An identifier (an instrument id): every non-ASCII character is written as an escape, look-alike or not. */
  readonly ascii?: boolean;
  readonly max?: number;
  readonly tooLarge?: string;
}

/**
 * `value` shown losslessly, the one path for every value in an approval. Every hidden character, every right-to-left
 * character, every whitespace character other than a plain space (and, in a multi-line value, a line break between two
 * non-empty lines, or of a single empty line between two non-empty lines) is written as `\u{XXXX}`; a space is marked
 * (`\u{20}`) when it leads or trails a line or sits in a run of two or more, so " a", "a ", "a  b" and "a b" never read
 * the same; a line break that leads or ends the value or borders a run of two or more empty lines is written `\u{A}`, so
 * "a" and "a\n", or "a\n\nb" and "a\n\n\nb", never read the same. A plain multi-line message (printable lines, single
 * line breaks and at most one blank line in a row, no leading, trailing or doubled spaces) is shown exactly as typed,
 * with no mark; every line break shown is one `\n` of the message. A literal `\u{` is written `\u{5C}u{`
 * so typed text cannot imitate an escape. Every non-ASCII character is written as an escape when the value mixes
 * writing systems or changes under NFKC ({@link isLookAlike}), and always in an `ascii` identifier. Nothing is trimmed, collapsed or cut: a value longer than `max` is refused.
 * `marks` records what was marked, for the `Warning` line.
 */
function lossless(
  value: string,
  marks: Marks,
  {
    multiline = false,
    quote = false,
    ascii = false,
    max = MAX_FIELD_DISPLAY_LENGTH,
    tooLarge = "A value is too large to show in full, so it cannot be approved.",
  }: LosslessOptions = {},
): string {
  if (value.length > max) {
    throw new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", tooLarge);
  }
  // Text not in NFC (a decomposed `É`, an angstrom sign) can render like other text: every non-ASCII character of it is
  // written as an escape.
  const decomposed = value.normalize("NFC") !== value;
  if (decomposed || escapeHidden(value, multiline) !== value) {
    marks.hidden = true;
  }
  const code = (char: string) =>
    `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`;
  let typed = value.replace(/\\u\{/gu, "\\u{5C}u{");
  if (quote && typed.includes('"')) {
    marks.escaped = true;
    typed = typed.replace(/"/gu, "\\u{22}");
  }
  // Text that can read like other text (mixed scripts, compatibility forms) and every non-ASCII identifier has each
  // non-ASCII character written as an escape: `USD` + Cyrillic `С` never reads as `USDC`.
  const lookAlike = ascii
    ? /[^\u0000-\u007F]/u.test(value)
    : isLookAlike(value);
  if (lookAlike) marks.escaped = true;
  const visible = escapeHidden(typed, multiline, decomposed || lookAlike);
  if (new RegExp(RIGHT_TO_LEFT_CHARACTERS.source, "u").test(visible)) {
    marks.escaped = true;
  }
  const lines = visible
    .replace(RIGHT_TO_LEFT_CHARACTERS, code)
    .replace(multiline ? /[^\S\n ]/gu : /[^\S ]/gu, code)
    .split("\n")
    .map((line) =>
      line.replace(/^ +| +$| {2,}/gu, (run) => run.replace(/ /gu, "\\u{20}")),
    );
  // A line break stays a line break between two non-empty lines, and so does each break of a single empty line between
  // two non-empty lines (a paragraph break, which a reader sees as one blank line). Any other break (one that leads or
  // ends the value, or borders a run of two or more empty lines) would not show or could not be counted, so it is
  // written as an escape. Every break shown as a line break is one `\n` in the message, so the text maps back to the
  // signed bytes exactly.
  const filled = (index: number) =>
    index >= 0 && index < lines.length && lines[index] !== "";
  const shown = lines.reduce((text, line, index) => {
    if (index === 0) return line;
    const visibleBreak =
      (line !== "" && lines[index - 1] !== "") ||
      (line === "" && filled(index - 1) && filled(index + 1)) ||
      (lines[index - 1] === "" && filled(index - 2) && line !== "");
    return `${text}${visibleBreak ? "\n" : "\\u{A}"}${line}`;
  }, "");
  if (shown !== value) marks.marked = true;
  return quote ? `"${shown}"` : shown;
}

/**
 * `value` with every hidden character (and, with `nonAscii`, every non-ASCII character) written out as `\u{XXXX}`
 * (line breaks and tabs kept when `keepWhitespace`).
 */
function escapeHidden(
  value: string,
  keepWhitespace = false,
  nonAscii = false,
): string {
  const pattern = nonAscii
    ? new RegExp(`[^\\u0000-\\u007F]|${INVISIBLE_CHARACTERS.source}`, "gu")
    : INVISIBLE_CHARACTERS;
  return value.replace(pattern, (char) =>
    keepWhitespace && /[\n\r\t]/u.test(char)
      ? char
      : `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`,
  );
}
