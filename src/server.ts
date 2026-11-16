import {
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  CantonPrivyCip103Error,
  CantonPrivyError,
  isCantonPrivyCip103ErrorCode,
  base64ToBytes,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  deriveCantonPrivyStableId,
  ed25519PublicKeyBase64ToSolanaAddress,
  ed25519PublicKeyBase64ToStellarAddress,
  hexToBytes,
  normalizeEd25519PublicKeyForCanton,
  parseCantonPrivyPreparedOperation,
  validateCantonSigningRequest,
  verifyCantonEd25519Signature,
  CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
  type CantonEd25519Signer,
  type CantonPrivyPreparedOperation,
  type CantonSigningContextValue,
  type CantonSigningPurpose,
  type CantonEd25519SigningRequest,
  type CantonPrivyErrorCode,
  type CantonPrivyErrorPhase,
  type CantonPrivySignedSubmission,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
  type CantonPrivyCip103DisclosedContract,
  type CantonPrivyCip103Wire,
} from "./index.js";
import {
  boundedText,
  cip103CommandParts,
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
  readPartyNamespace,
} from "./internal/cip103.js";

export interface PrivyLinkedSolanaWallet {
  readonly address: string;
  readonly chainType: "solana";
  readonly raw: unknown;
}

export function findPrivyIdentityLinkedSolanaKey(input: {
  readonly verifiedIdentity: unknown;
  readonly publicKeyBase64: string;
}): PrivyLinkedSolanaWallet | null {
  const expectedAddress = ed25519PublicKeyBase64ToSolanaAddress(
    input.publicKeyBase64,
  );
  for (const account of readLinkedAccounts(input.verifiedIdentity)) {
    if (!isRecord(account)) continue;
    const type = readString(account, "type")?.toLowerCase();
    const chainType = (
      readString(account, "chain_type") ?? readString(account, "chainType")
    )?.toLowerCase();
    const address = readString(account, "address");
    if (
      type === "wallet" &&
      chainType === "solana" &&
      address === expectedAddress
    ) {
      return { address, chainType: "solana", raw: account };
    }
  }
  return null;
}

export function assertPrivyIdentityLinkedSolanaKey(input: {
  readonly verifiedIdentity: unknown | null | undefined;
  readonly publicKeyBase64: string;
}): PrivyLinkedSolanaWallet {
  if (input.verifiedIdentity == null) {
    throw new CantonPrivyError(
      "PRIVY_IDENTITY_REQUIRED",
      "identity",
      "A verified Privy identity is required.",
    );
  }
  const linked = findPrivyIdentityLinkedSolanaKey({
    verifiedIdentity: input.verifiedIdentity,
    publicKeyBase64: input.publicKeyBase64,
  });
  if (!linked) {
    throw new CantonPrivyError(
      "PRIVY_LINKED_WALLET_REQUIRED",
      "identity",
      "The submitted Ed25519 key is not linked to the verified Privy identity.",
    );
  }
  return linked;
}

export type NonEmptyStrings = readonly [string, ...string[]];
export type PrivyManagedEd25519Chain = "solana" | "stellar";

export interface PrivyManagedAuthorizationKeyRef {
  readonly keyRef: string;
  readonly publicKeyDerBase64: string;
}

export interface PrivyManagedCantonWallet {
  readonly walletId: string;
  readonly externalId: string;
  readonly chainType: PrivyManagedEd25519Chain;
  readonly address: string;
  readonly publicKeyBase64: string;
  readonly ownerAuthorizationPublicKeyDerBase64: string;
  readonly policyIds: NonEmptyStrings;
}

export interface PrivyManagedWalletAdapter {
  readonly findWalletByExternalIds: (input: {
    readonly externalIds: NonEmptyStrings;
    readonly chainType: PrivyManagedEd25519Chain;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyManagedCantonWallet | null>;
  readonly createWallet: (input: {
    readonly externalId: string;
    readonly chainType: PrivyManagedEd25519Chain;
    readonly displayName: string;
    readonly ownerAuthorizationPublicKeyDerBase64: string;
    readonly policyIds: NonEmptyStrings;
    readonly idempotencyKey: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyManagedCantonWallet>;
  readonly rawSign: (input: {
    readonly walletId: string;
    readonly authorizationKeyRef: string;
    readonly payloadHex: string;
    readonly idempotencyKey: string;
    readonly expiresAt: string;
    readonly signal?: AbortSignal;
  }) => Promise<{ readonly signatureHex: string }>;
}

export type PrivyManagedPolicyDecision =
  | { readonly allow: true; readonly decisionId: string }
  | { readonly allow: false; readonly reason: string };

export interface PrivyManagedCantonPolicy {
  readonly id: string;
  readonly privyPolicyIds: NonEmptyStrings;
  readonly authorize: (
    request: CantonEd25519SigningRequest,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<PrivyManagedPolicyDecision>;
}

export interface PrivyServerCantonSigner extends CantonEd25519Signer {
  readonly controlMode: "server";
  readonly wallet: PrivyManagedCantonWallet;
  readonly policyId: string;
}

export async function ensurePrivyManagedCantonSigner(options: {
  readonly resourceKey: string;
  readonly chainType: PrivyManagedEd25519Chain;
  readonly displayName: string;
  /** A pre-resolved application authorization key, normally shared by one deployment stage. */
  readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
  readonly privy: PrivyManagedWalletAdapter;
  readonly policy: PrivyManagedCantonPolicy;
  readonly legacyExternalIds?: readonly string[];
  /** Must be explicitly true only for a new lifecycle; use false for any legacy or uncertain resource. */
  readonly allowCreate: boolean;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}): Promise<PrivyServerCantonSigner> {
  throwIfAborted(options.signal, "wallet");
  const resourceKey = validateRequiredString(
    options.resourceKey,
    "resourceKey",
  );
  const displayName = validateRequiredString(
    options.displayName,
    "displayName",
  );
  const policyId = validateRequiredString(options.policy.id, "policy.id");
  const policyIds = normalizeNonEmptyStrings(
    options.policy.privyPolicyIds,
    "policy.privyPolicyIds",
    { code: "MANAGED_POLICY_INVALID", phase: "policy" },
  );
  const authorizationKey = await validateAuthorizationKey(
    options.authorizationKey,
  );
  throwIfAborted(options.signal, "wallet");
  const now = options.now ?? Date.now;
  const externalId = deriveCantonPrivyStableId("canton_privy", [
    resourceKey,
    options.chainType,
  ]);
  const externalIds = normalizeNonEmptyStrings(
    [externalId, ...(options.legacyExternalIds ?? [])],
    "externalIds",
    { code: "INVALID_SIGNING_REQUEST", phase: "input" },
  );

  let wallet: PrivyManagedCantonWallet | null;
  try {
    const recovered = await options.privy.findWalletByExternalIds({
      externalIds,
      chainType: options.chainType,
      ...(options.signal ? { signal: options.signal } : {}),
    });
    throwIfAborted(options.signal, "wallet");
    wallet = recovered === null ? null : parseManagedWallet(recovered);
  } catch (cause) {
    throwIfAborted(options.signal, "wallet");
    throw wrapManagedError(
      cause,
      "PRIVY_UNAVAILABLE",
      "wallet",
      "The managed Privy wallet could not be recovered.",
      true,
    );
  }

  if (!wallet) {
    if (!options.allowCreate) {
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The existing managed Canton party requires wallet recovery before it can sign.",
      );
    }
    try {
      const created = await options.privy.createWallet({
        externalId,
        chainType: options.chainType,
        displayName,
        ownerAuthorizationPublicKeyDerBase64:
          authorizationKey.publicKeyDerBase64,
        policyIds,
        idempotencyKey: deriveCantonPrivyStableId("privy_wallet", [
          resourceKey,
          externalId,
        ]),
        ...(options.signal ? { signal: options.signal } : {}),
      });
      throwIfAborted(options.signal, "wallet");
      wallet = parseManagedWallet(created);
    } catch (cause) {
      throwIfAborted(options.signal, "wallet");
      throw wrapManagedError(
        cause,
        "PRIVY_UNAVAILABLE",
        "wallet",
        "The managed Privy wallet could not be created.",
        true,
      );
    }
  }

  assertManagedWallet(wallet, {
    chainType: options.chainType,
    externalIds,
    authorizationKey,
    policyIds,
  });

  return createManagedSigner({
    wallet,
    authorizationKey,
    privy: options.privy,
    policy: options.policy,
    policyId,
    now,
  });
}

function createManagedSigner(options: {
  readonly wallet: PrivyManagedCantonWallet;
  readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
  readonly privy: PrivyManagedWalletAdapter;
  readonly policy: PrivyManagedCantonPolicy;
  readonly policyId: string;
  readonly now: () => number;
}): PrivyServerCantonSigner {
  return {
    controlMode: "server",
    publicKeyBase64: normalizeEd25519PublicKeyForCanton(
      options.wallet.publicKeyBase64,
    ),
    wallet: options.wallet,
    policyId: options.policyId,
    async signCantonPayload(request, signOptions) {
      const checkpoint = (phase: "policy" | "raw-sign") => {
        throwIfAborted(signOptions?.signal, phase);
        return validateCantonSigningRequest(request, {
          publicKeyBase64: options.wallet.publicKeyBase64,
          maxTtlMs: 15 * 60_000,
          now: options.now,
        });
      };
      const parsed = checkpoint("policy");
      let decision: PrivyManagedPolicyDecision;
      try {
        throwIfAborted(signOptions?.signal, "policy");
        decision = await options.policy.authorize(
          parsed,
          signOptions?.signal ? { signal: signOptions.signal } : undefined,
        );
      } catch (cause) {
        throwIfAborted(signOptions?.signal, "policy");
        throw new CantonPrivyError(
          "MANAGED_POLICY_INVALID",
          "policy",
          "The managed Privy policy could not authorize this request.",
          { cause },
        );
      }
      if (!isPolicyDecision(decision)) {
        throw new CantonPrivyError(
          "MANAGED_POLICY_INVALID",
          "policy",
          "The managed Privy policy returned an invalid decision.",
        );
      }
      if (!decision.allow) {
        throw new CantonPrivyError(
          "MANAGED_POLICY_DENIED",
          "policy",
          "The managed Privy policy denied this request.",
        );
      }
      validateRequiredString(decision.decisionId, "policy decisionId");

      const currentRequest = checkpoint("raw-sign");

      let response: { readonly signatureHex: string };
      try {
        const rawResponse = await options.privy.rawSign({
          walletId: options.wallet.walletId,
          authorizationKeyRef: options.authorizationKey.keyRef,
          payloadHex: currentRequest.payloadHex,
          idempotencyKey: deriveCantonPrivyStableId("privy_raw_sign", [
            options.wallet.walletId,
            currentRequest.operationId,
            currentRequest.purpose,
            currentRequest.partyId,
            currentRequest.publicKeyFingerprint,
            currentRequest.synchronizerId,
            options.policyId,
            currentRequest.payloadHex,
          ]),
          expiresAt: currentRequest.expiresAt,
          ...(signOptions?.signal ? { signal: signOptions.signal } : {}),
        });
        response = parseRawSignResponse(rawResponse);
      } catch (cause) {
        throwIfAborted(signOptions?.signal, "raw-sign");
        throw wrapManagedError(
          cause,
          "PRIVY_UNAVAILABLE",
          "raw-sign",
          "Privy raw signing failed.",
          true,
        );
      }

      checkpoint("raw-sign");
      const signatureBase64 = signatureHexToBase64(response.signatureHex);
      if (
        !(await verifyCantonEd25519Signature({
          publicKeyBase64: options.wallet.publicKeyBase64,
          payloadHex: currentRequest.payloadHex,
          signatureBase64,
        }))
      ) {
        throw new CantonPrivyError(
          "PRIVY_SIGNATURE_INVALID",
          "verify",
          "Privy returned an invalid managed-wallet signature.",
        );
      }
      checkpoint("raw-sign");
      return { signatureBase64 };
    },
  };
}

function assertManagedWallet(
  wallet: PrivyManagedCantonWallet,
  expected: {
    readonly chainType: PrivyManagedEd25519Chain;
    readonly externalIds: NonEmptyStrings;
    readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
    readonly policyIds: NonEmptyStrings;
  },
): void {
  validateRequiredString(wallet.walletId, "wallet.walletId");
  validateRequiredString(wallet.externalId, "wallet.externalId");
  const address = validateRequiredString(wallet.address, "wallet.address");
  validateRequiredString(wallet.publicKeyBase64, "wallet.publicKeyBase64");
  // Force exact Ed25519 validation before a wallet can become reusable state.
  try {
    deriveCantonEd25519PublicKeyFingerprint(wallet.publicKeyBase64);
  } catch (cause) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The managed Privy wallet does not expose a valid Ed25519 public key.",
      { cause },
    );
  }
  if (wallet.chainType !== expected.chainType) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The managed Privy wallet has the wrong chain type.",
    );
  }
  const expectedAddress =
    wallet.chainType === "solana"
      ? ed25519PublicKeyBase64ToSolanaAddress(wallet.publicKeyBase64)
      : ed25519PublicKeyBase64ToStellarAddress(wallet.publicKeyBase64);
  if (address !== expectedAddress) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The managed Privy wallet address does not match its Ed25519 public key.",
    );
  }
  if (!expected.externalIds.includes(wallet.externalId)) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The managed Privy wallet has an unexpected external ID.",
    );
  }
  if (
    normalizeBase64(wallet.ownerAuthorizationPublicKeyDerBase64) !==
    normalizeBase64(expected.authorizationKey.publicKeyDerBase64)
  ) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The managed Privy wallet has an unexpected owner.",
    );
  }
  if (!sameStrings(wallet.policyIds, expected.policyIds)) {
    throw new CantonPrivyError(
      "WALLET_POLICY_MISMATCH",
      "wallet",
      "The managed Privy wallet has an unexpected policy set.",
    );
  }
}

async function validateAuthorizationKey(
  value: PrivyManagedAuthorizationKeyRef,
): Promise<PrivyManagedAuthorizationKeyRef> {
  const keyRef = validateRequiredString(value.keyRef, "authorization keyRef");
  const publicKeyDerBase64 = validateRequiredString(
    value.publicKeyDerBase64,
    "authorization publicKeyDerBase64",
  );
  const der = base64ToBytes(publicKeyDerBase64);
  const p256SpkiPrefix = base64ToBytes("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE");
  if (
    der.length !== 91 ||
    !p256SpkiPrefix.every((byte, index) => der[index] === byte)
  ) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a P-256 SPKI public key.",
    );
  }
  try {
    await globalThis.crypto.subtle.importKey(
      "spki",
      Uint8Array.from(der).buffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch (cause) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a valid P-256 SPKI public key.",
      { cause },
    );
  }
  return { keyRef, publicKeyDerBase64: bytesToBase64(der) };
}

function signatureHexToBase64(value: string): string {
  const normalized = value.trim().replace(/^0x/iu, "");
  if (!/^[0-9a-f]{128}$/iu.test(normalized)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "verify",
      "Privy raw signing must return a 64-byte hexadecimal signature.",
    );
  }
  const bytes = Uint8Array.from({ length: 64 }, (_, index) =>
    Number.parseInt(normalized.slice(index * 2, index * 2 + 2), 16),
  );
  return bytesToBase64(bytes);
}

function readLinkedAccounts(identity: unknown): readonly unknown[] {
  if (!isRecord(identity)) return [];
  return parseAccountCollection(
    identity.linked_accounts ?? identity.linkedAccounts ?? [],
  );
}

function parseAccountCollection(value: unknown): readonly unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function normalizeNonEmptyStrings(
  values: unknown,
  label: string,
  error: {
    readonly code: CantonPrivyErrorCode;
    readonly phase: CantonPrivyErrorPhase;
  },
): NonEmptyStrings {
  if (
    !Array.isArray(values) ||
    values.some((value) => typeof value !== "string")
  ) {
    throw new CantonPrivyError(
      error.code,
      error.phase,
      `${label} must contain only strings.`,
    );
  }
  const normalized = Array.from(
    new Set(values.map((value) => value.trim()).filter(Boolean)),
  );
  if (normalized.length === 0) {
    throw new CantonPrivyError(
      error.code,
      error.phase,
      `${label} must contain at least one value.`,
    );
  }
  return normalized as [string, ...string[]];
}

function normalizeBase64(value: string): string {
  return value.trim().replace(/\s/gu, "").replace(/=+$/u, "");
}

function sameStrings(
  left: readonly string[],
  right: readonly string[],
): boolean {
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function isPolicyDecision(value: unknown): value is PrivyManagedPolicyDecision {
  if (!isRecord(value) || typeof value.allow !== "boolean") return false;
  if (value.allow) return typeof value.decisionId === "string";
  return typeof value.reason === "string";
}

function validateRequiredString(value: unknown, label: string): string {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized || normalized.length > 512 || /[\r\n]/u.test(normalized)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} is invalid.`,
    );
  }
  return normalized;
}

function parseManagedWallet(value: unknown): PrivyManagedCantonWallet {
  if (!isRecord(value)) throw invalidManagedWalletResponse();
  const walletId = readManagedWalletString(value, "walletId");
  const externalId = readManagedWalletString(value, "externalId");
  const address = readManagedWalletString(value, "address");
  const publicKeyBase64 = readManagedWalletString(value, "publicKeyBase64");
  const ownerAuthorizationPublicKeyDerBase64 = readManagedWalletString(
    value,
    "ownerAuthorizationPublicKeyDerBase64",
  );
  const chainType = value.chainType;
  if (chainType !== "solana" && chainType !== "stellar") {
    throw invalidManagedWalletResponse();
  }
  const policyIds = normalizeNonEmptyStrings(
    value.policyIds,
    "wallet.policyIds",
    { code: "PRIVY_INVALID_RESPONSE", phase: "wallet" },
  );
  return {
    walletId,
    externalId,
    chainType,
    address,
    publicKeyBase64,
    ownerAuthorizationPublicKeyDerBase64,
    policyIds,
  };
}

function readManagedWalletString(
  wallet: Record<string, unknown>,
  key: string,
): string {
  const value = wallet[key];
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > 512 ||
    /[\r\n]/u.test(value)
  ) {
    throw invalidManagedWalletResponse();
  }
  return value.trim();
}

function invalidManagedWalletResponse(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned invalid managed-wallet metadata.",
  );
}

function parseRawSignResponse(value: unknown): {
  readonly signatureHex: string;
} {
  if (!isRecord(value) || typeof value.signatureHex !== "string") {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "verify",
      "Privy raw signing returned an invalid response.",
    );
  }
  return { signatureHex: value.signatureHex };
}

function throwIfAborted(
  signal: AbortSignal | undefined,
  phase: "wallet" | "policy" | "raw-sign",
): void {
  if (signal?.aborted) {
    throw new CantonPrivyError(
      "SIGNING_ABORTED",
      phase,
      "The Privy operation was cancelled.",
    );
  }
}

function wrapManagedError(
  error: unknown,
  code: CantonPrivyErrorCode,
  phase: "wallet" | "raw-sign",
  message: string,
  retryable: boolean,
): CantonPrivyError {
  if (error instanceof CantonPrivyError) return error;
  return new CantonPrivyError(code, phase, message, {
    retryable,
    cause: error,
  });
}

function readString(
  record: Record<string, unknown>,
  key: string,
): string | null {
  const value = record[key];
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

// ---------------------------------------------------------------------------
// Prepared-operation binding: issue, verify, and reject replays.

/** JSON the issuer can carry, signed, inside a binding token. */
export type CantonPrivyJsonValue =
  | string
  | number
  | boolean
  | null
  | readonly CantonPrivyJsonValue[]
  | { readonly [key: string]: CantonPrivyJsonValue };

/**
 * Records operations that were already submitted. `claim` must atomically return true the first time an operation ID
 * is claimed and false every time after that.
 *
 * A claim must not lapse when the submitted token expires. The signature covers only the payload, and `issue` gives the
 * same payload (for the same audience, purpose and party) the same operation ID whatever its request ID, so a token
 * issued later for that payload would accept the old signature again. Keep claims permanently, or at least as long as the payload could still be accepted by the ledger.
 * Use a shared store (a database row with a unique key, Redis `SET NX` without expiry) when the backend runs on more
 * than one instance.
 */
export interface CantonPrivyReplayStore {
  readonly claim: (input: { readonly operationId: string }) => Promise<boolean>;
}

/**
 * A replay store for one process. It keeps every claim for the life of the process. It does not protect a backend
 * that runs on several instances (serverless functions, several containers) or across restarts; pair it with a
 * ledger-side guard such as a command ID derived from the operation ID.
 */
export function createInMemoryCantonPrivyReplayStore(): CantonPrivyReplayStore {
  const claimed = new Set<string>();
  return {
    async claim({ operationId }) {
      if (claimed.has(operationId)) return false;
      claimed.add(operationId);
      return true;
    },
  };
}

export interface IssueCantonPrivyOperationInput<
  TState extends CantonPrivyJsonValue | undefined = undefined,
> {
  /** The client's idempotency key for this request. */
  readonly requestId: string;
  readonly purpose: CantonSigningPurpose;
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly synchronizerId: string;
  /** The exact bytes the key must sign: the topology multi-hash or the prepared transaction hash. */
  readonly payloadHex: string;
  /** Shown to the signer (for example to build the approval prompt). Signed with the operation. */
  readonly context?: Readonly<Record<string, CantonSigningContextValue>>;
  /**
   * What the backend needs to finish the operation once it is signed (for example the prepared transaction or the
   * topology transactions). It is signed but not encrypted: the browser can read it, so never put secrets in it.
   */
  readonly state?: TState;
}

export type { CantonPrivySignedSubmission } from "./index.js";

export interface VerifiedCantonPrivySubmission<
  TState extends CantonPrivyJsonValue | undefined = undefined,
> {
  /** The operation as the issuer prepared it. */
  readonly operation: CantonPrivyPreparedOperation;
  readonly state: TState;
  /** Verified against `operation.payloadHex` and the party's key. */
  readonly signatureBase64: string;
}

export interface CantonPrivyOperationIssuer {
  readonly audience: string;
  /** Wraps a prepared Canton payload, and the backend's state, in a signed binding token. */
  readonly issue: <TState extends CantonPrivyJsonValue | undefined = undefined>(
    input: IssueCantonPrivyOperationInput<TState>,
  ) => Promise<CantonPrivyPreparedOperation>;
  /**
   * Checks that the binding token is this issuer's, unexpired and unaltered, that the submission names the same
   * operation and key, that the signature covers the exact payload issued, and that the operation is the `expected`
   * one. Only then claims the operation in the replay store, so each operation is accepted once and a submission
   * refused for any of these reasons leaves it unclaimed. An operation already claimed, or a claim the replay store
   * failed to answer, is `STATE_CONFLICT`: it may already have been accepted, so never treat it as unsubmitted.
   */
  readonly verifySubmission: <
    TState extends CantonPrivyJsonValue | undefined = undefined,
  >(
    submission: CantonPrivySignedSubmission,
    expected?: CantonPrivyExpectedOperation,
  ) => Promise<VerifiedCantonPrivySubmission<TState>>;
}

/**
 * What the verifier expects of an operation before claiming it, usually the authenticated caller's party and key. A
 * mismatch is `SIGNER_PARTY_MISMATCH` (or `INVALID_SIGNING_REQUEST` for the purpose), and the operation stays unclaimed.
 */
export interface CantonPrivyExpectedOperation {
  readonly purpose?: CantonSigningPurpose;
  readonly partyId?: string;
  readonly publicKeyBase64?: string;
}

const BINDING_TOKEN_PREFIX = "cpb1";
const MIN_SECRET_BYTES = 32;

/**
 * Creates the server half of the canton-privy protocol for one audience. The binding token is stateless: an HMAC-SHA256
 * over the operation and the backend's state, so any instance holding `secret` can verify a submission.
 */
export async function createCantonPrivyOperationIssuer(options: {
  readonly audience: string;
  /** At least 32 bytes of secret key material, shared by every instance that verifies submissions. */
  readonly secret: string | Uint8Array;
  readonly replayStore: CantonPrivyReplayStore;
  /** How long a prepared operation stays signable. Defaults to 5 minutes; at most 15 minutes. */
  readonly ttlMs?: number;
  readonly now?: () => number;
}): Promise<CantonPrivyOperationIssuer> {
  const audience = validateRequiredString(options.audience, "audience");
  const secret =
    typeof options.secret === "string"
      ? new TextEncoder().encode(options.secret)
      : Uint8Array.from(options.secret);
  if (secret.length < MIN_SECRET_BYTES) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `The binding secret must hold at least ${String(MIN_SECRET_BYTES)} bytes.`,
    );
  }
  const ttlMs = options.ttlMs ?? 5 * 60_000;
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000 || ttlMs > 15 * 60_000) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The prepared operation lifetime must be between 1 second and 15 minutes.",
    );
  }
  const now = options.now ?? Date.now;
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    secret.buffer as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );

  return {
    audience,
    async issue(input) {
      const requestId = validateRequiredString(input.requestId, "requestId");
      const publicKeyBase64 = normalizeEd25519PublicKeyForCanton(
        input.publicKeyBase64,
      );
      // Normalized as the request validation below does, so every spelling of one operation hashes to one ID.
      const partyId = validateRequiredString(input.partyId, "partyId");
      const payloadHex = input.payloadHex.trim().toLowerCase();
      const issuedAtMs = now();
      // Independent of the request ID: the signature covers only the payload, so one payload must be one operation
      // (one replay claim) however many requests name it. The request ID stays bound in the token.
      const operationId = deriveCantonPrivyStableId("op", [
        audience,
        input.purpose,
        partyId,
        payloadHex,
      ]);
      const request = validateCantonSigningRequest(
        {
          operationId,
          purpose: input.purpose,
          partyId,
          publicKeyBase64,
          publicKeyFingerprint:
            deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
          synchronizerId: input.synchronizerId,
          payloadHex,
          payloadBase64: bytesToBase64(hexToBytes(payloadHex)),
          issuedAt: new Date(issuedAtMs).toISOString(),
          expiresAt: new Date(issuedAtMs + ttlMs).toISOString(),
          ...(input.context ? { context: input.context } : {}),
        },
        { publicKeyBase64, maxTtlMs: ttlMs, now: () => issuedAtMs },
      );
      const unsigned = {
        protocol: "canton-privy" as const,
        version: 1 as const,
        audience,
        requestId,
        ...request,
      };
      const body = bytesToBase64Url(
        new TextEncoder().encode(
          JSON.stringify({
            operation: unsigned,
            ...(input.state === undefined ? {} : { state: input.state }),
          }),
        ),
      );
      const signed = `${BINDING_TOKEN_PREFIX}.${body}`;
      const mac = new Uint8Array(
        await globalThis.crypto.subtle.sign(
          "HMAC",
          key,
          new TextEncoder().encode(signed),
        ),
      );
      const bindingToken = `${signed}.${bytesToBase64Url(mac)}`;
      if (bindingToken.length > CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "The prepared operation state is too large for a binding token.",
        );
      }
      return parseCantonPrivyPreparedOperation({ ...unsigned, bindingToken });
    },

    async verifySubmission<TState extends CantonPrivyJsonValue | undefined>(
      submission: CantonPrivySignedSubmission,
      expected?: CantonPrivyExpectedOperation,
    ): Promise<VerifiedCantonPrivySubmission<TState>> {
      const invalid = (message: string) =>
        new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
      const token =
        typeof submission.bindingToken === "string"
          ? submission.bindingToken.trim()
          : "";
      const parts = token.split(".");
      if (
        token.length > CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH ||
        parts.length !== 3 ||
        parts[0] !== BINDING_TOKEN_PREFIX
      ) {
        throw invalid("The binding token is malformed.");
      }
      const [, body = "", macPart = ""] = parts;
      let mac: Uint8Array;
      try {
        mac = base64ToBytes(macPart);
      } catch {
        throw invalid("The binding token is malformed.");
      }
      const authentic = await globalThis.crypto.subtle.verify(
        "HMAC",
        key,
        Uint8Array.from(mac).buffer,
        new TextEncoder().encode(`${BINDING_TOKEN_PREFIX}.${body}`),
      );
      if (!authentic) {
        throw invalid("The binding token was not issued by this backend.");
      }
      let decoded: { operation?: unknown; state?: unknown };
      try {
        decoded = JSON.parse(
          new TextDecoder().decode(base64ToBytes(body)),
        ) as typeof decoded;
      } catch {
        throw invalid("The binding token is malformed.");
      }
      const operation = parseCantonPrivyPreparedOperation({
        ...(isRecord(decoded.operation) ? decoded.operation : {}),
        bindingToken: token,
      });
      if (operation.audience !== audience) {
        throw invalid("The binding token belongs to another audience.");
      }
      if (
        submission.operationId !== operation.operationId ||
        submission.requestId !== operation.requestId
      ) {
        throw invalid("The submission does not match the prepared operation.");
      }
      let submittedKey: string;
      try {
        submittedKey = normalizeEd25519PublicKeyForCanton(
          submission.publicKeyBase64,
        );
      } catch {
        throw invalid("The submitted public key is invalid.");
      }
      // Rechecks expiry and that the party, key and fingerprint agree.
      const {
        protocol: _protocol,
        version: _version,
        audience: _audience,
        requestId: _requestId,
        bindingToken: _bindingToken,
        ...signingRequest
      } = operation;
      // Rechecked after each await below: verification and the replay store are asynchronous, and nothing
      // expired may be returned as verified.
      const assertCurrent = () =>
        validateCantonSigningRequest(signingRequest, {
          publicKeyBase64: submittedKey,
          maxTtlMs: 15 * 60_000,
          now,
        });
      assertCurrent();
      const signatureBase64 =
        typeof submission.signatureBase64 === "string"
          ? submission.signatureBase64.trim()
          : "";
      if (
        !(await verifyCantonEd25519Signature({
          publicKeyBase64: operation.publicKeyBase64,
          payloadHex: operation.payloadHex,
          signatureBase64,
        }))
      ) {
        throw new CantonPrivyError(
          "PRIVY_SIGNATURE_INVALID",
          "verify",
          "The signature does not cover the prepared operation.",
          { safeContext: { operationId: operation.operationId } },
        );
      }
      assertCurrent();
      // Checked before the claim, so a submission for someone else's operation cannot use it up.
      if (
        expected?.purpose !== undefined &&
        operation.purpose !== expected.purpose
      ) {
        throw invalid("The prepared operation has another purpose.");
      }
      if (
        (expected?.partyId !== undefined &&
          operation.partyId !== expected.partyId) ||
        (expected?.publicKeyBase64 !== undefined &&
          !sameKey(expected.publicKeyBase64, operation.publicKeyBase64))
      ) {
        throw new CantonPrivyError(
          "SIGNER_PARTY_MISMATCH",
          "input",
          "The prepared operation belongs to another party or key.",
          { safeContext: { operationId: operation.operationId } },
        );
      }
      let first: boolean;
      try {
        first = await options.replayStore.claim({
          operationId: operation.operationId,
        });
      } catch (error) {
        // The claim may have been recorded before the store failed, so this may be a retry of an operation that was
        // already accepted: reported as a conflict, never as a submission that can be retried.
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "The replay store could not claim the prepared operation; it may already have been submitted.",
          { cause: error, safeContext: { operationId: operation.operationId } },
        );
      }
      if (!first) {
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "This prepared operation was already submitted.",
          { safeContext: { operationId: operation.operationId } },
        );
      }
      // Claimed but expired meanwhile: the operation stays consumed and the client prepares a new one.
      assertCurrent();
      return {
        operation,
        state: decoded.state as TState,
        signatureBase64: bytesToBase64(base64ToBytes(signatureBase64)),
      };
    },
  };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");
}

// ---------------------------------------------------------------------------
// CIP-0103 backend: what the browser provider's `prepare`, `execute` and `ledgerApi` calls reach.

export type CantonPrivyCip103HashingScheme =
  "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3";

/** The only ledger reads the backend forwards. The adapter receives these constants, never the browser's string. */
export type CantonPrivyCip103Read =
  | {
      readonly requestMethod: "get";
      readonly resource: "/v2/state/ledger-end";
    }
  | {
      readonly requestMethod: "post";
      readonly resource:
        "/v2/state/active-contracts-page" | "/v2/state/active-contracts";
      /** Rebuilt and validated: filtered to the caller's party only. */
      readonly body: Readonly<Record<string, unknown>>;
    };

/**
 * The participant the app hosts its users' external parties on, structurally (typically over
 * `@fairmint/canton-node-sdk`'s Ledger JSON API client; see the README).
 */
export interface CantonPrivyCip103Ledger {
  /** Prepare an interactive submission acting as `partyId` only (actAs = [partyId], readAs = []). */
  prepareSubmission(input: {
    readonly partyId: string;
    readonly commandId: string;
    readonly command: CantonPrivyCip103Command;
    readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
    readonly synchronizerId: string;
    readonly packageIdSelectionPreference?: readonly string[];
  }): Promise<{
    readonly preparedTransaction: string;
    readonly preparedTransactionHashHex: string;
    readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
  }>;
  /**
   * Execute the signed submission and wait for its completion. Use the same participant user as `prepareSubmission`,
   * so command deduplication applies. Throw `{ code: -32003, message }` when the ledger rejected the transaction.
   */
  executeSubmissionAndWait(input: {
    readonly partyId: string;
    readonly publicKeyFingerprint: string;
    readonly signatureBase64: string;
    readonly preparedTransaction: string;
    readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
    readonly submissionId: string;
  }): Promise<{ readonly updateId: string; readonly completionOffset: number }>;
  /**
   * Only ever receives one of the three constant reads. On failure throw the HTTP error with its `status` (429 becomes
   * -32005; 404, 405 and 501 become 4200, so the provider's caller falls back to the unpaged read) or `{ code }` with a
   * CIP-0103 code. The unpaged `/v2/state/active-contracts` read always names `activeAtOffset` and is bounded by the
   * participant's `http-list-max-elements-limit`; do not raise that limit for the participant user this relays to.
   */
  read(input: CantonPrivyCip103Read): Promise<unknown>;
}

export interface CantonPrivyCip103Response {
  readonly status: number;
  readonly body:
    | { readonly result: unknown }
    | {
        readonly error: {
          readonly code: number;
          readonly message: string;
          readonly data?: unknown;
        };
      };
}

export interface CantonPrivyCip103Backend<TAuth> {
  /** Handle one POSTed JSON body for the authenticated caller `auth`; send back `status` and `body` as JSON. */
  readonly handle: (
    body: unknown,
    auth: TAuth,
  ) => Promise<CantonPrivyCip103Response>;
}

/** A command a {@link allowCantonPrivyCip103Choices} rule allows. */
export interface CantonPrivyCip103CommandRule {
  /** The package-name reference (`#pkg:Module:Entity`): the template, or for an interface choice the interface. */
  readonly templateId: `#${string}:${string}:${string}`;
  /** The choice an `ExerciseCommand` (or the `kind` below) exercises. */
  readonly choice?: string;
  /** Allows a `CreateCommand` of the template. */
  readonly create?: true;
  /** Allows this command kind instead of `ExerciseCommand`; both are refused unless a rule names them. */
  readonly kind?: "CreateAndExerciseCommand" | "ExerciseByKeyCommand";
}

/** Ready rules for `@fairmint/canton-node-sdk`'s token-wallet writes. */
export const CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES: readonly CantonPrivyCip103CommandRule[] =
  Object.freeze([
    {
      templateId:
        "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
      choice: "MintOffer_Accept",
    },
    {
      templateId:
        "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
      choice: "AllocationFactory_RequestBurn",
    },
    {
      templateId:
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
      choice: "TransferFactory_Transfer",
    },
    ...(
      [
        "TransferInstruction_Accept",
        "TransferInstruction_Reject",
        "TransferInstruction_Withdraw",
      ] as const
    ).map((choice) => ({
      templateId:
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction" as const,
      choice,
    })),
    {
      templateId:
        "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval",
      create: true,
    },
  ] satisfies CantonPrivyCip103CommandRule[]);

const PACKAGE_NAME_REFERENCE_PATTERN = /^#[^:\s]+:[^:\s]+:[^:\s]+$/u;

/**
 * A deny-by-default `authorizeCommand` that allows only the listed commands. It matches the exact package-name
 * reference (`#pkg:Module:Entity`) and choice, so the package-ID form of a template is refused.
 */
export function allowCantonPrivyCip103Choices(
  rules: readonly CantonPrivyCip103CommandRule[],
): (input: { readonly command: CantonPrivyCip103Command }) => boolean {
  const checked = rules.map((rule) => {
    const valid =
      isRecord(rule) &&
      typeof rule.templateId === "string" &&
      PACKAGE_NAME_REFERENCE_PATTERN.test(rule.templateId) &&
      (rule.create === true
        ? rule.choice === undefined && rule.kind === undefined
        : typeof rule.choice === "string" &&
          rule.choice.length > 0 &&
          rule.create === undefined) &&
      (rule.kind === undefined ||
        rule.kind === "CreateAndExerciseCommand" ||
        rule.kind === "ExerciseByKeyCommand");
    if (!valid) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "Each rule needs a #pkg:Module:Entity templateId and either a choice or create: true.",
      );
    }
    return Object.freeze({ ...rule });
  });
  return ({ command }) => {
    const parts = cip103CommandParts(command);
    if (!parts) return false;
    const templateId = parts.body["templateId"];
    const choice = parts.body["choice"];
    return checked.some((rule) => {
      if (rule.templateId !== templateId) return false;
      switch (parts.kind) {
        case "CreateCommand":
          return rule.create === true;
        case "ExerciseCommand":
          return rule.kind === undefined && rule.choice === choice;
        default:
          return rule.kind === parts.kind && rule.choice === choice;
      }
    });
  };
}

/** The HTTP status for a CIP-0103 error code. */
export function cantonPrivyCip103HttpStatus(code: number): number {
  switch (code) {
    case CODES.parseError:
    case CODES.invalidRequest:
    case CODES.invalidParams:
    case CODES.invalidInput:
      return 400;
    case CODES.methodNotFound:
      return 404;
    case CODES.unauthorized:
      return 401;
    case CODES.limitExceeded:
      return 429;
    default:
      return 500;
  }
}

const HASHING_SCHEMES: readonly string[] = [
  "HASHING_SCHEME_VERSION_V2",
  "HASHING_SCHEME_VERSION_V3",
];
const DEFAULT_MAX_PAGE_SIZE = 1_000;
/** Not found, method not allowed, not implemented: the participant does not serve the read. */
const UNSERVED_HTTP_STATUSES: ReadonlySet<number> = new Set([404, 405, 501]);
/** `@fairmint/canton-node-sdk` asks for pages of 200 (`ACS_PAGE_SIZE`). */
const MIN_MAX_PAGE_SIZE = 200;

interface Cip103SubmissionState {
  readonly preparedTransaction: string;
  readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
  readonly commandId: string;
  readonly [key: string]: CantonPrivyJsonValue;
}

/**
 * The server half of the CIP-0103 provider: mount `handle` on one POST route, after authenticating the caller.
 *
 * Every call is pinned to the account the caller claimed and `resolveAccount` confirmed: `prepare` acts as that party
 * only, `execute` accepts only that party's own prepared operations (once, through the issuer's replay store), and
 * `ledgerApi` forwards only ledger-end and active-contract reads filtered to that party.
 */
export function createCantonPrivyCip103Backend<TAuth>(options: {
  readonly issuer: CantonPrivyOperationIssuer;
  readonly ledger: CantonPrivyCip103Ledger;
  /**
   * Authenticate the caller and confirm it owns the claimed account: typically
   * `assertPrivyIdentityLinkedSolanaKey({ verifiedIdentity, publicKeyBase64: claimed.publicKeyBase64 })` plus the app's
   * own record mapping that key to `claimed.partyId`. Return the account, or null (or throw) to refuse with 4100.
   */
  readonly resolveAccount: (
    auth: TAuth,
    claimed: CantonPrivyCip103Account,
  ) => Promise<CantonPrivyCip103Account | null>;
  /** Deny-by-default write policy, for example `allowCantonPrivyCip103Choices(CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES)`. */
  readonly authorizeCommand: (input: {
    readonly account: CantonPrivyCip103Account;
    readonly command: CantonPrivyCip103Command;
    readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
  }) => Promise<boolean> | boolean;
  /** Used when neither the request nor its disclosed contracts name a synchronizer. */
  readonly synchronizerId: string | (() => Promise<string>);
  /** The largest `maxPageSize` of a paged read. Defaults to 1000; at least 200. */
  readonly maxPageSize?: number;
}): CantonPrivyCip103Backend<TAuth> {
  const invalidOption = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(options.issuer) ||
    typeof options.issuer.issue !== "function" ||
    typeof options.issuer.verifySubmission !== "function"
  ) {
    throw invalidOption("issuer must be a CantonPrivyOperationIssuer.");
  }
  if (
    !isRecord(options.ledger) ||
    typeof options.ledger.prepareSubmission !== "function" ||
    typeof options.ledger.executeSubmissionAndWait !== "function" ||
    typeof options.ledger.read !== "function"
  ) {
    throw invalidOption("ledger must implement CantonPrivyCip103Ledger.");
  }
  if (typeof options.resolveAccount !== "function") {
    throw invalidOption("resolveAccount is required.");
  }
  if (typeof options.authorizeCommand !== "function") {
    throw invalidOption("authorizeCommand is required.");
  }
  if (
    typeof options.synchronizerId !== "function" &&
    !isBoundedIdentifier(options.synchronizerId)
  ) {
    throw invalidOption("synchronizerId is required.");
  }
  const maxPageSize = options.maxPageSize ?? DEFAULT_MAX_PAGE_SIZE;
  if (
    !Number.isSafeInteger(maxPageSize) ||
    maxPageSize < MIN_MAX_PAGE_SIZE ||
    maxPageSize > 100_000
  ) {
    throw invalidOption("maxPageSize must be an integer from 200 to 100000.");
  }
  const { issuer, ledger } = options;
  const fail = (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
  ) => new CantonPrivyCip103Error(code, message, data);
  const badParams = (message: string) => fail(CODES.invalidParams, message);
  const unauthorized = (message = "The caller does not own this account.") =>
    fail(CODES.unauthorized, message);

  async function handle(
    body: unknown,
    auth: TAuth,
  ): Promise<CantonPrivyCip103Response> {
    try {
      return { status: 200, body: { result: await dispatch(body, auth) } };
    } catch (error) {
      const failure =
        error instanceof CantonPrivyCip103Error
          ? error
          : fail(CODES.internalError, "Internal error.");
      return {
        status: cantonPrivyCip103HttpStatus(failure.code),
        body: {
          error: {
            code: failure.code,
            message: failure.message,
            ...(failure.data !== undefined ? { data: failure.data } : {}),
          },
        },
      };
    }
  }

  async function dispatch(body: unknown, auth: TAuth): Promise<unknown> {
    if (
      !isRecord(body) ||
      !hasOnlyKeys(body, ["protocol", "version", "op", "account", "params"]) ||
      body["protocol"] !== CANTON_PRIVY_CIP103_PROTOCOL ||
      body["version"] !== CANTON_PRIVY_CIP103_PROTOCOL_VERSION ||
      typeof body["op"] !== "string"
    ) {
      throw fail(CODES.invalidRequest, "Invalid request.");
    }
    const op = body["op"];
    if (op !== "prepare" && op !== "execute" && op !== "ledgerApi") {
      throw fail(CODES.methodNotFound, "Unknown operation.");
    }
    const params = body["params"];
    if (op === "execute") {
      const progress = { handedToLedger: false };
      try {
        return await execute(
          await authenticate(body["account"], auth),
          params,
          progress,
        );
      } catch (error) {
        throw progress.handedToLedger ? error : notSubmitted(error);
      }
    }
    const account = await authenticate(body["account"], auth);
    return op === "prepare"
      ? prepare(account, params)
      : ledgerApi(account, params);
  }

  /**
   * An `execute` failure found before the ledger was asked to execute: marked `submitted: false`, so the provider
   * reports it as not submitted. -32002 stays as it is: it means an earlier request may have submitted the operation
   * (a replayed operation, or one whose token expired).
   */
  function notSubmitted(error: unknown): CantonPrivyCip103Error {
    const failure =
      error instanceof CantonPrivyCip103Error
        ? error
        : fail(CODES.internalError, "Internal error.");
    if (failure.code === CODES.resourceUnavailable) return failure;
    return fail(failure.code, failure.message, {
      ...failure.data,
      submitted: false,
    });
  }

  async function authenticate(
    value: unknown,
    auth: TAuth,
  ): Promise<CantonPrivyCip103Account> {
    if (
      !isRecord(value) ||
      !hasOnlyKeys(value, ["partyId", "publicKeyBase64"]) ||
      !isBoundedIdentifier(value["partyId"]) ||
      !isBoundedIdentifier(value["publicKeyBase64"])
    ) {
      throw unauthorized("The account is invalid.");
    }
    const partyId = value["partyId"];
    let publicKeyBase64: string;
    try {
      publicKeyBase64 = normalizeEd25519PublicKeyForCanton(
        value["publicKeyBase64"],
      );
    } catch {
      throw unauthorized("The account key is invalid.");
    }
    if (
      readPartyNamespace(partyId) !==
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)
    ) {
      throw unauthorized(
        "The account's party namespace is not its key's fingerprint.",
      );
    }
    const claimed = Object.freeze({ partyId, publicKeyBase64 });
    let resolved: CantonPrivyCip103Account | null;
    try {
      resolved = await options.resolveAccount(auth, claimed);
    } catch {
      throw unauthorized();
    }
    if (
      !isRecord(resolved) ||
      resolved.partyId !== partyId ||
      !sameKey(resolved.publicKeyBase64, publicKeyBase64)
    ) {
      throw unauthorized();
    }
    return claimed;
  }

  async function prepare(
    account: CantonPrivyCip103Account,
    params: unknown,
  ): Promise<CantonPrivyCip103Wire["prepare"]["result"]> {
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, [
        "commandId",
        "command",
        "disclosedContracts",
        "synchronizerId",
        "packageIdSelectionPreference",
      ])
    ) {
      throw badParams(
        "prepare takes { commandId, command, disclosedContracts?, synchronizerId?, packageIdSelectionPreference? }.",
      );
    }
    const commandId = params["commandId"];
    if (!isCip103CommandId(commandId)) {
      throw badParams("commandId is invalid.");
    }
    const command = parseCip103Command(params["command"]);
    if (!command) {
      throw badParams("command must be exactly one Ledger API command.");
    }
    const disclosedContracts =
      params["disclosedContracts"] === undefined
        ? []
        : parseCip103DisclosedContracts(params["disclosedContracts"]);
    if (!disclosedContracts) throw badParams("disclosedContracts is invalid.");
    const requested = params["synchronizerId"];
    if (requested !== undefined && !isBoundedIdentifier(requested)) {
      throw badParams("synchronizerId is invalid.");
    }
    const preference = params["packageIdSelectionPreference"];
    if (
      preference !== undefined &&
      (!Array.isArray(preference) ||
        preference.length > 100 ||
        !preference.every(isBoundedIdentifier))
    ) {
      throw badParams("packageIdSelectionPreference is invalid.");
    }

    let allowed: unknown;
    try {
      allowed = await options.authorizeCommand({
        account,
        command,
        disclosedContracts,
      });
    } catch {
      throw fail(CODES.internalError, "The command policy failed.");
    }
    if (allowed !== true) {
      throw fail(CODES.invalidInput, "Command not allowed.");
    }

    const synchronizerId = await resolveSynchronizer(
      requested,
      disclosedContracts,
    );
    let prepared: Awaited<
      ReturnType<CantonPrivyCip103Ledger["prepareSubmission"]>
    >;
    try {
      prepared = await ledger.prepareSubmission({
        partyId: account.partyId,
        commandId,
        command,
        disclosedContracts,
        synchronizerId,
        ...(preference !== undefined
          ? { packageIdSelectionPreference: preference as string[] }
          : {}),
      });
    } catch (error) {
      throw ledgerFailure(error, "The ledger could not prepare the command.");
    }
    if (
      !isRecord(prepared) ||
      typeof prepared.preparedTransaction !== "string" ||
      prepared.preparedTransaction.length === 0 ||
      typeof prepared.preparedTransactionHashHex !== "string" ||
      !HASHING_SCHEMES.includes(prepared.hashingSchemeVersion)
    ) {
      throw fail(
        CODES.internalError,
        "The ledger returned an invalid prepared transaction.",
      );
    }
    try {
      return await issuer.issue<Cip103SubmissionState>({
        requestId: commandId,
        purpose: "interactive-submission",
        partyId: account.partyId,
        publicKeyBase64: account.publicKeyBase64,
        synchronizerId,
        payloadHex: prepared.preparedTransactionHashHex,
        context: {
          commandId,
          hashingSchemeVersion: prepared.hashingSchemeVersion,
        },
        state: {
          preparedTransaction: prepared.preparedTransaction,
          hashingSchemeVersion: prepared.hashingSchemeVersion,
          commandId,
        },
      });
    } catch {
      throw fail(
        CODES.internalError,
        "The prepared transaction could not be issued.",
      );
    }
  }

  async function resolveSynchronizer(
    requested: string | undefined,
    disclosed: readonly CantonPrivyCip103DisclosedContract[],
  ): Promise<string> {
    if (requested !== undefined) return requested;
    const named = new Set(
      disclosed
        .map((contract) => contract.synchronizerId)
        .filter((value): value is string => value !== undefined),
    );
    if (named.size > 1) {
      throw badParams(
        "The disclosed contracts name different synchronizers; pass synchronizerId.",
      );
    }
    const [shared] = named;
    if (shared !== undefined) return shared;
    let fallback: unknown;
    try {
      fallback =
        typeof options.synchronizerId === "function"
          ? await options.synchronizerId()
          : options.synchronizerId;
    } catch {
      fallback = undefined;
    }
    if (!isBoundedIdentifier(fallback)) {
      throw fail(CODES.internalError, "No synchronizer is configured.");
    }
    return fallback;
  }

  async function execute(
    account: CantonPrivyCip103Account,
    params: unknown,
    progress: { handedToLedger: boolean },
  ): Promise<CantonPrivyCip103Wire["execute"]["result"]> {
    const fields = [
      "operationId",
      "requestId",
      "bindingToken",
      "publicKeyBase64",
      "signatureBase64",
    ] as const;
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, fields) ||
      !fields.every(
        (field) =>
          typeof params[field] === "string" &&
          (params[field] as string).length > 0 &&
          (params[field] as string).length <=
            CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
      )
    ) {
      throw badParams("execute takes a signed submission.");
    }
    const submission = params as unknown as CantonPrivySignedSubmission;
    let verified: VerifiedCantonPrivySubmission<Cip103SubmissionState>;
    try {
      // The caller's own operations only, checked before the replay claim: a refused submission leaves it unclaimed.
      verified = await issuer.verifySubmission<Cip103SubmissionState>(
        submission,
        {
          purpose: "interactive-submission",
          partyId: account.partyId,
          publicKeyBase64: account.publicKeyBase64,
        },
      );
    } catch (error) {
      throw verificationFailure(error);
    }
    const { operation, state, signatureBase64 } = verified;
    if (
      !isRecord(state) ||
      typeof state.preparedTransaction !== "string" ||
      !HASHING_SCHEMES.includes(state.hashingSchemeVersion) ||
      typeof state.commandId !== "string"
    ) {
      throw fail(
        CODES.internalError,
        "The prepared operation carries no transaction.",
      );
    }
    const commandId = state.commandId;
    let result: unknown;
    progress.handedToLedger = true;
    try {
      result = await ledger.executeSubmissionAndWait({
        partyId: operation.partyId,
        publicKeyFingerprint: operation.publicKeyFingerprint,
        signatureBase64,
        preparedTransaction: state.preparedTransaction,
        hashingSchemeVersion: state.hashingSchemeVersion,
        submissionId: operation.operationId,
      });
    } catch (error) {
      if (isRecord(error) && error["code"] === CODES.transactionRejected) {
        throw fail(
          CODES.transactionRejected,
          boundedText(error["message"]) ??
            "The ledger rejected the transaction.",
          { commandId },
        );
      }
      throw outcomeUnknown(commandId);
    }
    const updateId = isRecord(result) ? result["updateId"] : undefined;
    const completionOffset = isRecord(result)
      ? result["completionOffset"]
      : undefined;
    if (
      typeof updateId !== "string" ||
      updateId.length === 0 ||
      typeof completionOffset !== "number" ||
      !Number.isSafeInteger(completionOffset) ||
      completionOffset < 0
    ) {
      throw outcomeUnknown(commandId);
    }
    return { commandId, updateId, completionOffset };
  }

  function outcomeUnknown(
    commandId: string | undefined,
    message = "The transaction outcome is unknown; do not automatically resubmit.",
  ): CantonPrivyCip103Error {
    return fail(
      CODES.resourceUnavailable,
      message,
      commandId === undefined ? undefined : { commandId },
    );
  }

  function verificationFailure(error: unknown): CantonPrivyCip103Error {
    if (!(error instanceof CantonPrivyError)) {
      return fail(CODES.internalError, "The submission could not be verified.");
    }
    switch (error.code) {
      // Already claimed, or the replay store could not answer the claim: it may have executed earlier.
      case "STATE_CONFLICT":
        return outcomeUnknown(
          undefined,
          "This operation may already have been submitted; its outcome is unknown.",
        );
      // Expiry is checked before the replay store, so an expired token cannot show that the operation was never
      // executed: a retry of an executed operation looks the same. Outcome unknown, never "not submitted".
      case "SIGNING_REQUEST_EXPIRED":
        return outcomeUnknown(
          undefined,
          "The prepared operation expired and may already have been submitted; its outcome is unknown.",
        );
      case "PRIVY_SIGNATURE_INVALID":
        return badParams(
          "The signature does not cover the prepared operation.",
        );
      case "INVALID_SIGNING_REQUEST":
      case "TRANSPORT_INVALID_RESPONSE":
        return unauthorized("The binding token is not valid for this account.");
      case "SIGNER_PARTY_MISMATCH":
        return unauthorized(
          "The prepared operation belongs to another account.",
        );
      default:
        return fail(
          CODES.internalError,
          "The submission could not be verified.",
        );
    }
  }

  async function ledgerApi(
    account: CantonPrivyCip103Account,
    params: unknown,
  ): Promise<unknown> {
    if (!isRecord(params)) {
      throw badParams("ledgerApi takes { requestMethod, resource, body? }.");
    }
    if ("query" in params || "path" in params) {
      throw fail(CODES.unsupportedMethod, "This ledger read is not offered.");
    }
    if (!hasOnlyKeys(params, ["requestMethod", "resource", "body"])) {
      throw badParams("ledgerApi takes { requestMethod, resource, body? }.");
    }
    const method =
      typeof params["requestMethod"] === "string"
        ? params["requestMethod"].toLowerCase()
        : undefined;
    const resource = params["resource"];
    const body = params["body"];
    let read: CantonPrivyCip103Read;
    if (method === "get" && resource === "/v2/state/ledger-end") {
      if (body !== undefined) throw badParams("ledger-end takes no body.");
      read = { requestMethod: "get", resource: "/v2/state/ledger-end" };
    } else if (
      method === "post" &&
      resource === "/v2/state/active-contracts-page"
    ) {
      read = {
        requestMethod: "post",
        resource: "/v2/state/active-contracts-page",
        body: activeContractsBody(account, body, true),
      };
    } else if (method === "post" && resource === "/v2/state/active-contracts") {
      read = {
        requestMethod: "post",
        resource: "/v2/state/active-contracts",
        body: activeContractsBody(account, body, false),
      };
    } else {
      throw fail(CODES.unsupportedMethod, "This ledger read is not offered.");
    }
    try {
      return await ledger.read(read);
    } catch (error) {
      // A participant that does not serve this endpoint (Canton 3.5 serves the paged read as GET only): 4200, so
      // `@fairmint/canton-node-sdk` falls back to the unpaged read.
      if (
        isRecord(error) &&
        typeof error["status"] === "number" &&
        UNSERVED_HTTP_STATUSES.has(error["status"])
      ) {
        throw fail(
          CODES.unsupportedMethod,
          "The participant does not serve this ledger read.",
        );
      }
      throw ledgerFailure(error, "The ledger read failed.");
    }
  }

  function activeContractsBody(
    account: CantonPrivyCip103Account,
    body: unknown,
    paged: boolean,
  ): Readonly<Record<string, unknown>> {
    if (!isRecord(body)) throw badParams("The read needs a body.");
    if ("filter" in body || "filtersForAnyParty" in body) {
      throw unauthorized("Reads are filtered to this account's party only.");
    }
    const allowed = paged
      ? ["activeAtOffset", "eventFormat", "maxPageSize", "pageToken", "verbose"]
      : ["activeAtOffset", "eventFormat", "verbose"];
    if (!hasOnlyKeys(body, allowed)) {
      throw badParams("The read body has unsupported fields.");
    }
    const eventFormat = body["eventFormat"];
    if (!isRecord(eventFormat)) throw badParams("eventFormat is required.");
    if ("filtersForAnyParty" in eventFormat) {
      throw unauthorized("Reads are filtered to this account's party only.");
    }
    if (!hasOnlyKeys(eventFormat, ["filtersByParty", "verbose"])) {
      throw badParams("eventFormat has unsupported fields.");
    }
    const filtersByParty = eventFormat["filtersByParty"];
    if (!isRecord(filtersByParty) || Object.keys(filtersByParty).length === 0) {
      throw badParams("eventFormat.filtersByParty is required.");
    }
    const parties = Object.keys(filtersByParty);
    if (parties.length !== 1 || parties[0] !== account.partyId) {
      throw unauthorized("Reads are filtered to this account's party only.");
    }
    const partyFilter = filtersByParty[account.partyId];
    if (!isRecord(partyFilter)) throw badParams("The party filter is invalid.");
    let filterCopy: Record<string, unknown>;
    try {
      filterCopy = JSON.parse(JSON.stringify(partyFilter)) as Record<
        string,
        unknown
      >;
    } catch {
      throw badParams("The party filter is invalid.");
    }
    for (const value of [body["verbose"], eventFormat["verbose"]]) {
      if (value !== undefined && typeof value !== "boolean") {
        throw badParams("verbose must be a boolean.");
      }
    }
    const offset = body["activeAtOffset"];
    // Required, so every read is a snapshot. The unpaged read is bounded by the participant's
    // `http-list-max-elements-limit`, which refuses a snapshot with more matches.
    if (
      typeof offset !== "number" ||
      !Number.isSafeInteger(offset) ||
      offset < 0
    ) {
      throw badParams("activeAtOffset must be a non-negative integer.");
    }
    const pageSize = body["maxPageSize"];
    if (
      pageSize !== undefined &&
      (typeof pageSize !== "number" ||
        !Number.isSafeInteger(pageSize) ||
        pageSize < 1 ||
        pageSize > maxPageSize)
    ) {
      throw badParams(`maxPageSize must be from 1 to ${String(maxPageSize)}.`);
    }
    const pageToken = body["pageToken"];
    if (
      pageToken !== undefined &&
      (typeof pageToken !== "string" || pageToken.length > 4_096)
    ) {
      throw badParams("pageToken is invalid.");
    }
    return {
      activeAtOffset: offset,
      ...(body["verbose"] !== undefined ? { verbose: body["verbose"] } : {}),
      eventFormat: {
        filtersByParty: { [account.partyId]: filterCopy },
        ...(eventFormat["verbose"] !== undefined
          ? { verbose: eventFormat["verbose"] }
          : {}),
      },
      // A paged read always carries a page size, so an omitted one cannot bypass the configured cap.
      ...(paged ? { maxPageSize: pageSize ?? maxPageSize } : {}),
      ...(pageToken !== undefined ? { pageToken } : {}),
    };
  }

  function ledgerFailure(
    error: unknown,
    message: string,
  ): CantonPrivyCip103Error {
    if (isRecord(error) && error["status"] === 429) {
      return fail(CODES.limitExceeded, "The ledger rate-limited the request.");
    }
    if (isRecord(error) && isCantonPrivyCip103ErrorCode(error["code"])) {
      return fail(error["code"], boundedText(error["message"]) ?? message);
    }
    return fail(CODES.internalError, message);
  }

  return { handle };
}

function sameKey(left: unknown, right: string): boolean {
  if (typeof left !== "string") return false;
  try {
    return normalizeEd25519PublicKeyForCanton(left) === right;
  } catch {
    return false;
  }
}
