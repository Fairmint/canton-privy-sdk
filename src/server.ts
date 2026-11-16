import {
  CantonPrivyError,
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
} from "./index.js";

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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
 * same request and payload the same operation ID, so a token issued later for that operation would accept the old
 * signature again. Keep claims permanently, or at least as long as the payload could still be accepted by the ledger.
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

export interface CantonPrivySignedSubmission {
  readonly operationId: string;
  readonly requestId: string;
  readonly bindingToken: string;
  readonly publicKeyBase64: string;
  readonly signatureBase64: string;
}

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
   * operation and key, and that the signature covers the exact payload issued. Then claims the operation in the
   * replay store, so each operation is accepted once.
   */
  readonly verifySubmission: <
    TState extends CantonPrivyJsonValue | undefined = undefined,
  >(
    submission: CantonPrivySignedSubmission,
  ) => Promise<VerifiedCantonPrivySubmission<TState>>;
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
      const operationId = deriveCantonPrivyStableId("op", [
        audience,
        requestId,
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
      const first = await options.replayStore.claim({
        operationId: operation.operationId,
      });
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
