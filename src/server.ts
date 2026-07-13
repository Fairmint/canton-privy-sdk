import {
  CantonPrivyError,
  base64ToBytes,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  deriveCantonPrivyStableId,
  ed25519PublicKeyBase64ToSolanaAddress,
  ed25519PublicKeyBase64ToStellarAddress,
  normalizeEd25519PublicKeyForCanton,
  validateCantonSigningRequest,
  verifyCantonEd25519Signature,
  type CantonEd25519Signer,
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
      const checkpoint = () => {
        if (signOptions?.signal?.aborted) {
          throw new CantonPrivyError(
            "SIGNING_ABORTED",
            "raw-sign",
            "Managed Privy signing was cancelled.",
          );
        }
        return validateCantonSigningRequest(request, {
          publicKeyBase64: options.wallet.publicKeyBase64,
          maxTtlMs: 15 * 60_000,
          now: options.now,
        });
      };
      const parsed = checkpoint();
      let decision: PrivyManagedPolicyDecision;
      try {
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

      const currentRequest = checkpoint();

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

      checkpoint();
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
      checkpoint();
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
