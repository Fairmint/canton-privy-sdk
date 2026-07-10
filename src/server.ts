import {
  buildCantonExternalPartyAuthorizationMessage,
  buildCantonPartyAuthorizationMessage,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  deriveCantonEd25519PublicKeyFingerprint,
  findPrivyLinkedSolanaWalletAccount,
  hashCantonAuthorizationPayload,
  hexToBytes,
  normalizePrivyUserId,
  normalizePrivyUserIdentity,
  normalizePrivyWalletExternalId,
  normalizePrivyWalletId,
  normalizePrivyWalletIdentity,
  type CantonAuthorizationMessageInput,
  type CantonExternalPartyAuthorizationMessageInput,
  type CantonPartyAuthorizationMessageInput,
  type CantonPrivyNormalizedIdentity,
  type CantonPrivyNormalizedWalletIdentity,
  type PrivyLinkedSolanaWalletAccount,
} from "./index.js";

const CANTON_PRIVY_STAKEHOLDER_WALLET_EXTERNAL_ID_NAMESPACE = "canton_kq2";
const CANTON_PRIVY_STAKEHOLDER_WALLET_EXTERNAL_ID_MAX_LENGTH = 64;
const CANTON_PRIVY_STAKEHOLDER_WALLET_RECOVERY_NONCES: readonly string[] = [
  "retry1",
  "retry2",
];
const CANTON_PRIVY_EXTERNAL_PARTY_SIGNING_IDEMPOTENCY_PREFIX =
  "canton_party_v2";
const STELLAR_ED25519_PUBLIC_KEY_VERSION_BYTE = 6 << 3;
const STELLAR_PUBLIC_KEY_RE = /^G[A-Z2-7]{55}$/i;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;

export type CantonPrivyServerAuthorizationErrorCode =
  | "CANTON_PARTY_ID_INVALID"
  | "CANTON_PARTY_PUBLIC_KEY_MISMATCH"
  | "PRIVY_IDENTITY_REQUIRED"
  | "PRIVY_LINKED_SOLANA_KEY_REQUIRED";

export class CantonPrivyServerAuthorizationError extends Error {
  readonly code: CantonPrivyServerAuthorizationErrorCode;

  constructor(code: CantonPrivyServerAuthorizationErrorCode, message: string) {
    super(message);
    this.name = "CantonPrivyServerAuthorizationError";
    this.code = code;
  }
}

export interface AssertPrivyLinkedSolanaPublicKeyInput {
  readonly identityOrAccounts: unknown;
  readonly publicKeyBase64: string;
  readonly failureMessage?: string;
}

export interface AssertPrivyIdentityLinkedSolanaPublicKeyInput {
  readonly identity: unknown | null | undefined;
  readonly publicKeyBase64: string;
  readonly identityRequiredMessage?: string;
  readonly linkedPublicKeyRequiredMessage?: string;
}

export interface AssertCantonPartyMatchesPublicKeyInput {
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly publicKeyFingerprint?: string | null | undefined;
}

export interface CantonPartyAuthorizationVerificationRequestInput
  extends
    AssertCantonPartyMatchesPublicKeyInput,
    CantonAuthorizationMessageInput {}

export interface CantonExternalPartyAuthorizationVerificationRequestInput extends CantonAuthorizationMessageInput {
  readonly externalParty: string;
  readonly publicKeyBase64: string;
}

export interface CantonPrivyAuthorizationVerificationRequest {
  readonly message: string;
  readonly payload: Uint8Array;
}

export interface CantonPartyAuthorizationVerificationRequest extends CantonPrivyAuthorizationVerificationRequest {
  readonly publicKeyFingerprint: string;
}

export interface CantonPrivySignatureVerificationInput {
  readonly publicKeyBase64: string;
  readonly payload: Uint8Array;
  readonly signatureBase64: string;
  readonly failureMessage: string;
}

export type CantonPrivySynchronousSignatureVerifier = (
  input: CantonPrivySignatureVerificationInput,
) => void;

export type CantonPrivySignatureVerifier = (
  input: CantonPrivySignatureVerificationInput,
) => void | Promise<void>;

export interface CantonPartyAuthorizationSignatureInput extends CantonPartyAuthorizationVerificationRequestInput {
  readonly authorizationSignatureBase64: string;
  readonly signatureFailureMessage?: string;
  readonly verifySignature: CantonPrivySynchronousSignatureVerifier;
}

export interface CantonExternalPartyAuthorizationSignatureInput extends CantonExternalPartyAuthorizationVerificationRequestInput {
  readonly authorizationSignatureBase64: string;
  readonly signatureFailureMessage?: string;
  readonly verifySignature: CantonPrivySynchronousSignatureVerifier;
}

export interface CantonPartyAuthorizationAsyncSignatureInput extends CantonPartyAuthorizationVerificationRequestInput {
  readonly authorizationSignatureBase64: string;
  readonly signatureFailureMessage?: string;
  readonly verifySignature: CantonPrivySignatureVerifier;
}

export interface CantonExternalPartyAuthorizationAsyncSignatureInput extends CantonExternalPartyAuthorizationVerificationRequestInput {
  readonly authorizationSignatureBase64: string;
  readonly signatureFailureMessage?: string;
  readonly verifySignature: CantonPrivySignatureVerifier;
}

export type CantonPrivyManagedWalletChainType = "solana" | "stellar";
export type CantonPrivyStakeholderUserSource = "provided" | "found" | "created";
export type CantonPrivyStakeholderWalletSource = "existing" | "created";
export type CantonPrivyExternalPartySigningErrorCode =
  | "PRIVY_STELLAR_WALLET_REQUIRED"
  | "PRIVY_STELLAR_PUBLIC_KEY_REQUIRED"
  | "PRIVY_STELLAR_PUBLIC_KEY_MISMATCH"
  | "PRIVY_WALLET_ID_REQUIRED"
  | "PRIVY_RAW_SIGN_FAILED"
  | "PRIVY_RAW_SIGN_INVALID_SIGNATURE";

export interface CantonPrivyExternalPartySigningErrorContext {
  readonly walletId?: string;
  readonly walletChainType?: string;
  readonly multiHashBytes?: number;
}

export class CantonPrivyExternalPartySigningError extends Error {
  readonly code: CantonPrivyExternalPartySigningErrorCode;
  readonly context: CantonPrivyExternalPartySigningErrorContext;

  constructor(
    code: CantonPrivyExternalPartySigningErrorCode,
    message: string,
    context: CantonPrivyExternalPartySigningErrorContext = {},
  ) {
    super(message);
    this.name = "CantonPrivyExternalPartySigningError";
    this.code = code;
    this.context = context;
  }
}

export interface CantonPrivyStakeholderReference {
  readonly stakeholderId: string;
  readonly ownerId: string;
  readonly email?: string | null;
  readonly displayName?: string | null;
  readonly metadata?: Record<string, unknown>;
}

export interface CantonPrivyStakeholderUserLookupRequest {
  readonly stakeholder: CantonPrivyStakeholderReference;
  readonly idempotencyKey: string;
}

export interface CantonPrivyStakeholderUserCreateRequest extends CantonPrivyStakeholderUserLookupRequest {}

export interface CantonPrivyManagedWallet {
  readonly id?: string | null;
  readonly address?: string | null;
  readonly chain_type?: string | null;
  readonly chainType?: string | null;
  readonly external_id?: string | null;
  readonly externalId?: string | null;
  readonly public_key?: string | null;
  readonly publicKey?: string | null;
  readonly authorization_context?: {
    readonly authorization_private_keys?: readonly string[] | null;
    readonly [key: string]: unknown;
  } | null;
  readonly authorizationContext?: {
    readonly authorizationPrivateKeys?: readonly string[] | null;
    readonly [key: string]: unknown;
  } | null;
  readonly [key: string]: unknown;
}

export interface CantonPrivyRawSignRequest {
  readonly params: { readonly hash: `0x${string}` };
  readonly idempotency_key: string;
  readonly authorization_context?: {
    readonly authorization_private_keys: readonly string[];
  };
}

export interface CantonPrivyRawSignResult {
  readonly signature: string;
  readonly encoding?: string;
}

export interface CantonPrivyRawSignWalletsApi {
  readonly rawSign: (
    walletId: string,
    request: CantonPrivyRawSignRequest,
  ) => Promise<CantonPrivyRawSignResult>;
}

export interface CantonPrivyExternalPartyHashSigningRequest {
  readonly partyId: string;
  readonly publicKeyFingerprint?: string;
  readonly multiHashHex: string;
}

export interface CantonPrivyExternalPartyHashSigningResult {
  readonly signatureHex: string;
}

export interface CantonPrivyExternalPartySigner {
  readonly walletId: string;
  readonly publicKeyBase64: string;
  readonly signMultiHash: (
    request: CantonPrivyExternalPartyHashSigningRequest,
  ) => Promise<CantonPrivyExternalPartyHashSigningResult>;
}

export interface CreateCantonPrivyExternalPartySignerInput<
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
> {
  readonly wallet: TWallet;
  readonly wallets: CantonPrivyRawSignWalletsApi;
  readonly walletId?: string | null;
  readonly authorizationPrivateKey?: string | null;
  readonly idempotencyKeyPrefix?: string;
  readonly onSigningError?: (
    context: CantonPrivyExternalPartySigningErrorContext,
  ) => void | Promise<void>;
}

export interface CantonPrivyListStakeholderWalletsRequest {
  readonly chain_type: CantonPrivyManagedWalletChainType;
  readonly external_id: string;
}

export interface CantonPrivyCreateStakeholderWalletRequest {
  readonly chain_type: CantonPrivyManagedWalletChainType;
  readonly display_name: string;
  readonly external_id: string;
  readonly idempotency_key: string;
  readonly owner_id?: string;
}

export type CantonPrivyStakeholderWalletListResponse<TWallet> =
  | AsyncIterable<TWallet>
  | Iterable<TWallet>;

export interface CantonPrivyStakeholderWalletsApi<
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
> {
  readonly list?: (
    request: CantonPrivyListStakeholderWalletsRequest,
  ) =>
    | CantonPrivyStakeholderWalletListResponse<TWallet>
    | Promise<CantonPrivyStakeholderWalletListResponse<TWallet>>;
  readonly create: (
    request: CantonPrivyCreateStakeholderWalletRequest,
  ) => Promise<TWallet>;
}

export interface CantonPrivyCreateKeyQuorumRequest {
  readonly authorization_threshold: 1;
  readonly display_name: string;
  readonly public_keys: readonly string[];
  readonly user_ids: readonly string[];
}

export interface CantonPrivyKeyQuorum {
  readonly id?: string | null;
  readonly [key: string]: unknown;
}

export interface CantonPrivyStakeholderKeyQuorumsApi {
  readonly create: (
    request: CantonPrivyCreateKeyQuorumRequest,
  ) => Promise<CantonPrivyKeyQuorum>;
}

export interface CantonPrivyStakeholderWalletClient<
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
> {
  readonly wallets: () => CantonPrivyStakeholderWalletsApi<TWallet>;
  readonly keyQuorums?: () => CantonPrivyStakeholderKeyQuorumsApi;
}

export interface CantonPrivyAuthorizationKeyPair {
  readonly publicKey: string;
  readonly privateKey: string;
}

export interface BuildCantonPrivyStakeholderWalletExternalIdInput {
  readonly network: string;
  readonly provider: string;
  readonly ownerId: string;
  readonly namespace?: string;
  readonly nonce?: string | null;
  readonly maxLength?: number;
}

export interface BuildCantonPrivyStakeholderWalletExternalIdCandidatesInput extends BuildCantonPrivyStakeholderWalletExternalIdInput {
  readonly recoveryNonces?: readonly string[];
}

export interface CantonPrivyStakeholderWalletOptions {
  readonly chainType?: CantonPrivyManagedWalletChainType;
  readonly displayName?: string | null;
  readonly externalIds?: readonly string[];
  readonly recoveryNonces?: readonly string[];
  readonly createAuthorizationKeyQuorum?: boolean;
  readonly requireAuthorizationPrivateKey?: boolean;
  readonly authorizationKeyPair?: CantonPrivyAuthorizationKeyPair;
  readonly ownerId?: string | null;
}

export interface EnsureCantonPrivyStakeholderWalletInput<
  TUser = unknown,
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
> {
  readonly stakeholder: CantonPrivyStakeholderReference;
  readonly network: string;
  readonly provider: string;
  readonly privyUserId?: string | null;
  readonly existingUser?: TUser | null;
  readonly findUser?: (
    request: CantonPrivyStakeholderUserLookupRequest,
  ) => Promise<TUser | null | undefined>;
  readonly createUser?: (
    request: CantonPrivyStakeholderUserCreateRequest,
  ) => Promise<TUser>;
  readonly privyClient: CantonPrivyStakeholderWalletClient<TWallet>;
  readonly wallet?: CantonPrivyStakeholderWalletOptions;
}

export interface CantonPrivyStakeholderUserResult<TUser = unknown> {
  readonly id: string;
  readonly source: CantonPrivyStakeholderUserSource;
  readonly identity: CantonPrivyNormalizedIdentity | null;
  readonly raw: TUser | null;
}

export interface CantonPrivyStakeholderWalletResult<
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
> {
  readonly id: string;
  readonly address: string | null;
  readonly chainType: CantonPrivyManagedWalletChainType;
  readonly externalId: string;
  readonly source: CantonPrivyStakeholderWalletSource;
  readonly identity: CantonPrivyNormalizedWalletIdentity;
  readonly authorizationPrivateKey: string | null;
  readonly keyQuorumId: string | null;
  readonly raw: TWallet;
}

export interface CantonPrivyStakeholderWalletOnboardingResult<
  TUser = unknown,
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
> {
  readonly stakeholder: CantonPrivyStakeholderReference;
  readonly user: CantonPrivyStakeholderUserResult<TUser>;
  readonly wallet: CantonPrivyStakeholderWalletResult<TWallet>;
  readonly externalIdCandidates: readonly string[];
}

export function assertPrivyLinkedSolanaPublicKey({
  identityOrAccounts,
  publicKeyBase64,
  failureMessage,
}: AssertPrivyLinkedSolanaPublicKeyInput): PrivyLinkedSolanaWalletAccount {
  const account = findPrivyLinkedSolanaWalletAccount(
    identityOrAccounts,
    publicKeyBase64,
  );
  if (!account) {
    throw new CantonPrivyServerAuthorizationError(
      "PRIVY_LINKED_SOLANA_KEY_REQUIRED",
      failureMessage ??
        "The Canton public key must belong to a linked Privy Solana wallet.",
    );
  }
  return account;
}

export function assertPrivyIdentityToken<TIdentity>(
  identity: TIdentity | null | undefined,
  message = "Privy identity token is required for Canton wallet actions.",
): TIdentity {
  if (identity == null) {
    throw new CantonPrivyServerAuthorizationError(
      "PRIVY_IDENTITY_REQUIRED",
      message,
    );
  }
  return identity;
}

export function assertPrivyIdentityLinkedSolanaPublicKey({
  identity,
  publicKeyBase64,
  identityRequiredMessage,
  linkedPublicKeyRequiredMessage,
}: AssertPrivyIdentityLinkedSolanaPublicKeyInput): PrivyLinkedSolanaWalletAccount {
  return assertPrivyLinkedSolanaPublicKey({
    identityOrAccounts: assertPrivyIdentityToken(
      identity,
      identityRequiredMessage,
    ),
    publicKeyBase64,
    ...(linkedPublicKeyRequiredMessage
      ? { failureMessage: linkedPublicKeyRequiredMessage }
      : {}),
  });
}

export function assertCantonPartyMatchesPublicKey({
  partyId,
  publicKeyBase64,
  publicKeyFingerprint,
}: AssertCantonPartyMatchesPublicKeyInput): string {
  const expectedFingerprint =
    deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
  if (
    publicKeyFingerprint != null &&
    publicKeyFingerprint !== expectedFingerprint
  ) {
    throw new CantonPrivyServerAuthorizationError(
      "CANTON_PARTY_PUBLIC_KEY_MISMATCH",
      "The submitted publicKeyFingerprint does not match the submitted public key.",
    );
  }

  const partyFingerprint = extractPublicKeyFingerprintFromPartyId(partyId);
  if (partyFingerprint !== expectedFingerprint) {
    throw new CantonPrivyServerAuthorizationError(
      "CANTON_PARTY_PUBLIC_KEY_MISMATCH",
      "The Canton party ID does not match the submitted public key.",
    );
  }

  return expectedFingerprint;
}

export function createCantonPartyAuthorizationVerificationRequest(
  input: CantonPartyAuthorizationVerificationRequestInput,
): CantonPartyAuthorizationVerificationRequest {
  const publicKeyFingerprint = assertCantonPartyMatchesPublicKey(input);
  const authorization: CantonPartyAuthorizationMessageInput = {
    action: input.action,
    network: input.network,
    partyId: input.partyId,
    privyId: input.privyId,
    provider: input.provider,
    userId: input.userId,
    ...(input.messageTitle !== undefined
      ? { messageTitle: input.messageTitle }
      : {}),
    ...(input.payload !== undefined ? { payload: input.payload } : {}),
  };
  const message = buildCantonPartyAuthorizationMessage(authorization);
  return {
    message,
    payload: new TextEncoder().encode(message),
    publicKeyFingerprint,
  };
}

export function createCantonExternalPartyAuthorizationVerificationRequest(
  input: CantonExternalPartyAuthorizationVerificationRequestInput,
): CantonPrivyAuthorizationVerificationRequest {
  const authorization: CantonExternalPartyAuthorizationMessageInput = {
    action: input.action,
    externalParty: input.externalParty,
    network: input.network,
    privyId: input.privyId,
    provider: input.provider,
    userId: input.userId,
    ...(input.messageTitle !== undefined
      ? { messageTitle: input.messageTitle }
      : {}),
    ...(input.payload !== undefined ? { payload: input.payload } : {}),
  };
  const message = buildCantonExternalPartyAuthorizationMessage(authorization);
  return {
    message,
    payload: new TextEncoder().encode(message),
  };
}

export function assertCantonPartyAuthorizationSignature(
  input: CantonPartyAuthorizationSignatureInput,
): string {
  const verification = createCantonPartyAuthorizationVerificationRequest(input);
  const failureMessage =
    input.signatureFailureMessage ??
    "Invalid Canton party authorization signature.";
  const verificationResult = input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage,
  });
  assertSynchronousSignatureVerification(
    verificationResult,
    "assertCantonPartyAuthorizationSignatureAsync",
    failureMessage,
  );
  return verification.publicKeyFingerprint;
}

export function assertCantonExternalPartyAuthorizationSignature(
  input: CantonExternalPartyAuthorizationSignatureInput,
): void {
  const verification =
    createCantonExternalPartyAuthorizationVerificationRequest(input);
  const failureMessage =
    input.signatureFailureMessage ??
    "Invalid Canton external-party authorization signature.";
  const verificationResult = input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage,
  });
  assertSynchronousSignatureVerification(
    verificationResult,
    "assertCantonExternalPartyAuthorizationSignatureAsync",
    failureMessage,
  );
}

export async function assertCantonPartyAuthorizationSignatureAsync(
  input: CantonPartyAuthorizationAsyncSignatureInput,
): Promise<string> {
  const verification = createCantonPartyAuthorizationVerificationRequest(input);
  const failureMessage =
    input.signatureFailureMessage ??
    "Invalid Canton party authorization signature.";
  const verificationResult = await input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage,
  });
  assertSignatureVerificationResult(verificationResult, failureMessage);
  return verification.publicKeyFingerprint;
}

export async function assertCantonExternalPartyAuthorizationSignatureAsync(
  input: CantonExternalPartyAuthorizationAsyncSignatureInput,
): Promise<void> {
  const verification =
    createCantonExternalPartyAuthorizationVerificationRequest(input);
  const failureMessage =
    input.signatureFailureMessage ??
    "Invalid Canton external-party authorization signature.";
  const verificationResult = await input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage,
  });
  assertSignatureVerificationResult(verificationResult, failureMessage);
}

export function buildCantonPrivyStakeholderWalletExternalId(
  input: BuildCantonPrivyStakeholderWalletExternalIdInput,
): string {
  const maxLength = normalizeExternalIdMaxLength(input.maxLength);
  const namespace = normalizeExternalIdPart(
    input.namespace ?? CANTON_PRIVY_STAKEHOLDER_WALLET_EXTERNAL_ID_NAMESPACE,
    "Privy wallet external ID namespace",
  );
  const network = normalizeExternalIdPart(
    input.network,
    "Canton network identifier",
  );
  const provider = normalizeExternalIdPart(
    input.provider,
    "Canton provider identifier",
  );
  const compactOwnerId = normalizeExternalIdPart(
    input.ownerId.replace(/-/g, ""),
    "stakeholder owner identifier",
  );
  const base = `${namespace}_${network}_${provider}_${compactOwnerId}`;
  const nonce = normalizeOptionalExternalIdPart(input.nonce)?.slice(0, 12);
  if (!nonce) return base.slice(0, maxLength);

  const suffix = `_${nonce}`;
  if (suffix.length >= maxLength) {
    throw new Error(
      `Privy wallet external ID maxLength must be greater than nonce suffix length (${suffix.length}).`,
    );
  }
  return `${base.slice(0, maxLength - suffix.length)}${suffix}`;
}

export function buildCantonPrivyStakeholderWalletExternalIdCandidates(
  input: BuildCantonPrivyStakeholderWalletExternalIdCandidatesInput,
): string[] {
  const recoveryNonces =
    input.recoveryNonces ?? CANTON_PRIVY_STAKEHOLDER_WALLET_RECOVERY_NONCES;
  return [
    buildCantonPrivyStakeholderWalletExternalId(input),
    ...recoveryNonces.map((nonce) =>
      buildCantonPrivyStakeholderWalletExternalId({ ...input, nonce }),
    ),
  ];
}

export function buildCantonPrivyIdempotencyKey(
  prefix: string,
  value: string,
  maxLength = 64,
): string {
  const normalizedPrefix = normalizeExternalIdPart(
    prefix,
    "Privy idempotency key prefix",
  );
  const normalizedValue = normalizeExternalIdPart(
    value,
    "Privy idempotency key value",
  );
  return `${normalizedPrefix}_${normalizedValue}`.slice(
    0,
    Math.max(1, maxLength),
  );
}

export function getCantonPrivyWalletAuthorizationPrivateKey(
  wallet: CantonPrivyManagedWallet,
): string | null {
  const snakeCaseKey =
    wallet.authorization_context?.authorization_private_keys?.find(
      hasNonEmptyStringValue,
    );
  if (snakeCaseKey) return snakeCaseKey.trim();

  const camelCaseKey =
    wallet.authorizationContext?.authorizationPrivateKeys?.find(
      hasNonEmptyStringValue,
    );
  return camelCaseKey?.trim() ?? null;
}

export function decodeCantonPrivyStellarPublicKey(
  publicKeyOrAddress: string,
): Uint8Array {
  const value = publicKeyOrAddress.trim();
  if (isRawEd25519Hex(value)) return hexToBytes(stripHexPrefix(value));

  const base64PublicKey = decodeRawEd25519Base64(value);
  if (base64PublicKey) return base64PublicKey;

  if (!STELLAR_PUBLIC_KEY_RE.test(value)) {
    throw new Error(
      "Privy Stellar public key must be a 32-byte hex/base64 Ed25519 key or a Stellar G... address.",
    );
  }

  const decoded = base32Decode(value);
  if (decoded.length !== 35) {
    throw new Error(`Invalid Stellar public key length: ${decoded.length}.`);
  }
  if (decoded[0] !== STELLAR_ED25519_PUBLIC_KEY_VERSION_BYTE) {
    throw new Error("Stellar key is not an Ed25519 public key.");
  }

  const payload = decoded.slice(0, 33);
  const checksum = decoded[33]! | (decoded[34]! << 8);
  if (crc16Xmodem(payload) !== checksum) {
    throw new Error("Invalid Stellar public key checksum.");
  }

  return decoded.slice(1, 33);
}

export function getCantonPrivyStellarWalletPublicKeyBase64(
  wallet: CantonPrivyManagedWallet,
): string {
  const chainType = normalizePrivyWalletChainType(wallet);
  if (chainType !== null && chainType !== "stellar") {
    throw new CantonPrivyExternalPartySigningError(
      "PRIVY_STELLAR_WALLET_REQUIRED",
      "Privy managed wallet must be a Stellar wallet.",
      { walletId: privyWalletDebugId(wallet), walletChainType: chainType },
    );
  }

  const failures: string[] = [];
  const decodedKeys: Array<{ field: string; publicKey: Uint8Array }> = [];
  const publicKeySources: ReadonlyArray<
    readonly [string, string | null | undefined]
  > = [
    ["public_key", wallet.public_key ?? wallet.publicKey],
    ["address", wallet.address],
  ];
  for (const [field, source] of publicKeySources) {
    const value = source?.trim();
    if (!value) continue;
    try {
      decodedKeys.push({
        field,
        publicKey: decodeCantonPrivyStellarPublicKey(value),
      });
    } catch (error) {
      failures.push(`${field}: ${errorMessage(error)}`);
    }
  }

  const [firstKey, ...otherKeys] = decodedKeys;
  if (!firstKey) {
    throw new CantonPrivyExternalPartySigningError(
      "PRIVY_STELLAR_PUBLIC_KEY_REQUIRED",
      failures.length > 0
        ? `Privy Stellar wallet ${privyWalletDebugId(
            wallet,
          )} did not include a usable public key: ${failures.join("; ")}.`
        : `Privy Stellar wallet ${privyWalletDebugId(
            wallet,
          )} did not include a usable public key.`,
      {
        walletId: privyWalletDebugId(wallet),
        ...(chainType ? { walletChainType: chainType } : {}),
      },
    );
  }

  const mismatchedKey = otherKeys.find(
    (key) => bytesToHex(key.publicKey) !== bytesToHex(firstKey.publicKey),
  );
  if (mismatchedKey) {
    throw new CantonPrivyExternalPartySigningError(
      "PRIVY_STELLAR_PUBLIC_KEY_MISMATCH",
      `Privy wallet ${privyWalletDebugId(
        wallet,
      )} returned mismatched Stellar public keys in ${firstKey.field} and ${
        mismatchedKey.field
      }.`,
      {
        walletId: privyWalletDebugId(wallet),
        ...(chainType ? { walletChainType: chainType } : {}),
      },
    );
  }

  return bytesToBase64(firstKey.publicKey);
}

export function createCantonPrivyExternalPartySigner<
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
>(
  input: CreateCantonPrivyExternalPartySignerInput<TWallet>,
): CantonPrivyExternalPartySigner {
  const publicKeyBase64 = getCantonPrivyStellarWalletPublicKeyBase64(
    input.wallet,
  );
  const walletId =
    normalizePrivyWalletId(input.walletId) ??
    normalizePrivyWalletId(input.wallet.id);
  if (!walletId) {
    throw new CantonPrivyExternalPartySigningError(
      "PRIVY_WALLET_ID_REQUIRED",
      "Privy managed wallet ID is required to sign Canton external-party topology.",
      { walletId: privyWalletDebugId(input.wallet) },
    );
  }
  const authorizationPrivateKey =
    input.authorizationPrivateKey?.trim() ||
    getCantonPrivyWalletAuthorizationPrivateKey(input.wallet);
  const walletChainType = normalizePrivyWalletChainType(input.wallet);
  const idempotencyKeyPrefix =
    input.idempotencyKeyPrefix ??
    CANTON_PRIVY_EXTERNAL_PARTY_SIGNING_IDEMPOTENCY_PREFIX;

  return {
    walletId,
    publicKeyBase64,
    async signMultiHash(
      request: CantonPrivyExternalPartyHashSigningRequest,
    ): Promise<CantonPrivyExternalPartyHashSigningResult> {
      const multiHashHex = normalizeHexWithoutPrefix(
        request.multiHashHex,
        "Canton external-party multiHashHex",
      );
      assertCantonPartyMatchesPublicKey({
        partyId: request.partyId,
        publicKeyBase64,
        ...(request.publicKeyFingerprint !== undefined
          ? { publicKeyFingerprint: request.publicKeyFingerprint }
          : {}),
      });
      const context: CantonPrivyExternalPartySigningErrorContext = {
        walletId,
        ...(walletChainType ? { walletChainType } : {}),
        multiHashBytes: multiHashHex.length / 2,
      };
      let signature: CantonPrivyRawSignResult;
      try {
        signature = await input.wallets.rawSign(walletId, {
          params: { hash: `0x${multiHashHex}` },
          idempotency_key: buildCantonPrivyRawSignIdempotencyKey(
            idempotencyKeyPrefix,
            request.partyId,
            multiHashHex,
          ),
          ...(authorizationPrivateKey
            ? {
                authorization_context: {
                  authorization_private_keys: [authorizationPrivateKey],
                },
              }
            : {}),
        });
      } catch {
        await input.onSigningError?.(context);
        throw new CantonPrivyExternalPartySigningError(
          "PRIVY_RAW_SIGN_FAILED",
          "Privy raw_sign failed: external signing request failed.",
          context,
        );
      }

      const signatureHex = normalizePrivyRawSignSignatureHex(
        signature,
        context,
      );
      const signatureIsValid = await verifyCantonPrivyEd25519Signature({
        publicKeyBase64,
        payloadHex: multiHashHex,
        signatureHex,
      });
      if (!signatureIsValid) {
        throw new CantonPrivyExternalPartySigningError(
          "PRIVY_RAW_SIGN_INVALID_SIGNATURE",
          "Privy raw_sign returned a signature that could not be verified against the wallet public key and Canton hash.",
          context,
        );
      }

      return { signatureHex };
    },
  };
}

export async function generateCantonPrivyAuthorizationKeyPair(): Promise<CantonPrivyAuthorizationKeyPair> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "WebCrypto subtle crypto is required to create Privy wallet authorization keys.",
    );
  }

  const keyPair = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  if (!("publicKey" in keyPair) || !("privateKey" in keyPair)) {
    throw new Error("WebCrypto did not return an extractable key pair.");
  }

  const [publicKeyDer, privateKeyDer] = await Promise.all([
    subtle.exportKey("spki", keyPair.publicKey),
    subtle.exportKey("pkcs8", keyPair.privateKey),
  ]);

  return {
    publicKey: bytesToBase64(new Uint8Array(publicKeyDer)),
    privateKey: bytesToBase64(new Uint8Array(privateKeyDer)),
  };
}

export async function ensureCantonPrivyStakeholderWallet<
  TUser = unknown,
  TWallet extends CantonPrivyManagedWallet = CantonPrivyManagedWallet,
>(
  input: EnsureCantonPrivyStakeholderWalletInput<TUser, TWallet>,
): Promise<CantonPrivyStakeholderWalletOnboardingResult<TUser, TWallet>> {
  const stakeholder = normalizeStakeholderReference(input.stakeholder);
  const userIdempotencyKey = buildCantonPrivyIdempotencyKey(
    "privy_user",
    `${stakeholder.ownerId}_${stakeholder.stakeholderId}`,
  );
  const user = await resolveCantonPrivyStakeholderUser({
    stakeholder,
    idempotencyKey: userIdempotencyKey,
    ...(input.privyUserId !== undefined
      ? { privyUserId: input.privyUserId }
      : {}),
    ...(input.existingUser !== undefined
      ? { existingUser: input.existingUser }
      : {}),
    ...(input.findUser ? { findUser: input.findUser } : {}),
    ...(input.createUser ? { createUser: input.createUser } : {}),
  });
  const chainType = input.wallet?.chainType ?? "stellar";
  const displayName =
    input.wallet?.displayName?.trim() || "Canton stakeholder wallet";
  const externalIdCandidates = normalizeWalletExternalIdCandidates(
    input.wallet?.externalIds ??
      buildCantonPrivyStakeholderWalletExternalIdCandidates({
        network: input.network,
        provider: input.provider,
        ownerId: stakeholder.ownerId,
        ...(input.wallet?.recoveryNonces !== undefined
          ? { recoveryNonces: input.wallet.recoveryNonces }
          : {}),
      }),
  );
  const wallets = input.privyClient.wallets();
  const createAuthorizationKeyQuorum =
    input.wallet?.createAuthorizationKeyQuorum ?? true;
  const requireAuthorizationPrivateKey =
    input.wallet?.requireAuthorizationPrivateKey ??
    createAuthorizationKeyQuorum;

  const existingWallet = await findReusableCantonPrivyStakeholderWallet({
    wallets,
    chainType,
    externalIdCandidates,
    requireAuthorizationPrivateKey,
  });
  if (existingWallet.wallet) {
    const existingExternalId = existingWallet.externalId;
    if (!existingExternalId) {
      throw new Error("Existing Privy wallet did not include an external ID.");
    }
    return {
      stakeholder,
      user,
      wallet: createStakeholderWalletResult({
        wallet: existingWallet.wallet,
        chainType,
        externalId: existingExternalId,
        source: "existing",
        authorizationPrivateKey: existingWallet.authorizationPrivateKey,
        keyQuorumId: null,
      }),
      externalIdCandidates,
    };
  }
  if (existingWallet.strandedWalletIds.length > 0) {
    throw new Error(
      `Existing Privy wallet(s) ${existingWallet.strandedWalletIds.join(
        ", ",
      )} cannot be reused because Privy did not return authorization_private_keys; manual recovery or durable authorization-state persistence is required before retrying.`,
    );
  }

  const externalId = existingWallet.firstAvailableExternalId;
  if (!externalId) {
    throw new Error("No available Privy wallet external ID was found.");
  }

  const authorizationKeyPair =
    createAuthorizationKeyQuorum || input.wallet?.authorizationKeyPair
      ? (input.wallet?.authorizationKeyPair ??
        (await generateCantonPrivyAuthorizationKeyPair()))
      : null;
  if (requireAuthorizationPrivateKey && !authorizationKeyPair) {
    throw new Error(
      "Privy wallet authorization private key is required; enable createAuthorizationKeyQuorum or provide authorizationKeyPair.",
    );
  }
  let keyQuorumId = normalizePrivyWalletId(input.wallet?.ownerId);
  if (createAuthorizationKeyQuorum) {
    const keyQuorums = input.privyClient.keyQuorums?.();
    if (!keyQuorums) {
      throw new Error("Privy client does not expose keyQuorums().");
    }
    if (!authorizationKeyPair) {
      throw new Error("Privy wallet authorization key pair is required.");
    }
    const keyQuorum = await keyQuorums.create({
      authorization_threshold: 1,
      display_name: displayName,
      public_keys: [authorizationKeyPair.publicKey],
      user_ids: [user.id],
    });
    keyQuorumId = normalizePrivyWalletId(keyQuorum.id);
    if (!keyQuorumId) {
      throw new Error("No key quorum ID returned from Privy.");
    }
  }

  const walletCreateRequest: CantonPrivyCreateStakeholderWalletRequest = {
    chain_type: chainType,
    display_name: displayName,
    external_id: externalId,
    idempotency_key: externalId,
    ...(keyQuorumId ? { owner_id: keyQuorumId } : {}),
  };
  const createdWallet = await wallets.create(walletCreateRequest);

  return {
    stakeholder,
    user,
    wallet: createStakeholderWalletResult({
      wallet: createdWallet,
      chainType,
      externalId,
      source: "created",
      authorizationPrivateKey: authorizationKeyPair?.privateKey ?? null,
      keyQuorumId,
    }),
    externalIdCandidates,
  };
}

function extractPublicKeyFingerprintFromPartyId(partyId: string): string {
  const separatorIndex = partyId.lastIndexOf("::");
  if (separatorIndex === -1 || separatorIndex === partyId.length - 2) {
    throw new CantonPrivyServerAuthorizationError(
      "CANTON_PARTY_ID_INVALID",
      'Canton party ID must include a "::" public-key fingerprint suffix.',
    );
  }
  return partyId.slice(separatorIndex + 2);
}

function assertSynchronousSignatureVerification(
  result: unknown,
  asyncFunctionName: string,
  failureMessage: string,
): void {
  if (isPromiseLike(result)) {
    result.catch(() => undefined);
    throw new TypeError(
      `verifySignature returned a Promise; use ${asyncFunctionName} for asynchronous signature verification.`,
    );
  }
  assertSignatureVerificationResult(result, failureMessage);
}

function assertSignatureVerificationResult(
  result: unknown,
  failureMessage: string,
): void {
  if (result === false) throw new Error(failureMessage);
}

function isPromiseLike(value: unknown): value is Promise<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { readonly then?: unknown }).then === "function"
  );
}

function normalizeStakeholderReference(
  stakeholder: CantonPrivyStakeholderReference,
): CantonPrivyStakeholderReference {
  const stakeholderId = normalizePrivyUserId(stakeholder.stakeholderId);
  if (!stakeholderId) {
    throw new Error(
      "Privy stakeholder wallet onboarding requires stakeholderId.",
    );
  }
  const ownerId = normalizePrivyUserId(stakeholder.ownerId);
  if (!ownerId) {
    throw new Error("Privy stakeholder wallet onboarding requires ownerId.");
  }
  const email = stakeholder.email?.trim().toLowerCase() || null;
  const displayName = stakeholder.displayName?.trim() || null;
  return {
    stakeholderId,
    ownerId,
    ...(email ? { email } : {}),
    ...(displayName ? { displayName } : {}),
    ...(stakeholder.metadata !== undefined
      ? { metadata: stakeholder.metadata }
      : {}),
  };
}

async function resolveCantonPrivyStakeholderUser<TUser>({
  stakeholder,
  idempotencyKey,
  privyUserId,
  existingUser,
  findUser,
  createUser,
}: {
  readonly stakeholder: CantonPrivyStakeholderReference;
  readonly idempotencyKey: string;
  readonly privyUserId?: string | null;
  readonly existingUser?: TUser | null;
  readonly findUser?: (
    request: CantonPrivyStakeholderUserLookupRequest,
  ) => Promise<TUser | null | undefined>;
  readonly createUser?: (
    request: CantonPrivyStakeholderUserCreateRequest,
  ) => Promise<TUser>;
}): Promise<CantonPrivyStakeholderUserResult<TUser>> {
  const providedUserId = normalizePrivyUserId(privyUserId);
  if (providedUserId) {
    return {
      id: providedUserId,
      source: "provided",
      identity: null,
      raw: existingUser === undefined ? null : existingUser,
    };
  }

  const existingIdentity = normalizePrivyUserIdentity(existingUser);
  if (existingIdentity) {
    return {
      id: existingIdentity.id,
      source: "provided",
      identity: existingIdentity,
      raw: existingUser === undefined ? null : existingUser,
    };
  }

  const request = { stakeholder, idempotencyKey };
  if (findUser) {
    const foundUser = await findUser(request);
    const foundIdentity = normalizePrivyUserIdentity(foundUser);
    if (foundIdentity) {
      return {
        id: foundIdentity.id,
        source: "found",
        identity: foundIdentity,
        raw: foundUser === undefined ? null : foundUser,
      };
    }
  }

  if (createUser) {
    const createdUser = await createUser(request);
    const createdIdentity = normalizePrivyUserIdentity(createdUser);
    if (!createdIdentity) {
      throw new Error("Created Privy user did not include a usable user ID.");
    }
    return {
      id: createdIdentity.id,
      source: "created",
      identity: createdIdentity,
      raw: createdUser,
    };
  }

  throw new Error(
    "Privy stakeholder wallet onboarding requires a Privy user ID, existing Privy user, findUser callback, or createUser callback.",
  );
}

async function findReusableCantonPrivyStakeholderWallet<
  TWallet extends CantonPrivyManagedWallet,
>({
  wallets,
  chainType,
  externalIdCandidates,
  requireAuthorizationPrivateKey,
}: {
  readonly wallets: CantonPrivyStakeholderWalletsApi<TWallet>;
  readonly chainType: CantonPrivyManagedWalletChainType;
  readonly externalIdCandidates: readonly string[];
  readonly requireAuthorizationPrivateKey: boolean;
}): Promise<{
  readonly wallet: TWallet | null;
  readonly externalId: string | null;
  readonly authorizationPrivateKey: string | null;
  readonly firstAvailableExternalId: string | null;
  readonly strandedWalletIds: readonly string[];
}> {
  let firstAvailableExternalId: string | null = null;
  const strandedWalletIds: string[] = [];
  for (const externalId of externalIdCandidates) {
    const wallet = await findExistingCantonPrivyStakeholderWallet({
      wallets,
      chainType,
      externalId,
    });
    if (!wallet) {
      firstAvailableExternalId ??= externalId;
      continue;
    }

    const authorizationPrivateKey =
      getCantonPrivyWalletAuthorizationPrivateKey(wallet);
    if (!requireAuthorizationPrivateKey || authorizationPrivateKey) {
      return {
        wallet,
        externalId,
        authorizationPrivateKey,
        firstAvailableExternalId,
        strandedWalletIds,
      };
    }

    strandedWalletIds.push(
      normalizePrivyWalletId(wallet.id) ??
        normalizePrivyWalletExternalId(
          wallet.external_id ?? wallet.externalId,
        ) ??
        externalId,
    );
  }

  return {
    wallet: null,
    externalId: null,
    authorizationPrivateKey: null,
    firstAvailableExternalId,
    strandedWalletIds,
  };
}

async function findExistingCantonPrivyStakeholderWallet<
  TWallet extends CantonPrivyManagedWallet,
>({
  wallets,
  chainType,
  externalId,
}: {
  readonly wallets: CantonPrivyStakeholderWalletsApi<TWallet>;
  readonly chainType: CantonPrivyManagedWalletChainType;
  readonly externalId: string;
}): Promise<TWallet | null> {
  if (!wallets.list) return null;
  const listedWallets = wallets.list({
    chain_type: chainType,
    external_id: externalId,
  });
  for await (const wallet of toAsyncIterable(await listedWallets)) {
    const identity = normalizePrivyWalletIdentity(wallet);
    if (!identity) continue;
    if (identity.external_id !== externalId) continue;
    if (identity.chain_type != null && identity.chain_type !== chainType) {
      continue;
    }
    return wallet;
  }
  return null;
}

function createStakeholderWalletResult<
  TWallet extends CantonPrivyManagedWallet,
>({
  wallet,
  chainType,
  externalId,
  source,
  authorizationPrivateKey,
  keyQuorumId,
}: {
  readonly wallet: TWallet;
  readonly chainType: CantonPrivyManagedWalletChainType;
  readonly externalId: string;
  readonly source: CantonPrivyStakeholderWalletSource;
  readonly authorizationPrivateKey: string | null;
  readonly keyQuorumId: string | null;
}): CantonPrivyStakeholderWalletResult<TWallet> {
  const identity = normalizePrivyWalletIdentity(wallet);
  const id = identity?.id ?? normalizePrivyWalletId(wallet.id);
  if (!id) {
    throw new Error("Privy wallet did not include a usable wallet ID.");
  }
  return {
    id,
    address: identity?.address ?? null,
    chainType,
    externalId,
    source,
    identity: identity ?? {
      id,
      address: null,
      chain_type: chainType,
      external_id: externalId,
    },
    authorizationPrivateKey,
    keyQuorumId,
    raw: wallet,
  };
}

function normalizeWalletExternalIdCandidates(
  externalIds: readonly string[],
): string[] {
  const normalized = externalIds
    .map((externalId) => normalizePrivyWalletExternalId(externalId))
    .filter((externalId): externalId is string => externalId !== null);
  return [...new Set(normalized)];
}

async function* toAsyncIterable<T>(
  value: CantonPrivyStakeholderWalletListResponse<T>,
): AsyncIterable<T> {
  if (isAsyncIterable(value)) {
    for await (const item of value) yield item;
    return;
  }
  for (const item of value) yield item;
}

function isAsyncIterable<T>(value: unknown): value is AsyncIterable<T> {
  return (
    value !== null && typeof value === "object" && Symbol.asyncIterator in value
  );
}

function privyWalletDebugId(wallet: CantonPrivyManagedWallet): string {
  return (
    normalizePrivyWalletId(wallet.id) ??
    normalizePrivyWalletExternalId(wallet.external_id ?? wallet.externalId) ??
    "unknown"
  );
}

function normalizePrivyWalletChainType(
  wallet: CantonPrivyManagedWallet,
): string | null {
  const chainType = (wallet.chain_type ?? wallet.chainType)?.trim();
  return chainType ? chainType.toLowerCase() : null;
}

function stripHexPrefix(value: string): string {
  return value.startsWith("0x") || value.startsWith("0X")
    ? value.slice(2)
    : value;
}

function isRawEd25519Hex(value: string): boolean {
  return /^[0-9a-fA-F]{64}$/.test(stripHexPrefix(value));
}

function decodeRawEd25519Base64(value: string): Uint8Array | null {
  if (!BASE64_RE.test(value) || value.length < 43) return null;
  try {
    const bytes = base64ToBytes(value);
    return bytes.length === 32 ? bytes : null;
  } catch {
    return null;
  }
}

function base32Decode(value: string): Uint8Array {
  let buffer = 0;
  let bits = 0;
  const bytes: number[] = [];

  for (const char of value.toUpperCase()) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) throw new Error("Invalid base32 character.");
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }

  return Uint8Array.from(bytes);
}

function crc16Xmodem(bytes: Uint8Array): number {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc & 0xffff;
}

function normalizeHexWithoutPrefix(value: string, label: string): string {
  const normalized = stripHexPrefix(value.trim()).toLowerCase();
  if (!/^[0-9a-f]+$/.test(normalized) || normalized.length % 2 !== 0) {
    throw new Error(`${label} must be an even-length hex string.`);
  }
  return normalized;
}

function normalizePrivyRawSignSignatureHex(
  signature: CantonPrivyRawSignResult,
  context: CantonPrivyExternalPartySigningErrorContext,
): string {
  const signatureHex = normalizeHexWithoutPrefix(
    signature.signature,
    "Privy raw_sign signature",
  );
  if (signatureHex.length !== 128) {
    throw new CantonPrivyExternalPartySigningError(
      "PRIVY_RAW_SIGN_INVALID_SIGNATURE",
      "Privy raw_sign must return a 64-byte Ed25519 signature.",
      context,
    );
  }
  return signatureHex;
}

function buildCantonPrivyRawSignIdempotencyKey(
  prefix: string,
  partyId: string,
  multiHashHex: string,
): string {
  const normalizedPrefix = normalizeExternalIdPart(
    prefix,
    "Privy idempotency key prefix",
  ).slice(0, 15);
  const payloadDigest = hashCantonAuthorizationPayload({
    multiHashHex,
    partyId,
  });
  return `${normalizedPrefix}_${payloadDigest.slice(
    0,
    64 - normalizedPrefix.length - 1,
  )}`;
}

async function verifyCantonPrivyEd25519Signature(input: {
  readonly publicKeyBase64: string;
  readonly payloadHex: string;
  readonly signatureHex: string;
}): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return false;

  try {
    const publicKey = await subtle.importKey(
      "raw",
      toArrayBuffer(base64ToBytes(input.publicKeyBase64)),
      "Ed25519",
      false,
      ["verify"],
    );
    return await subtle.verify(
      "Ed25519",
      publicKey,
      toArrayBuffer(hexToBytes(input.signatureHex)),
      toArrayBuffer(hexToBytes(input.payloadHex)),
    );
  } catch {
    return false;
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function normalizeExternalIdPart(value: string, label: string): string {
  const normalized = value.trim().replace(/[^A-Za-z0-9_-]+/g, "_");
  if (!normalized) throw new Error(`${label} is required.`);
  return normalized;
}

function normalizeExternalIdMaxLength(value: number | undefined): number {
  const maxLength =
    value ?? CANTON_PRIVY_STAKEHOLDER_WALLET_EXTERNAL_ID_MAX_LENGTH;
  if (!Number.isSafeInteger(maxLength) || maxLength < 1) {
    throw new Error(
      "Privy wallet external ID maxLength must be a positive safe integer.",
    );
  }
  return maxLength;
}

function normalizeOptionalExternalIdPart(
  value: string | null | undefined,
): string | null {
  const normalized = value?.trim().replace(/[^A-Za-z0-9_-]+/g, "_") ?? "";
  return normalized ? normalized : null;
}

function hasNonEmptyStringValue(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}
