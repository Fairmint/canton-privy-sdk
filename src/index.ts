import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";

export type CantonWalletChainType = "solana" | "stellar";

export interface CantonPrivySigningUiOptions {
  readonly buttonText: string;
  readonly description: string;
  readonly isCancellable: boolean;
  readonly showWalletUIs: boolean;
  readonly title: string;
}

export type CantonPrivySigningUiOptionsOverride =
  Partial<CantonPrivySigningUiOptions>;

export interface CantonPrivyWalletCandidate {
  readonly address: string;
  readonly chainType: CantonWalletChainType;
  readonly publicKeyBase64: string | null;
  readonly label?: string | null;
  readonly signHashHex?: (
    hashHex: string,
    uiOptions?: CantonPrivySigningUiOptionsOverride,
  ) => Promise<string>;
  readonly exportWallet?: () => Promise<void>;
}

export interface PrivyCantonSession {
  readonly ready: boolean;
  readonly authenticated: boolean;
  readonly userLabel: string | null;
  readonly wallets: readonly CantonPrivyWalletCandidate[];
  readonly getAccessToken: () => Promise<string | null>;
  readonly login: () => void;
  readonly logout: () => Promise<void>;
}

export interface SolanaPrivyWallet {
  readonly address: string;
  readonly standardWallet?: { readonly name?: string | null };
}

export type CantonPrivySignatureValue =
  | Uint8Array
  | ArrayBuffer
  | readonly number[]
  | string;

export interface CantonPrivySignatureResult {
  readonly signature: CantonPrivySignatureValue;
}

export interface SolanaPrivySignMessageInput<
  TWallet extends SolanaPrivyWallet,
> {
  readonly message: Uint8Array;
  readonly options?: {
    readonly uiOptions?: CantonPrivySigningUiOptionsOverride;
  };
  readonly wallet: TWallet;
}

export type SolanaPrivySignMessage<TWallet extends SolanaPrivyWallet> = (
  input: SolanaPrivySignMessageInput<TWallet>,
) => Promise<CantonPrivySignatureResult>;

export interface CantonAuthorizationMessageInput {
  readonly action: string;
  readonly provider: string;
  readonly network: string;
  readonly userId: string;
  readonly privyId: string;
  readonly payload?: unknown;
  readonly messageTitle?: string;
}

export interface CantonPartyAuthorizationMessageInput extends CantonAuthorizationMessageInput {
  readonly partyId: string;
}

export interface CantonExternalPartyAuthorizationMessageInput extends CantonAuthorizationMessageInput {
  readonly externalParty: string;
}

export type CantonWalletPartyAuthorizationAction =
  | "active-contracts"
  | "balance"
  | "cc-transfer-prepare"
  | "cc-transfer-submit"
  | "provider-transfer-prepare"
  | "provider-transfer-submit"
  | "transfer-preapproval-prepare"
  | "transfer-preapproval-submit";

export type CantonWalletExternalPartyAuthorizationAction =
  | "external-party-prepare"
  | "external-party-submit";

export type CantonWalletPartySource = "stored" | "canton" | "stored+canton";

export interface CantonStoredWalletParty {
  readonly partyId: string;
  readonly createdAt?: string | null;
}

export interface CantonRecoveredWalletParty {
  readonly partyId: string;
  readonly publicKeyFingerprint: string;
  readonly source: CantonWalletPartySource;
  readonly createdAt: string | null;
}

export interface CantonRecoveredWalletPartiesResult {
  readonly publicKeyFingerprint: string;
  readonly parties: readonly CantonRecoveredWalletParty[];
}

export interface ChooseRecoveredCantonWalletPartyOptions {
  readonly partyPrefix?: string | null;
}

export interface RecoverCantonWalletPartiesOptions {
  readonly publicKeyFingerprint: string;
  readonly storedWallets: readonly CantonStoredWalletParty[];
  readonly cantonPartyIds: readonly string[];
}

export interface CreateSolanaPrivyCantonWalletCandidateOptions {
  readonly defaultUiOptions?: CantonPrivySigningUiOptionsOverride;
  readonly label?: string | null;
  readonly signingTimeoutMs?: number;
}

export type CantonPrivySigningMode = "prompt" | "auto";

export interface CreateSolanaPrivyCantonWalletCandidateForModeOptions extends CreateSolanaPrivyCantonWalletCandidateOptions {
  readonly signingMode?: CantonPrivySigningMode;
}

export interface ChooseCantonSigningWalletOptions {
  readonly registeredPublicKeyBase64?: string | null;
  readonly preferredChainType?: CantonWalletChainType;
}

export interface CreateCantonPartyIdPrefixHintOptions {
  readonly label?: string | null;
  readonly walletAddress?: string | null;
  readonly namespace?: string | null;
  readonly fallback?: string;
  readonly maxLength?: number;
}

export interface NormalizeCantonCcAmountOptions {
  readonly failureMessage?: string;
  readonly maxAmount?: string;
  readonly maxAmountFailureMessage?: string;
}

export interface PrivyLinkedSolanaWalletAccount {
  readonly type: "wallet";
  readonly address: string;
  readonly chain_type?: "solana";
  readonly chainType?: "solana";
  readonly [key: string]: unknown;
}

export interface CantonPrivyNormalizedIdentity {
  readonly id: string;
  readonly linked_accounts: readonly unknown[];
  readonly custom_metadata?: unknown;
}

export interface CantonPrivyNormalizedWalletIdentity {
  readonly id: string | null;
  readonly address: string | null;
  readonly chain_type: string | null;
  readonly external_id: string | null;
  readonly public_key?: string | null;
}

export interface CreateCantonPrivyAuthHeadersInput {
  readonly accessToken: string | null | undefined;
  readonly identityToken?: string | null | undefined;
}

export type CantonPrivyAuthHeaders = Record<string, string>;

export interface CantonPrivySigningWalletCandidate extends CantonPrivyWalletCandidate {
  readonly publicKeyBase64: string;
  readonly signHashHex: (
    hashHex: string,
    uiOptions?: CantonPrivySigningUiOptionsOverride,
  ) => Promise<string>;
}

export interface CantonPrivyHashSignature {
  readonly publicKeyBase64: string;
  readonly signatureBase64: string;
}

export const PRIVY_SIGNING_TIMEOUT_MS = 30_000;
export const DEFAULT_CANTON_PRIVY_SIGNING_UI_OPTIONS: CantonPrivySigningUiOptions =
  {
    buttonText: "Approve signature",
    description:
      "This signature will be used only for the current Canton action.",
    isCancellable: true,
    showWalletUIs: true,
    title: "Approve Canton signature",
  };

export const CANTON_PRIVY_AUTO_SIGN_UI_OPTIONS: CantonPrivySigningUiOptionsOverride =
  {
    showWalletUIs: false,
  };

export const CANTON_PRIVY_INTEGRATION_REQUIREMENTS: readonly string[] = [
  "Use the Privy browser session to authenticate application requests.",
  "Send the backend only public keys, prepared Canton hashes, and user-approved signatures.",
  "Use Privy Solana signMessage prompts for Ed25519 signatures over prepared Canton hashes.",
  "Never export private keys or perform unattended signing on the backend.",
];

export const CANTON_PRIVY_ACCESS_TOKEN_HEADER = "x-privy-access-token";
export const CANTON_PRIVY_IDENTITY_TOKEN_HEADER = "privy-id-token";

export const CANTON_BACKEND_INTEGRATION_REQUIREMENTS: readonly string[] = [
  "Prepare Canton topology transactions and interactive submissions server-side.",
  "Return the exact hash bytes that the Privy wallet must sign.",
  "Verify submitted public keys are linked to the authenticated Privy identity.",
  "Submit only fresh user-approved signatures for the prepared Canton work.",
];

export const CANTON_WALLET_BACKEND_OPERATIONS: readonly string[] = [
  "session",
  "connectedSynchronizers",
  "externalPartyPrepare",
  "externalPartySubmit",
  "parties",
  "ccTransferPrepare",
  "ccTransferSubmit",
  "providerTransferPrepare",
  "providerTransferSubmit",
  "transferPreapprovalPrepare",
  "transferPreapprovalSubmit",
  "providerBalance",
  "activeContracts",
  "balance",
];

export interface CantonWalletReferencePattern {
  readonly name: string;
  readonly detail: string;
}

export const CANTON_WALLET_REFERENCE_PATTERNS: readonly CantonWalletReferencePattern[] =
  [
    {
      name: "Manual onboarding",
      detail:
        "Authenticate with Privy first, then explicitly register a Canton wallet after the user signs.",
    },
    {
      name: "SDK-backed backend bridge",
      detail:
        "Application routes should map configured Canton credentials and construct Canton SDK clients server-side.",
    },
    {
      name: "Prepared transaction signing",
      detail:
        "Prepare a Canton transaction on the backend, ask Privy to sign the returned hash, and submit only that signature.",
    },
    {
      name: "Registered signer matching",
      detail:
        "Prefer the wallet whose public key matches the Canton party record to avoid bad signatures.",
    },
    {
      name: "Read-only wallet views",
      detail:
        "Wallet views can use application routes backed by Canton clients without asking for signing approval.",
    },
  ];

export const CANTON_CC_AMOUNT_PATTERN = /^(?:0|[1-9]\d{0,8})(?:\.\d{1,6})?$/;

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const CANTON_AUTHORIZATION_MESSAGE_TITLE = "Canton wallet authorization";
const CANTON_PUBLIC_KEY_FINGERPRINT_HASH_PURPOSE = 12;
const CANTON_SHA256_MULTIHASH_PREFIX_HEX = "1220";
const ED25519_DER_X509_PREFIX_HEX = "302a300506032b6570032100";

export function buildCantonPartyAuthorizationMessage(
  input: CantonPartyAuthorizationMessageInput,
): string {
  return buildCantonAuthorizationMessage(input, [`party:${input.partyId}`]);
}

export function buildCantonExternalPartyAuthorizationMessage(
  input: CantonExternalPartyAuthorizationMessageInput,
): string {
  return buildCantonAuthorizationMessage(input, [
    `externalParty:${input.externalParty}`,
  ]);
}

export function hashCantonPartyAuthorizationPayload(payload: unknown): string {
  return hashCantonAuthorizationPayload(payload);
}

export function hashCantonAuthorizationPayload(payload: unknown): string {
  return bytesToHex(
    sha256(utf8ToBytes(canonicalizeCantonAuthorizationPayload(payload))),
  );
}

export function canonicalizeCantonAuthorizationPayload(
  payload: unknown,
): string {
  return JSON.stringify(normalizeCantonAuthorizationPayload(payload));
}

export function normalizeBase64Key(
  value: string | null | undefined,
): string | null {
  const normalized = value?.replace(/\s/g, "").replace(/=+$/, "") ?? "";
  if (normalized.length === 0) return null;
  return /^[A-Za-z0-9+/_-]+$/.test(normalized) ? normalized : null;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let output = "";
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index] ?? 0;
    const second = bytes[index + 1];
    const third = bytes[index + 2];
    const triple = (first << 16) | ((second ?? 0) << 8) | (third ?? 0);

    output += BASE64_ALPHABET[(triple >> 18) & 0x3f];
    output += BASE64_ALPHABET[(triple >> 12) & 0x3f];
    output +=
      second === undefined ? "=" : BASE64_ALPHABET[(triple >> 6) & 0x3f];
    output += third === undefined ? "=" : BASE64_ALPHABET[triple & 0x3f];
  }
  return output;
}

export function normalizePrivySignatureResult(result: unknown): string {
  return bytesToBase64(normalizePrivySignatureResultBytes(result));
}

export function normalizePrivySignatureResultBytes(
  result: unknown,
): Uint8Array {
  if (isRecord(result) && "signature" in result) {
    return normalizePrivySignatureResultBytes(result.signature);
  }
  if (result instanceof Uint8Array) return result;
  if (result instanceof ArrayBuffer) return new Uint8Array(result);
  if (Array.isArray(result)) {
    if (
      result.every(
        (value) =>
          typeof value === "number" &&
          Number.isInteger(value) &&
          value >= 0 &&
          value <= 255,
      )
    ) {
      return Uint8Array.from(result);
    }
  }
  if (typeof result === "string") {
    return base64ToBytes(result);
  }
  throw new Error("Privy signature result did not include signature bytes.");
}

export function base64ToBytes(value: string): Uint8Array {
  const withoutWhitespace = value.replace(/\s/g, "");
  const normalized = withoutWhitespace.replace(/-/g, "+").replace(/_/g, "/");
  if (normalized.length === 0) return new Uint8Array();
  if (/[^A-Za-z0-9+/=]/.test(normalized)) {
    throw new Error("Expected a base64-encoded value.");
  }

  const firstPaddingIndex = normalized.indexOf("=");
  if (
    firstPaddingIndex !== -1 &&
    !/^=+$/.test(normalized.slice(firstPaddingIndex)) &&
    firstPaddingIndex < normalized.length
  ) {
    throw new Error("Expected base64 padding only at the end of the value.");
  }

  const unpadded = normalized.replace(/=+$/, "");
  if (unpadded.length % 4 === 1) {
    throw new Error("Expected a valid base64-encoded value.");
  }

  const padded = unpadded.padEnd(
    unpadded.length + ((4 - (unpadded.length % 4)) % 4),
    "=",
  );
  const bytes: number[] = [];
  for (let index = 0; index < padded.length; index += 4) {
    const first = base64CharToValue(padded[index]);
    const second = base64CharToValue(padded[index + 1]);
    const third =
      padded[index + 2] === "=" ? 0 : base64CharToValue(padded[index + 2]);
    const fourth =
      padded[index + 3] === "=" ? 0 : base64CharToValue(padded[index + 3]);
    const triple = (first << 18) | (second << 12) | (third << 6) | fourth;

    bytes.push((triple >> 16) & 0xff);
    if (padded[index + 2] !== "=") bytes.push((triple >> 8) & 0xff);
    if (padded[index + 3] !== "=") bytes.push(triple & 0xff);
  }
  return Uint8Array.from(bytes);
}

export function deriveCantonEd25519PublicKeyFingerprint(
  publicKeyBase64: string,
): string {
  const rawPublicKey = extractRawEd25519PublicKey(publicKeyBase64);
  const purpose = new Uint8Array(4);
  new DataView(purpose.buffer).setInt32(
    0,
    CANTON_PUBLIC_KEY_FINGERPRINT_HASH_PURPOSE,
    false,
  );
  const payload = new Uint8Array(purpose.length + rawPublicKey.length);
  payload.set(purpose);
  payload.set(rawPublicKey, purpose.length);
  return `${CANTON_SHA256_MULTIHASH_PREFIX_HEX}${bytesToHex(sha256(payload))}`;
}

export function extractRawEd25519PublicKey(
  publicKeyBase64: string,
): Uint8Array {
  const publicKey = base64ToBytes(publicKeyBase64);
  if (publicKey.length === 32) return publicKey;
  const derPrefix = hexToBytes(ED25519_DER_X509_PREFIX_HEX);
  if (
    publicKey.length === derPrefix.length + 32 &&
    startsWithBytes(publicKey, derPrefix)
  ) {
    return publicKey.slice(derPrefix.length);
  }
  throw new Error(
    `Ed25519 public keys must decode to 32 raw bytes or 44 DER-wrapped bytes; got ${String(publicKey.length)}.`,
  );
}

export function ed25519PublicKeyToDerX509Base64(
  publicKeyBase64: string,
): string {
  const rawPublicKey = extractRawEd25519PublicKey(publicKeyBase64);
  const derPrefix = hexToBytes(ED25519_DER_X509_PREFIX_HEX);
  const derPublicKey = new Uint8Array(derPrefix.length + rawPublicKey.length);
  derPublicKey.set(derPrefix);
  derPublicKey.set(rawPublicKey, derPrefix.length);
  return bytesToBase64(derPublicKey);
}

export function normalizeEd25519PublicKeyBase64(
  publicKeyBase64: string,
): string {
  return bytesToBase64(extractRawEd25519PublicKey(publicKeyBase64));
}

export async function withPrivySigningTimeout<T>(
  signaturePromise: Promise<T>,
  timeoutMs = PRIVY_SIGNING_TIMEOUT_MS,
): Promise<T> {
  let timeoutId: ReturnType<typeof setTimeout> | null = null;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timeoutId = setTimeout(() => {
      reject(
        new Error(
          "Privy signing did not complete. Check for the Privy prompt, approve or cancel it, then retry.",
        ),
      );
    }, timeoutMs);
  });

  try {
    return await Promise.race([signaturePromise, timeoutPromise]);
  } finally {
    if (timeoutId) clearTimeout(timeoutId);
  }
}

export function createCantonPrivyAuthHeaders(
  input: CreateCantonPrivyAuthHeadersInput,
): CantonPrivyAuthHeaders {
  const accessToken = input.accessToken?.trim();
  if (!accessToken) {
    throw new Error("Privy access token is required for Canton wallet routes.");
  }
  const identityToken = input.identityToken?.trim();
  return {
    [CANTON_PRIVY_ACCESS_TOKEN_HEADER]: accessToken,
    ...(identityToken
      ? { [CANTON_PRIVY_IDENTITY_TOKEN_HEADER]: identityToken }
      : {}),
  };
}

export function hexToBytes(hex: string): Uint8Array {
  const normalized = hex.trim();
  if (!/^[0-9a-fA-F]+$/.test(normalized) || normalized.length % 2 !== 0) {
    throw new Error("Expected an even-length hex string.");
  }
  const bytes = new Uint8Array(normalized.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(
      normalized.slice(index * 2, index * 2 + 2),
      16,
    );
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function base58ToBytes(value: string): Uint8Array {
  const normalized = value.trim();
  if (!normalized) {
    throw new Error("Expected a base58-encoded Solana address.");
  }

  let leadingZeroCount = 0;
  while (
    leadingZeroCount < normalized.length &&
    normalized[leadingZeroCount] === "1"
  ) {
    leadingZeroCount += 1;
  }
  if (leadingZeroCount === normalized.length) {
    return new Uint8Array(leadingZeroCount);
  }

  let decoded = 0n;
  for (const char of normalized.slice(leadingZeroCount)) {
    const charIndex = BASE58_ALPHABET.indexOf(char);
    if (charIndex === -1) {
      throw new Error("Expected a base58-encoded Solana address.");
    }
    decoded = decoded * 58n + BigInt(charIndex);
  }

  return new Uint8Array([
    ...new Array(leadingZeroCount).fill(0),
    ...bigintToBytes(decoded),
  ]);
}

export function bytesToBase58(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";

  let leadingZeroCount = 0;
  while (leadingZeroCount < bytes.length && bytes[leadingZeroCount] === 0) {
    leadingZeroCount += 1;
  }

  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) + BigInt(byte);
  }

  let encoded = "";
  while (value > 0n) {
    const remainder = Number(value % 58n);
    encoded = `${BASE58_ALPHABET[remainder]}${encoded}`;
    value /= 58n;
  }

  return `${"1".repeat(leadingZeroCount)}${encoded}`;
}

export function solanaAddressToPublicKeyBase64(address: string): string {
  const decodedPublicKey = base58ToBytes(address);
  if (decodedPublicKey.length !== 32) {
    throw new Error(
      `Solana public keys must decode to exactly 32 bytes; got ${String(decodedPublicKey.length)}.`,
    );
  }
  return bytesToBase64(decodedPublicKey);
}

export function publicKeyBase64ToSolanaAddress(
  publicKeyBase64: string,
): string {
  return bytesToBase58(extractRawEd25519PublicKey(publicKeyBase64));
}

export const deriveSolanaAddressFromEd25519PublicKeyBase64 =
  publicKeyBase64ToSolanaAddress;

export function createSolanaPrivyCantonWalletCandidate<
  TWallet extends SolanaPrivyWallet,
>(
  wallet: TWallet,
  signMessage: SolanaPrivySignMessage<TWallet>,
  options?: CreateSolanaPrivyCantonWalletCandidateOptions,
): CantonPrivyWalletCandidate {
  return {
    address: wallet.address,
    chainType: "solana",
    publicKeyBase64: solanaAddressToPublicKeyBase64(wallet.address),
    label: options?.label ?? wallet.standardWallet?.name ?? "Solana wallet",
    signHashHex: async (hashHex, uiOptions) => {
      const signatureResult = await withPrivySigningTimeout(
        signMessage({
          message: hexToBytes(hashHex),
          options: {
            uiOptions: {
              ...DEFAULT_CANTON_PRIVY_SIGNING_UI_OPTIONS,
              ...options?.defaultUiOptions,
              ...uiOptions,
            },
          },
          wallet,
        }),
        options?.signingTimeoutMs,
      );
      return normalizePrivySignatureResult(signatureResult);
    },
  };
}

export function createSolanaPrivyCantonWalletCandidateForMode<
  TWallet extends SolanaPrivyWallet,
>(
  wallet: TWallet,
  signMessage: SolanaPrivySignMessage<TWallet>,
  options?: CreateSolanaPrivyCantonWalletCandidateForModeOptions,
): CantonPrivyWalletCandidate {
  const signingMode = options?.signingMode ?? "prompt";
  const defaultUiOptions =
    signingMode === "auto"
      ? { ...CANTON_PRIVY_AUTO_SIGN_UI_OPTIONS, ...options?.defaultUiOptions }
      : options?.defaultUiOptions;
  const candidateOptions: CreateSolanaPrivyCantonWalletCandidateOptions = {
    ...(defaultUiOptions !== undefined ? { defaultUiOptions } : {}),
    ...(options?.label !== undefined ? { label: options.label } : {}),
    ...(options?.signingTimeoutMs !== undefined
      ? { signingTimeoutMs: options.signingTimeoutMs }
      : {}),
  };

  return createSolanaPrivyCantonWalletCandidate(
    wallet,
    signMessage,
    candidateOptions,
  );
}

export function getCantonPrivySigningStatus(
  action: string,
  signingMode: CantonPrivySigningMode,
): string {
  return signingMode === "auto"
    ? `Auto-signing ${action} with the logged-in Privy wallet.`
    : `Open Privy to approve ${action}.`;
}

export function chooseCantonSigningWallet(
  wallets: readonly CantonPrivyWalletCandidate[],
  options?: ChooseCantonSigningWalletOptions,
): CantonPrivyWalletCandidate | null {
  const signingWallets = wallets.filter(hasCantonSigningMaterial);
  const registeredPublicKey = options?.registeredPublicKeyBase64;
  const hasRegisteredPublicKey =
    registeredPublicKey != null && registeredPublicKey.trim().length > 0;
  const registeredKey = normalizeBase64Key(registeredPublicKey);
  if (hasRegisteredPublicKey && !registeredKey) return null;

  if (registeredKey) {
    const matchedWallets = signingWallets.filter(
      (wallet) => normalizeBase64Key(wallet.publicKeyBase64) === registeredKey,
    );
    return singleItemOrNull(matchedWallets);
  }

  if (options?.preferredChainType) {
    const preferredWallets = signingWallets.filter(
      (wallet) => wallet.chainType === options.preferredChainType,
    );
    return singleItemOrNull(preferredWallets);
  }

  return singleItemOrNull(signingWallets);
}

export function assertCantonSigningWallet(
  wallet: CantonPrivyWalletCandidate | null | undefined,
  failureMessage = "Select a Canton signing wallet before continuing.",
): CantonPrivySigningWalletCandidate {
  if (!wallet || !hasCantonSigningMaterial(wallet)) {
    throw new Error(failureMessage);
  }
  return wallet as CantonPrivySigningWalletCandidate;
}

export async function signCantonHashWithPrivy(
  wallet: CantonPrivyWalletCandidate | null | undefined,
  hashHex: string,
  uiOptions?: CantonPrivySigningUiOptionsOverride,
): Promise<CantonPrivyHashSignature> {
  const signingWallet = assertCantonSigningWallet(wallet);
  return {
    publicKeyBase64: signingWallet.publicKeyBase64,
    signatureBase64: await signingWallet.signHashHex(hashHex, uiOptions),
  };
}

export function createCantonPartyIdPrefixHint(
  options: CreateCantonPartyIdPrefixHintOptions,
): string {
  const namespace = normalizeIdentifierPart(options.namespace);
  const fallback = normalizeIdentifierPart(options.fallback) || "privy-demo";
  const base =
    normalizeIdentifierPart(options.walletAddress) ||
    normalizeIdentifierPart(options.label) ||
    fallback;
  const maxLength = Math.max(1, options.maxLength ?? 80);
  const hint = namespace ? `${namespace}-${base}` : base;
  return hint.slice(0, maxLength);
}

export function getCantonPartyIdPrefixError(value: string): string | null {
  return value.includes("::")
    ? 'Party ID prefix cannot include the reserved "::" separator.'
    : null;
}

export function normalizeCantonPartyIdPrefix(value: string): string {
  const prefix = value.trim();
  if (!prefix) {
    throw new Error(
      "Enter a Party ID prefix before creating the Canton party.",
    );
  }
  const error = getCantonPartyIdPrefixError(prefix);
  if (error) throw new Error(error);
  return prefix;
}

export function extractCantonPartyIdPrefix(partyId: string): string | null {
  const separatorIndex = partyId.indexOf("::");
  if (separatorIndex <= 0) return null;
  return partyId.slice(0, separatorIndex);
}

export function extractCantonPartyIdPublicKeyFingerprint(
  partyId: string,
): string | null {
  const separatorIndex = partyId.lastIndexOf("::");
  if (separatorIndex === -1 || separatorIndex === partyId.length - 2) {
    return null;
  }
  return partyId.slice(separatorIndex + 2);
}

export function buildCantonPartyId(
  prefix: string,
  publicKeyFingerprint: string,
): string {
  return `${prefix.trim()}::${publicKeyFingerprint}`;
}

export function recoverCantonWalletParties(
  options: RecoverCantonWalletPartiesOptions,
): CantonRecoveredWalletParty[] {
  const byPartyId = new Map<string, CantonRecoveredWalletParty>();

  for (const wallet of options.storedWallets) {
    const partyId = wallet.partyId.trim();
    if (!partyId) continue;
    const publicKeyFingerprint =
      extractCantonPartyIdPublicKeyFingerprint(partyId);
    if (!publicKeyFingerprint) continue;
    byPartyId.set(partyId, {
      partyId,
      publicKeyFingerprint,
      source: "stored",
      createdAt: wallet.createdAt ?? null,
    });
  }

  for (const partyId of options.cantonPartyIds) {
    const normalizedPartyId = partyId.trim();
    if (!normalizedPartyId) continue;
    const publicKeyFingerprint =
      extractCantonPartyIdPublicKeyFingerprint(normalizedPartyId);
    if (!publicKeyFingerprint) continue;
    const existing = byPartyId.get(normalizedPartyId);
    if (existing) {
      byPartyId.set(normalizedPartyId, {
        ...existing,
        source: "stored+canton",
      });
      continue;
    }
    byPartyId.set(normalizedPartyId, {
      partyId: normalizedPartyId,
      publicKeyFingerprint,
      source: "canton",
      createdAt: null,
    });
  }

  return [...byPartyId.values()].sort((left, right) => {
    if (left.publicKeyFingerprint === options.publicKeyFingerprint) {
      if (right.publicKeyFingerprint !== options.publicKeyFingerprint) {
        return -1;
      }
    } else if (right.publicKeyFingerprint === options.publicKeyFingerprint) {
      return 1;
    }
    return left.partyId.localeCompare(right.partyId);
  });
}

export function chooseRecoveredCantonWalletParty(
  result: CantonRecoveredWalletPartiesResult,
  options: ChooseRecoveredCantonWalletPartyOptions = {},
): CantonRecoveredWalletParty | null {
  const exactParty = findRecoveredCantonWalletPartyByPrefix(
    result,
    options.partyPrefix,
  );
  if (exactParty) return exactParty;
  return result.parties.length === 1 ? (result.parties[0] ?? null) : null;
}

export function shortenCantonIdentifier(
  value: string,
  options?: { readonly leading?: number; readonly trailing?: number },
): string {
  const leading = Math.max(0, options?.leading ?? 6);
  const trailing = Math.max(0, options?.trailing ?? 6);
  if (value.length <= leading + trailing + 3) return value;
  return `${value.slice(0, leading)}...${value.slice(-trailing)}`;
}

export function shortenCantonPartyId(value: string): string {
  const separatorIndex = value.indexOf("::");
  if (separatorIndex <= 0) return shortenCantonIdentifier(value);
  const prefix = value.slice(0, separatorIndex);
  const fingerprint = value.slice(separatorIndex + 2);
  if (fingerprint.length <= 12) return value;
  return `${prefix}::...${fingerprint.slice(-4)}`;
}

export function normalizeCantonCcAmount(
  value: string,
  options?: NormalizeCantonCcAmountOptions,
): string {
  const amount = value.trim();
  if (!CANTON_CC_AMOUNT_PATTERN.test(amount) || Number(amount) <= 0) {
    throw new Error(
      options?.failureMessage ??
        "Enter a positive CC amount with up to 6 decimal places.",
    );
  }
  if (
    options?.maxAmount &&
    parseCantonCcAmountMicros(amount) >
      parseCantonCcAmountMicros(options.maxAmount)
  ) {
    throw new Error(
      options.maxAmountFailureMessage ??
        `CC amount must be less than or equal to ${options.maxAmount}.`,
    );
  }
  return amount;
}

export function parseCantonCcAmountMicros(value: string): bigint {
  const amount = value.trim();
  if (!CANTON_CC_AMOUNT_PATTERN.test(amount) || Number(amount) < 0) {
    throw new Error("Expected a CC amount with up to 6 decimal places.");
  }
  const [whole = "0", fraction = ""] = amount.split(".");
  return BigInt(whole) * 1_000_000n + BigInt(fraction.padEnd(6, "0"));
}

export function normalizeCantonTransferDescription(
  value: string | null | undefined,
): string | null {
  return value?.trim() || null;
}

export function isPrivyLinkedSolanaPublicKey(
  identityOrAccounts: unknown,
  publicKeyBase64: string,
): boolean {
  return (
    findPrivyLinkedSolanaWalletAccount(identityOrAccounts, publicKeyBase64) !==
    null
  );
}

export function findPrivyLinkedSolanaWalletAccount(
  identityOrAccounts: unknown,
  publicKeyBase64: string,
): PrivyLinkedSolanaWalletAccount | null {
  let solanaAddress: string;
  try {
    solanaAddress = publicKeyBase64ToSolanaAddress(publicKeyBase64);
  } catch {
    return null;
  }
  for (const account of getPrivyLinkedAccounts(identityOrAccounts)) {
    if (isMatchingPrivySolanaWalletAccount(account, solanaAddress)) {
      return account;
    }
  }
  return null;
}

export function getPrivyLinkedAccounts(
  identityOrAccounts: unknown,
): readonly unknown[] {
  if (
    Array.isArray(identityOrAccounts) ||
    typeof identityOrAccounts === "string"
  ) {
    return parsePrivyLinkedAccounts(identityOrAccounts);
  }
  if (!isRecord(identityOrAccounts)) return [];

  const snakeCaseAccounts = identityOrAccounts.linked_accounts;
  const parsedSnakeCaseAccounts = parsePrivyLinkedAccounts(snakeCaseAccounts);
  if (parsedSnakeCaseAccounts.length > 0 || Array.isArray(snakeCaseAccounts)) {
    return parsedSnakeCaseAccounts;
  }

  const camelCaseAccounts = identityOrAccounts.linkedAccounts;
  return parsePrivyLinkedAccounts(camelCaseAccounts);
}

export interface GetVerifiedPrivyEmailOptions {
  readonly allowedDomain?: string;
}

export function getVerifiedPrivyEmail(
  identityOrAccounts: unknown,
  options: GetVerifiedPrivyEmailOptions = {},
): string | null {
  for (const account of getPrivyLinkedAccounts(identityOrAccounts)) {
    const email = getVerifiedPrivyLinkedAccountEmail(account);
    if (!email) continue;
    if (
      !options.allowedDomain ||
      isEmailInAllowedDomain(email, options.allowedDomain)
    ) {
      return email;
    }
  }
  return null;
}

export function getVerifiedPrivyLinkedAccountEmail(
  account: unknown,
): string | null {
  if (!isRecord(account) || Array.isArray(account)) return null;
  const type = account.type;
  if (
    !isPrivyEmailProviderLinkedAccount(type) ||
    !isPrivyLinkedAccountEmailVerified(account)
  ) {
    return null;
  }

  const emailSource = type === "email" ? account.address : account.email;
  return normalizePrivyLinkedAccountEmail(emailSource);
}

export function normalizePrivyUserId(
  value: string | null | undefined,
): string | null {
  return normalizePrivyStringIdentifier(value);
}

export function normalizePrivyWalletId(
  value: string | null | undefined,
): string | null {
  return normalizePrivyStringIdentifier(value);
}

export function normalizePrivyWalletAddress(
  value: string | null | undefined,
): string | null {
  return normalizePrivyStringIdentifier(value);
}

export function normalizePrivyWalletExternalId(
  value: string | null | undefined,
): string | null {
  return normalizePrivyStringIdentifier(value);
}

export function normalizePrivyUserIdentity(
  user: unknown,
): CantonPrivyNormalizedIdentity | null {
  if (!isRecord(user)) return null;
  const id = getPrivyUserId(user);
  if (!id) return null;
  return {
    id,
    linked_accounts: [...getPrivyLinkedAccounts(user)],
    ...(user.custom_metadata !== undefined
      ? { custom_metadata: user.custom_metadata }
      : {}),
  };
}

export function normalizePrivyWalletIdentity(
  wallet: unknown,
): CantonPrivyNormalizedWalletIdentity | null {
  if (!isRecord(wallet)) return null;
  const id = normalizePrivyWalletId(readStringField(wallet, "id"));
  const address = normalizePrivyWalletAddress(
    readStringField(wallet, "address"),
  );
  const chainType =
    normalizePrivyStringIdentifier(
      readStringField(wallet, "chain_type") ??
        readStringField(wallet, "chainType"),
    )?.toLowerCase() ?? null;
  const externalId = normalizePrivyWalletExternalId(
    readStringField(wallet, "external_id") ??
      readStringField(wallet, "externalId"),
  );
  const publicKey = normalizePrivyStringIdentifier(
    readStringField(wallet, "public_key") ??
      readStringField(wallet, "publicKey"),
  );
  return {
    id,
    address,
    chain_type: chainType,
    external_id: externalId,
    ...(publicKey ? { public_key: publicKey } : {}),
  };
}

function parsePrivyLinkedAccounts(value: unknown): readonly unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function isPrivyEmailProviderLinkedAccount(type: unknown): boolean {
  return (
    type === "email" ||
    type === "google_oauth" ||
    type === "oauth" ||
    type === "oidc" ||
    type === "custom_auth"
  );
}

function isPrivyLinkedAccountEmailVerified(
  account: Record<string, unknown>,
): boolean {
  return (
    account.email_verified === true ||
    account.emailVerified === true ||
    account.verified === true ||
    hasPrivyLinkedAccountVerificationTimestamp(account)
  );
}

function hasPrivyLinkedAccountVerificationTimestamp(
  account: Record<string, unknown>,
): boolean {
  const lastVerifiedAt = account.lv;
  if (typeof lastVerifiedAt === "number") {
    return Number.isFinite(lastVerifiedAt) && lastVerifiedAt > 0;
  }
  if (typeof lastVerifiedAt === "string") {
    return /^[1-9]\d*$/.test(lastVerifiedAt.trim());
  }
  return false;
}

function normalizePrivyLinkedAccountEmail(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const email = value.trim().toLowerCase();
  return email ? email : null;
}

function normalizePrivyStringIdentifier(
  value: string | null | undefined,
): string | null {
  const normalized = value?.trim() ?? "";
  return normalized.length > 0 ? normalized : null;
}

function getPrivyUserId(user: Record<string, unknown>): string | null {
  for (const key of ["id", "userId", "user_id", "privyId", "privy_id", "did"]) {
    const id = normalizePrivyUserId(readStringField(user, key));
    if (id) return id;
  }
  return null;
}

function readStringField(
  value: Record<string, unknown>,
  key: string,
): string | undefined {
  const field = value[key];
  return typeof field === "string" ? field : undefined;
}

function findRecoveredCantonWalletPartyByPrefix(
  result: CantonRecoveredWalletPartiesResult,
  prefix: string | null | undefined,
): CantonRecoveredWalletParty | null {
  if (!prefix) return null;
  let normalizedPrefix: string;
  try {
    normalizedPrefix = normalizeCantonPartyIdPrefix(prefix);
  } catch {
    return null;
  }
  const expectedPartyId = buildCantonPartyId(
    normalizedPrefix,
    result.publicKeyFingerprint,
  );
  return (
    result.parties.find((party) => party.partyId === expectedPartyId) ?? null
  );
}

export function findCantonBalanceAmount(value: unknown): string | null {
  if (!isRecord(value)) return null;
  for (const key of [
    "effective_unlocked_qty",
    "effectiveUnlockedQty",
    "total_unlocked_coin",
    "totalUnlockedCoin",
    "total_available_coin",
    "totalAvailableCoin",
    "unlocked_qty",
    "unlockedQty",
  ]) {
    const amount = value[key];
    if (typeof amount === "string" && amount.trim()) return amount.trim();
    if (typeof amount === "number" && Number.isFinite(amount)) {
      return String(amount);
    }
  }
  for (const nested of ["balance", "walletBalance", "raw"]) {
    const amount = findCantonBalanceAmount(value[nested]);
    if (amount) return amount;
  }
  return null;
}

export function formatCantonBalance(
  value: unknown,
  options?: { readonly symbol?: string },
): string | null {
  const amount = findCantonBalanceAmount(value);
  if (!amount) return null;
  return `${amount} ${options?.symbol ?? "CC"}`;
}

function buildCantonAuthorizationMessage(
  input: CantonAuthorizationMessageInput,
  targetLines: readonly string[],
): string {
  const lines = [
    input.messageTitle ?? CANTON_AUTHORIZATION_MESSAGE_TITLE,
    "version:2",
    `action:${input.action}`,
    `provider:${input.provider}`,
    `network:${input.network}`,
    ...targetLines,
    `user:${input.userId}`,
    `privy:${input.privyId}`,
    `payloadSha256:${hashCantonAuthorizationPayload(input.payload ?? null)}`,
  ];
  if (lines.some((line) => /[\r\n]/.test(line))) {
    throw new Error(
      "Canton authorization message fields must not contain carriage returns or newlines.",
    );
  }
  return lines.join("\n");
}

function isEmailInAllowedDomain(email: string, allowedDomain: string): boolean {
  const normalizedDomain = allowedDomain.trim().toLowerCase().replace(/^@/, "");
  if (!normalizedDomain || normalizedDomain.includes("@")) return false;

  const separatorIndex = email.lastIndexOf("@");
  return (
    separatorIndex > 0 && email.slice(separatorIndex + 1) === normalizedDomain
  );
}

function normalizeCantonAuthorizationPayload(payload: unknown): unknown {
  if (payload === undefined) return null;
  if (
    payload === null ||
    typeof payload === "string" ||
    typeof payload === "boolean"
  ) {
    return payload;
  }
  if (typeof payload === "number") {
    if (!Number.isFinite(payload)) {
      throw new Error(
        "Canton authorization payload contains a non-finite number.",
      );
    }
    return payload;
  }
  if (Array.isArray(payload)) {
    return payload.map((item) => normalizeCantonAuthorizationPayload(item));
  }
  if (isRecord(payload)) {
    return Object.fromEntries(
      Object.entries(payload)
        .filter(([, value]) => value !== undefined)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([key, value]) => [
          key,
          normalizeCantonAuthorizationPayload(value),
        ]),
    );
  }
  throw new Error(
    "Canton authorization payload contains an unsupported value.",
  );
}

function normalizeIdentifierPart(value: string | null | undefined): string {
  return (value ?? "").replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
}

function startsWithBytes(value: Uint8Array, prefix: Uint8Array): boolean {
  if (value.length < prefix.length) return false;
  return prefix.every((byte, index) => value[index] === byte);
}

function base64CharToValue(char: string | undefined): number {
  if (!char || char === "=") return 0;
  const charIndex = BASE64_ALPHABET.indexOf(char);
  if (charIndex === -1) {
    throw new Error("Expected a base64-encoded value.");
  }
  return charIndex;
}

function bigintToBytes(value: bigint): number[] {
  if (value === 0n) return [0];
  const bytes: number[] = [];
  let remaining = value;
  while (remaining > 0n) {
    bytes.unshift(Number(remaining & 0xffn));
    remaining >>= 8n;
  }
  return bytes;
}

function isMatchingPrivySolanaWalletAccount(
  account: unknown,
  solanaAddress: string,
): account is PrivyLinkedSolanaWalletAccount {
  if (!isRecord(account)) return false;
  if (account.type !== "wallet") return false;

  const chainType = account.chain_type ?? account.chainType;
  if (chainType !== "solana") return false;

  return (
    typeof account.address === "string" &&
    account.address.trim() === solanaAddress
  );
}

function hasCantonSigningMaterial(wallet: CantonPrivyWalletCandidate): boolean {
  return (
    normalizeBase64Key(wallet.publicKeyBase64) !== null &&
    typeof wallet.signHashHex === "function"
  );
}

function singleItemOrNull<T>(items: readonly T[]): T | null {
  return items.length === 1 ? (items[0] ?? null) : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
