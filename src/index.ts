import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";

export type CantonWalletChainType = "solana" | "stellar";
export type CantonContractCreateArgument =
  | readonly unknown[]
  | Record<string, unknown>
  | string
  | number
  | boolean
  | null;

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
) => Promise<{ readonly signature: Uint8Array }>;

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

export interface CantonInstrumentId {
  readonly admin: string;
  readonly id: string;
}

export interface CantonUnlockedUtxo {
  readonly contractId: string;
  readonly amount: string;
  readonly metadata?: Record<string, unknown>;
}

export interface CantonLockedUtxo {
  readonly contractId: string;
  readonly amount: string;
  readonly lock?: Record<string, unknown>;
  readonly metadata?: Record<string, unknown>;
}

export interface CantonTokenBalance {
  readonly instrumentId: CantonInstrumentId;
  readonly totalUnlockedBalance: string;
  readonly totalLockedBalance: string;
  readonly totalBalance: string;
  readonly unlockedUtxos: readonly CantonUnlockedUtxo[];
  readonly lockedUtxos: readonly CantonLockedUtxo[];
}

export interface CantonWalletBalances {
  readonly partyId: string;
  readonly fetchedAt: string;
  readonly tokens: readonly CantonTokenBalance[];
}

export interface CantonCoinBalanceLookupOptions {
  readonly expectedAdmin: string;
}

export interface CantonNormalizedContract {
  readonly contractId: string;
  readonly templateId: string;
  readonly createArgument: CantonContractCreateArgument;
  readonly createdEventBlob: string | null;
  readonly createdAt: string | null;
}

export interface CreateSolanaPrivyCantonWalletCandidateOptions {
  readonly defaultUiOptions?: CantonPrivySigningUiOptionsOverride;
  readonly label?: string | null;
  readonly signingTimeoutMs?: number;
}

export interface ChooseCantonSigningWalletOptions {
  readonly registeredPublicKeyBase64?: string | null;
  readonly preferredChainType?: CantonWalletChainType;
}

export interface PrivyLinkedSolanaWalletAccount {
  readonly type: "wallet";
  readonly address: string;
  readonly chain_type?: "solana";
  readonly chainType?: "solana";
  readonly [key: string]: unknown;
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

export const CANTON_BACKEND_INTEGRATION_REQUIREMENTS: readonly string[] = [
  "Prepare Canton topology transactions and interactive submissions server-side.",
  "Return the exact hash bytes that the Privy wallet must sign.",
  "Verify submitted public keys are linked to the authenticated Privy identity.",
  "Submit only fresh user-approved signatures for the prepared Canton work.",
];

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
  if (decodedPublicKey.length > 32) {
    throw new Error(
      `Solana public keys must decode to at most 32 bytes; got ${String(decodedPublicKey.length)}.`,
    );
  }
  const publicKey = new Uint8Array(32);
  publicKey.set(decodedPublicKey, 32 - decodedPublicKey.length);
  return bytesToBase64(publicKey);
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
      const { signature } = await withPrivySigningTimeout(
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
      return bytesToBase64(signature);
    },
  };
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
  const solanaAddress = publicKeyBase64ToSolanaAddress(publicKeyBase64);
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
  if (Array.isArray(identityOrAccounts)) return identityOrAccounts;
  if (!isRecord(identityOrAccounts)) return [];

  const snakeCaseAccounts = identityOrAccounts.linked_accounts;
  if (Array.isArray(snakeCaseAccounts)) return snakeCaseAccounts;

  const camelCaseAccounts = identityOrAccounts.linkedAccounts;
  return Array.isArray(camelCaseAccounts) ? camelCaseAccounts : [];
}

export function normalizeCantonContractItem(
  item: unknown,
): CantonNormalizedContract {
  if (!isRecord(item)) {
    return emptyNormalizedContract();
  }

  return contractFromCreatedEvent(findCreatedEventPayload(item));
}

export function findCantonCoinBalance(
  balances: CantonWalletBalances | null | undefined,
  options: CantonCoinBalanceLookupOptions,
): CantonTokenBalance | null {
  const expectedAdmin = options.expectedAdmin.trim();
  if (!expectedAdmin) return null;

  let partialMatch: CantonTokenBalance | null = null;
  for (const token of balances?.tokens ?? []) {
    if (token.instrumentId.admin !== expectedAdmin) continue;

    const instrumentId = token.instrumentId.id;
    if (instrumentId === "Amulet") return token;
    if (!partialMatch && instrumentId.toLowerCase() === "amulet") {
      partialMatch = token;
    }
  }
  return partialMatch;
}

function buildCantonAuthorizationMessage(
  input: CantonAuthorizationMessageInput,
  targetLines: readonly string[],
): string {
  return [
    input.messageTitle ?? CANTON_AUTHORIZATION_MESSAGE_TITLE,
    "version:2",
    `action:${input.action}`,
    `provider:${input.provider}`,
    `network:${input.network}`,
    ...targetLines,
    `user:${input.userId}`,
    `privy:${input.privyId}`,
    `payloadSha256:${hashCantonAuthorizationPayload(input.payload ?? null)}`,
  ].join("\n");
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

function findCreatedEventPayload(
  item: Record<string, unknown>,
): Record<string, unknown> {
  const contractEntry = toRecord(item.contractEntry);
  const activeContract = toRecord(contractEntry?.JsActiveContract);
  const createdEvent = toRecord(activeContract?.createdEvent);
  return createdEvent ?? item;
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

function contractFromCreatedEvent(
  createdEvent: Record<string, unknown>,
): CantonNormalizedContract {
  return {
    contractId: toStringField(createdEvent.contractId),
    templateId: toStringField(createdEvent.templateId),
    createArgument: toCreateArgument(createdEvent.createArgument),
    createdEventBlob: toNullableStringField(createdEvent.createdEventBlob),
    createdAt: toNullableStringField(createdEvent.createdAt),
  };
}

function emptyNormalizedContract(): CantonNormalizedContract {
  return {
    contractId: "",
    templateId: "",
    createArgument: null,
    createdEventBlob: null,
    createdAt: null,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toRecord(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

function toCreateArgument(value: unknown): CantonContractCreateArgument {
  if (value == null) return null;
  if (Array.isArray(value)) return value;
  if (isRecord(value)) return value;
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  return null;
}

function toStringField(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function toNullableStringField(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}
