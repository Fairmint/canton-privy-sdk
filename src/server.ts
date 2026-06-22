import {
  buildCantonExternalPartyAuthorizationMessage,
  buildCantonPartyAuthorizationMessage,
  deriveCantonEd25519PublicKeyFingerprint,
  findPrivyLinkedSolanaWalletAccount,
  type CantonExternalPartyAuthorizationMessageInput,
  type CantonPartyAuthorizationMessageInput,
  type PrivyLinkedSolanaWalletAccount,
} from "./index.js";

export type CantonPrivyServerAuthorizationErrorCode =
  | "CANTON_PARTY_ID_INVALID"
  | "CANTON_PARTY_PUBLIC_KEY_MISMATCH"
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
}

export interface AssertCantonPartyMatchesPublicKeyInput {
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly publicKeyFingerprint?: string | null | undefined;
}

export interface CantonPartyAuthorizationVerificationRequestInput extends AssertCantonPartyMatchesPublicKeyInput {
  readonly authorization: CantonPartyAuthorizationMessageInput;
}

export interface CantonExternalPartyAuthorizationVerificationRequestInput {
  readonly publicKeyBase64: string;
  readonly authorization: CantonExternalPartyAuthorizationMessageInput;
}

export interface CantonPrivyAuthorizationVerificationRequest {
  readonly message: string;
  readonly payload: Uint8Array;
}

export interface CantonPartyAuthorizationVerificationRequest extends CantonPrivyAuthorizationVerificationRequest {
  readonly publicKeyFingerprint: string;
}

export function assertPrivyLinkedSolanaPublicKey({
  identityOrAccounts,
  publicKeyBase64,
}: AssertPrivyLinkedSolanaPublicKeyInput): PrivyLinkedSolanaWalletAccount {
  const account = findPrivyLinkedSolanaWalletAccount(
    identityOrAccounts,
    publicKeyBase64,
  );
  if (!account) {
    throw new CantonPrivyServerAuthorizationError(
      "PRIVY_LINKED_SOLANA_KEY_REQUIRED",
      "The Canton public key must belong to a linked Privy Solana wallet.",
    );
  }
  return account;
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
  const message = buildCantonPartyAuthorizationMessage(input.authorization);
  return {
    message,
    payload: new TextEncoder().encode(message),
    publicKeyFingerprint,
  };
}

export function createCantonExternalPartyAuthorizationVerificationRequest(
  input: CantonExternalPartyAuthorizationVerificationRequestInput,
): CantonPrivyAuthorizationVerificationRequest {
  const message = buildCantonExternalPartyAuthorizationMessage(
    input.authorization,
  );
  return {
    message,
    payload: new TextEncoder().encode(message),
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
