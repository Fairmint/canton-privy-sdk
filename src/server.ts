import {
  buildCantonExternalPartyAuthorizationMessage,
  buildCantonPartyAuthorizationMessage,
  deriveCantonEd25519PublicKeyFingerprint,
  findPrivyLinkedSolanaWalletAccount,
  type CantonAuthorizationMessageInput,
  type CantonExternalPartyAuthorizationMessageInput,
  type CantonPartyAuthorizationMessageInput,
  type PrivyLinkedSolanaWalletAccount,
} from "./index.js";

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
  const verificationResult = input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage:
      input.signatureFailureMessage ??
      "Invalid Canton party authorization signature.",
  });
  assertSynchronousSignatureVerification(
    verificationResult,
    "assertCantonPartyAuthorizationSignatureAsync",
  );
  return verification.publicKeyFingerprint;
}

export function assertCantonExternalPartyAuthorizationSignature(
  input: CantonExternalPartyAuthorizationSignatureInput,
): void {
  const verification =
    createCantonExternalPartyAuthorizationVerificationRequest(input);
  const verificationResult = input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage:
      input.signatureFailureMessage ??
      "Invalid Canton external-party authorization signature.",
  });
  assertSynchronousSignatureVerification(
    verificationResult,
    "assertCantonExternalPartyAuthorizationSignatureAsync",
  );
}

export async function assertCantonPartyAuthorizationSignatureAsync(
  input: CantonPartyAuthorizationAsyncSignatureInput,
): Promise<string> {
  const verification = createCantonPartyAuthorizationVerificationRequest(input);
  await input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage:
      input.signatureFailureMessage ??
      "Invalid Canton party authorization signature.",
  });
  return verification.publicKeyFingerprint;
}

export async function assertCantonExternalPartyAuthorizationSignatureAsync(
  input: CantonExternalPartyAuthorizationAsyncSignatureInput,
): Promise<void> {
  const verification =
    createCantonExternalPartyAuthorizationVerificationRequest(input);
  await input.verifySignature({
    publicKeyBase64: input.publicKeyBase64,
    payload: verification.payload,
    signatureBase64: input.authorizationSignatureBase64,
    failureMessage:
      input.signatureFailureMessage ??
      "Invalid Canton external-party authorization signature.",
  });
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
  result: void | Promise<void>,
  asyncFunctionName: string,
): void {
  if (!isPromiseLike(result)) return;
  result.catch(() => undefined);
  throw new TypeError(
    `verifySignature returned a Promise; use ${asyncFunctionName} for asynchronous signature verification.`,
  );
}

function isPromiseLike(value: void | Promise<void>): value is Promise<void> {
  return (
    value !== undefined &&
    typeof (value as { readonly then?: unknown }).then === "function"
  );
}
