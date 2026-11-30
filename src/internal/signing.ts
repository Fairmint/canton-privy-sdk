/**
 * The signing-request contract the provider core and the server's binding issuer check every prepared operation
 * against. Not a package entry point. Browser-safe: nothing here may import server code.
 */
import { z } from "zod";
import { readPartyNamespace } from "@fairmint/canton-protocol/party";

import { base64ToBytes, bytesToBase64, hexToBytes } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import type { CantonSigningPurpose } from "../core/wire.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "./keys.js";
import {
  boundedIdentifierSchema,
  contextValueSchema,
  fingerprintSchema,
  payloadHexSchema,
  publicKeySchema,
  purposeSchema,
  timestampSchema,
} from "./schemas.js";

export type CantonSigningContextValue = string | number | boolean | null;

/** A prepared operation without its envelope (protocol, audience, request ID and binding token). */
export interface CantonEd25519SigningRequest {
  readonly operationId: string;
  readonly purpose: CantonSigningPurpose;
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly publicKeyFingerprint: string;
  readonly synchronizerId: string;
  readonly payloadHex: string;
  readonly payloadBase64: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly context?: Readonly<Record<string, CantonSigningContextValue>>;
}

export const cantonEd25519SigningRequestSchema = z
  .object({
    operationId: boundedIdentifierSchema,
    purpose: purposeSchema,
    partyId: boundedIdentifierSchema,
    publicKeyBase64: publicKeySchema,
    publicKeyFingerprint: fingerprintSchema,
    synchronizerId: boundedIdentifierSchema,
    payloadHex: payloadHexSchema,
    payloadBase64: z.string().trim().min(1).max(131_072),
    issuedAt: timestampSchema,
    expiresAt: timestampSchema,
    context: z.record(z.string(), contextValueSchema).optional(),
  })
  .strict();

/**
 * Checks a signing request: its shape, that it is issued, unexpired and within `maxTtlMs`, that the party's namespace,
 * the fingerprint and `publicKeyBase64` all name one key, and that its two payload encodings agree.
 */
export function validateCantonSigningRequest(
  request: CantonEd25519SigningRequest,
  options: {
    readonly publicKeyBase64: string;
    readonly now?: () => number;
    readonly maxTtlMs?: number;
  },
): CantonEd25519SigningRequest {
  let parsed: CantonEd25519SigningRequest;
  try {
    const value = cantonEd25519SigningRequestSchema.parse(request);
    parsed = {
      operationId: value.operationId,
      purpose: value.purpose,
      partyId: value.partyId,
      publicKeyBase64: value.publicKeyBase64,
      publicKeyFingerprint: value.publicKeyFingerprint,
      synchronizerId: value.synchronizerId,
      payloadHex: value.payloadHex,
      payloadBase64: value.payloadBase64,
      issuedAt: value.issuedAt,
      expiresAt: value.expiresAt,
      ...(value.context ? { context: value.context } : {}),
    };
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Canton signing request is invalid.",
      { cause },
    );
  }

  const issuedAt = Date.parse(parsed.issuedAt);
  const expiresAt = Date.parse(parsed.expiresAt);
  const now = (options.now ?? Date.now)();
  if (issuedAt > now + 30_000) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Canton signing request issue time is too far in the future.",
    );
  }
  if (issuedAt >= expiresAt) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Canton signing request expiry must follow its issue time.",
    );
  }
  if (
    options.maxTtlMs !== undefined &&
    expiresAt - issuedAt > options.maxTtlMs
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Canton signing request exceeds the allowed lifetime.",
    );
  }
  if (now >= expiresAt) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "input",
      "The Canton signing request has expired.",
    );
  }

  const expectedPublicKeyBase64 = canonicalCantonPublicKey(
    options.publicKeyBase64,
  );
  const requestPublicKeyBase64 = canonicalCantonPublicKey(
    parsed.publicKeyBase64,
  );
  const expectedFingerprint = cantonPublicKeyFingerprint(
    expectedPublicKeyBase64,
  );
  const partyFingerprint = readPartyFingerprint(parsed.partyId);
  if (
    requestPublicKeyBase64 !== expectedPublicKeyBase64 ||
    parsed.publicKeyFingerprint !== expectedFingerprint ||
    partyFingerprint !== expectedFingerprint
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "input",
      "The Canton party and signing key do not match.",
      {
        safeContext: {
          operationId: parsed.operationId,
          partyId: parsed.partyId,
        },
      },
    );
  }
  const payloadHex = parsed.payloadHex.toLowerCase();
  const payloadBase64 = bytesToBase64(hexToBytes(payloadHex));
  if (bytesToBase64(base64ToBytes(parsed.payloadBase64)) !== payloadBase64) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Canton payload encodings do not match.",
    );
  }
  return {
    ...parsed,
    publicKeyBase64: expectedPublicKeyBase64,
    payloadHex,
    payloadBase64,
  };
}

function readPartyFingerprint(partyId: string): string {
  const namespace = readPartyNamespace(partyId);
  if (namespace === null) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a Canton party ID with one fingerprint suffix.",
    );
  }
  return namespace;
}
