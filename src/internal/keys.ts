/**
 * Ed25519 public keys as this package reads them: `@fairmint/canton-protocol`'s decoding, fingerprint and DER encoding,
 * with its refusal (`CantonProtocolError` `INVALID_INPUT`) as this package's `INVALID_SIGNING_REQUEST`. The base64 is
 * read here first, so a malformed value keeps this package's message. Browser-safe. Internal: not part of the public
 * API (apps use `@fairmint/canton-protocol/party` directly).
 */
import {
  decodeEd25519PublicKey,
  fingerprintEd25519PublicKey,
  isCantonProtocolError,
  normalizeEd25519PublicKeyForCanton,
} from "@fairmint/canton-protocol/party";

import { base64ToBytes } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";

/**
 * The raw 32-byte key of a raw or DER Ed25519 public key in base64, refusing a non-canonical, off-curve or small-order
 * key as `INVALID_SIGNING_REQUEST`.
 */
export function decodeCantonPublicKey(publicKeyBase64: string): Uint8Array {
  const bytes = base64ToBytes(publicKeyBase64);
  return withInputErrors(() => decodeEd25519PublicKey(bytes));
}

/** The Canton fingerprint (`1220…`, 68 lowercase hex characters) of a raw or DER Ed25519 public key in base64. */
export function cantonPublicKeyFingerprint(publicKeyBase64: string): string {
  const bytes = base64ToBytes(publicKeyBase64);
  return withInputErrors(() => fingerprintEd25519PublicKey(bytes));
}

/** Canton's DER X.509 SubjectPublicKeyInfo encoding (standard base64) of a raw or DER Ed25519 public key in base64. */
export function canonicalCantonPublicKey(publicKeyBase64: string): string {
  const bytes = base64ToBytes(publicKeyBase64);
  return withInputErrors(() => normalizeEd25519PublicKeyForCanton(bytes));
}

/** `call()`, with a `CantonProtocolError` `INVALID_INPUT` as `INVALID_SIGNING_REQUEST`; anything else as it is. */
export function withInputErrors<T>(call: () => T): T {
  try {
    return call();
  } catch (error) {
    throw asInputError(error);
  }
}

/** canton-protocol's `INVALID_INPUT` refusal as this package's `INVALID_SIGNING_REQUEST`; anything else as it is. */
export function asInputError(error: unknown): unknown {
  return isCantonProtocolError(error, "INVALID_INPUT")
    ? new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", error.message, {
        cause: error,
      })
    : error;
}
