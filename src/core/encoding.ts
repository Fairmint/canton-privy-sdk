/** Byte encodings (base64, base64url, hex) and the record check the core shares. */

import { payloadHexSchema } from "../internal/schemas.js";
import { CantonPrivyError } from "./errors.js";

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * The bytes of base64 or base64url `value` (trimmed; padding optional), refusing a non-canonical encoding as
 * `INVALID_SIGNING_REQUEST`.
 */
export function base64ToBytes(value: string): Uint8Array {
  const normalized = value.trim().replace(/-/gu, "+").replace(/_/gu, "/");
  if (!normalized || !/^[A-Za-z0-9+/]+={0,2}$/u.test(normalized)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a base64-encoded value.",
    );
  }
  const unpadded = normalized.replace(/=+$/u, "");
  if (unpadded.length % 4 === 1) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a valid base64-encoded value.",
    );
  }
  const padded = unpadded.padEnd(
    unpadded.length + ((4 - (unpadded.length % 4)) % 4),
    "=",
  );
  let binary: string;
  try {
    binary = atob(padded);
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a valid base64-encoded value.",
      { cause },
    );
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  // Canonical only: padding, when present, completes the last quantum, and no trailing bits are dropped (the encoding
  // round-trips), as @fairmint/canton-protocol reads base64. One value, one byte string.
  if (
    (unpadded.length !== normalized.length && normalized.length % 4 !== 0) ||
    bytesToBase64(bytes).replace(/=+$/u, "") !== unpadded
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected a canonical base64-encoded value.",
    );
  }
  return bytes;
}

export function hexToBytes(value: string): Uint8Array {
  const parsed = payloadHexSchema.safeParse(value);
  if (!parsed.success) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Expected even-length hexadecimal bytes.",
      { cause: parsed.error },
    );
  }
  return Uint8Array.from({ length: parsed.data.length / 2 }, (_, index) =>
    Number.parseInt(parsed.data.slice(index * 2, index * 2 + 2), 16),
  );
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
