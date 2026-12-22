/** Privy key and signature formats, and the SDK's stable-id derivation. */

import { decodeEd25519Signature } from "@fairmint/canton-protocol/signature";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../internal/keys.js";
import {
  bytesToBase64,
  bytesToBase64Url,
  hexToBytes,
  isRecord,
} from "./encoding.js";
import { CantonPrivyError } from "./errors.js";

/**
 * The canonical DER base64 of a Privy `canton` wallet's Ed25519 public key, as Privy reports it (`public_key` from
 * `@privy-io/node`, `publicKey` on a linked account in `@privy-io/react-auth`): hex, with or without `0x`, either Privy's
 * 33 bytes (a `00` byte, then the 32-byte key) or the raw 32 bytes. Refuses anything else, and small-order or
 * non-canonical keys, as `INVALID_SIGNING_REQUEST`.
 */
export function privyCantonPublicKeyToDer(publicKey: string): string {
  const invalid = () =>
    new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A Privy canton wallet public key must be hex: 00 and the 32-byte Ed25519 key, or the 32-byte key.",
    );
  if (typeof publicKey !== "string") throw invalid();
  const hex = publicKey.trim().replace(/^0x/iu, "");
  if (!/^(?:00)?[0-9a-f]{64}$/iu.test(hex)) throw invalid();
  const raw = hexToBytes(hex.length === 66 ? hex.slice(2) : hex);
  return canonicalCantonPublicKey(bytesToBase64(raw));
}

/** The options of {@link privyCantonWalletPublicKeyDer}. */
export interface PrivyCantonWalletPublicKeyDerOptions {
  /** Privy's `address`: the key's Canton fingerprint, which the key is checked against. */
  readonly address: string;
  /** Privy's `public_key`, hex. Missing or for another address, the call throws. */
  readonly publicKey?: string | null | undefined;
}

/**
 * A Privy `canton` wallet's Ed25519 key (canonical DER base64), checked against its address: Privy's `canton` address is
 * the key's Canton fingerprint (`1220` and a 32-byte SHA-256 digest, lowercase hex), so the address must equal the
 * key's fingerprint (`fingerprintEd25519PublicKey` in `@fairmint/canton-protocol/party`) exactly. A missing key is
 * `INVALID_SIGNING_REQUEST`; a key whose fingerprint is not the address is `WALLET_PUBLIC_KEY_MISMATCH`.
 */
export function privyCantonWalletPublicKeyDer(
  wallet: PrivyCantonWalletPublicKeyDerOptions,
): string {
  if (!isRecord(wallet) || typeof wallet.address !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A Privy canton wallet address is required.",
    );
  }
  if (typeof wallet.publicKey !== "string" || wallet.publicKey === "") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Privy canton wallet's public key is required (publicKey on its linked account).",
    );
  }
  const publicKeyDer = privyCantonPublicKeyToDer(wallet.publicKey);
  if (cantonPublicKeyFingerprint(publicKeyDer) !== wallet.address) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The Privy canton wallet address is not its public key's Canton fingerprint.",
    );
  }
  return publicKeyDer;
}

/**
 * The signature bytes of a Privy signing answer, the one reader for every Privy path: the answer itself or its
 * `signature` / `data` field (nested up to 8 deep, cycles refused); bytes, an `ArrayBuffer` or an array of byte values
 * as they are; a string as `@fairmint/canton-protocol`'s `decodeEd25519Signature` reads it (64 bytes, as hex with or
 * without `0x`, or canonical base64). Anything else is `PRIVY_INVALID_RESPONSE`. The caller checks the length of
 * non-string forms and verifies the signature against the party's key.
 */
export function normalizePrivySignatureBytes(value: unknown): Uint8Array {
  const seen = new Set<object>();
  let candidate = value;
  try {
    for (let depth = 0; depth < 8; depth += 1) {
      if (isRecord(candidate)) {
        if (seen.has(candidate)) break;
        seen.add(candidate);
        if ("signature" in candidate) {
          candidate = candidate.signature;
          continue;
        }
        if ("data" in candidate) {
          candidate = candidate.data;
          continue;
        }
      }
      if (candidate instanceof Uint8Array) {
        return new Uint8Array(candidate);
      }
      if (candidate instanceof ArrayBuffer) return new Uint8Array(candidate);
      if (
        Array.isArray(candidate) &&
        candidate.every(
          (item) =>
            typeof item === "number" &&
            Number.isInteger(item) &&
            item >= 0 &&
            item <= 255,
        )
      ) {
        return Uint8Array.from(candidate);
      }
      if (typeof candidate === "string") {
        return decodeEd25519Signature(candidate);
      }
      break;
    }
  } catch (cause) {
    throw invalidPrivySignatureResponse(cause);
  }
  throw invalidPrivySignatureResponse();
}

function invalidPrivySignatureResponse(cause?: unknown): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "verify",
    "Privy did not return signature bytes.",
    cause === undefined ? {} : { cause },
  );
}

export function deriveCantonPrivyStableId(
  prefix: string,
  parts: readonly string[],
): string {
  const normalizedPrefix = prefix
    .trim()
    .replace(/[^A-Za-z0-9_-]+/gu, "_")
    .slice(0, 20);
  if (!normalizedPrefix) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A stable identifier prefix is required.",
    );
  }
  const chunks: Uint8Array[] = [];
  for (const part of parts) {
    const bytes = new TextEncoder().encode(part);
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, bytes.length, false);
    chunks.push(length, bytes);
  }
  const size = chunks.reduce((total, chunk) => total + chunk.length, 0);
  const input = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    input.set(chunk, offset);
    offset += chunk.length;
  }
  const digest = bytesToBase64Url(sha256(input));
  return `${normalizedPrefix}_${digest}`;
}

const PRIVY_DID_PREFIX = "did:privy:";

/**
 * A Privy user ID in one form: without its `did:privy:` prefix. Privy names a user `did:privy:<id>` in a key quorum's
 * `user_ids`, but an intent's `authorization_details` names the same member without the prefix (seen live on DevNet,
 * 30 November 2026), so every comparison of user IDs goes through this form. Only that exact, case-sensitive prefix is
 * removed: two different IDs never compare equal.
 */
export function canonicalPrivyUserId(userId: string): string {
  return userId.startsWith(PRIVY_DID_PREFIX)
    ? userId.slice(PRIVY_DID_PREFIX.length)
    : userId;
}
