/**
 * The WebCrypto pieces React Native lacks, for the SDK's own checks: SHA-256 (`crypto.subtle.digest`, which DA's
 * prepared-transaction hashing calls itself) and Ed25519 signature verification (`importKey` and `verify`, which
 * `@fairmint/canton-protocol` 0.2 calls: it still verifies with WebCrypto).
 *
 * Minimum React Native setup, once, at the top of the app's entry file, before anything signs or verifies:
 *
 * 1. `TextEncoder` and `TextDecoder`: built into Hermes since React Native 0.74; on an older engine, load a polyfill
 *    such as `fast-text-encoding` first.
 * 2. `crypto.getRandomValues`: load `react-native-get-random-values` first (Privy's Expo SDK needs it too).
 * 3. Call `installCantonPrivyExpoCrypto()` from `@fairmint/canton-privy-sdk/expo`.
 *
 * The SDK then needs `TextEncoder`, `TextDecoder`, `fetch` and `crypto.getRandomValues` from the platform, and
 * `@noble/curves` (already installed with `@privy-io/expo`) for Ed25519.
 */

import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha2.js";

/** What {@link installCantonPrivyExpoCrypto} did with each piece: `installed` now, or `present` already. */
export interface CantonPrivyExpoCryptoStatus {
  /** `crypto.subtle.digest` (SHA-256 only when installed here). */
  readonly digest: "installed" | "present";
  /**
   * `crypto.subtle.importKey` and `verify` (Ed25519 public keys and verification only when installed here). `partial`
   * when the platform has one of the two: neither is replaced, so Ed25519 may not work there.
   */
  readonly ed25519: "installed" | "present" | "partial";
}

/** The raw 32-byte public key behind each key object `importKey` returned. */
const PUBLIC_KEYS = new WeakMap<object, Uint8Array>();

function algorithmName(algorithm: unknown): string {
  if (typeof algorithm === "string") return algorithm;
  if (typeof algorithm === "object" && algorithm !== null) {
    const name: unknown = Reflect.get(algorithm, "name");
    if (typeof name === "string") return name;
  }
  return "";
}

function notSupported(message: string): Error {
  const error = new Error(message);
  error.name = "NotSupportedError";
  return error;
}

function bytesOf(data: unknown): Uint8Array {
  if (data instanceof Uint8Array) return Uint8Array.from(data);
  if (data instanceof ArrayBuffer) return new Uint8Array(data.slice(0));
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(
      data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength),
    );
  }
  const error = new TypeError("Expected a BufferSource.");
  throw error;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

/** `crypto.subtle.digest`, SHA-256 only, from `@noble/hashes`. */
async function digest(algorithm: unknown, data: unknown): Promise<ArrayBuffer> {
  if (algorithmName(algorithm).toUpperCase() !== "SHA-256") {
    throw notSupported(
      "This crypto.subtle.digest (installCantonPrivyExpoCrypto) supports SHA-256 only.",
    );
  }
  return toArrayBuffer(sha256(bytesOf(data)));
}

/** `crypto.subtle.importKey`: raw Ed25519 public keys, for `verify` only. */
async function importKey(
  format: unknown,
  keyData: unknown,
  algorithm: unknown,
  extractable: unknown,
  usages: unknown,
): Promise<object> {
  if (
    format !== "raw" ||
    algorithmName(algorithm) !== "Ed25519" ||
    !Array.isArray(usages) ||
    usages.some((usage) => usage !== "verify")
  ) {
    throw notSupported(
      "This crypto.subtle.importKey (installCantonPrivyExpoCrypto) imports raw Ed25519 public keys for verify only.",
    );
  }
  const raw = bytesOf(keyData);
  if (raw.length !== 32) {
    const error = new Error("An Ed25519 public key is 32 bytes.");
    error.name = "DataError";
    throw error;
  }
  const key = Object.freeze({
    type: "public",
    extractable: extractable === true,
    algorithm: Object.freeze({ name: "Ed25519" }),
    usages: Object.freeze(["verify"]),
  });
  PUBLIC_KEYS.set(key, raw);
  return key;
}

/** `crypto.subtle.verify`: Ed25519 (RFC 8032, strict), with a key {@link importKey} returned. */
async function verify(
  algorithm: unknown,
  key: unknown,
  signature: unknown,
  data: unknown,
): Promise<boolean> {
  const raw =
    typeof key === "object" && key !== null ? PUBLIC_KEYS.get(key) : undefined;
  if (algorithmName(algorithm) !== "Ed25519" || raw === undefined) {
    const error = new Error(
      "This crypto.subtle.verify (installCantonPrivyExpoCrypto) verifies Ed25519 with its own imported keys only.",
    );
    error.name = "InvalidAccessError";
    throw error;
  }
  const signatureBytes = bytesOf(signature);
  if (signatureBytes.length !== 64) return false;
  try {
    return ed25519.verify(signatureBytes, bytesOf(data), raw, {
      zip215: false,
    });
  } catch {
    return false;
  }
}

/** Sets `target[name] = value` as a configurable property; false when the object refuses it. */
function define(target: object, name: string, value: unknown): boolean {
  try {
    Object.defineProperty(target, name, {
      configurable: true,
      enumerable: true,
      writable: true,
      value,
    });
    return Reflect.get(target, name) === value;
  } catch {
    return false;
  }
}

/**
 * Fills what React Native's `globalThis.crypto.subtle` lacks for this SDK: `digest` (SHA-256 only, from
 * `@noble/hashes`), and `importKey` with `verify` (Ed25519 only, from `@noble/curves`) when both are missing. It never
 * replaces anything the platform (or another polyfill) already has, so call it whenever: it is idempotent, and a
 * browser or Node is left untouched. Call it explicitly, once, before the SDK hashes or verifies anything; importing
 * the entry changes nothing.
 *
 * Throws `TypeError` when `globalThis.crypto` exists but cannot be extended (frozen).
 */
export function installCantonPrivyExpoCrypto(): CantonPrivyExpoCryptoStatus {
  const scope = globalThis as { crypto?: unknown };
  let cryptoObject = scope.crypto;
  if (typeof cryptoObject !== "object" || cryptoObject === null) {
    cryptoObject = {};
    if (!define(globalThis, "crypto", cryptoObject)) {
      throw new TypeError(
        "installCantonPrivyExpoCrypto: globalThis.crypto cannot be set.",
      );
    }
  }
  let subtle: unknown = Reflect.get(cryptoObject as object, "subtle");
  if (typeof subtle !== "object" || subtle === null) {
    subtle = {};
    if (!define(cryptoObject as object, "subtle", subtle)) {
      throw new TypeError(
        "installCantonPrivyExpoCrypto: globalThis.crypto.subtle cannot be set.",
      );
    }
  }
  const target = subtle as Record<string, unknown>;
  const install = (name: string, value: unknown) => {
    if (!define(target, name, value)) {
      throw new TypeError(
        `installCantonPrivyExpoCrypto: crypto.subtle.${name} cannot be set.`,
      );
    }
  };

  let digestStatus: CantonPrivyExpoCryptoStatus["digest"] = "present";
  if (typeof target["digest"] !== "function") {
    install("digest", digest);
    digestStatus = "installed";
  }

  // TODO(H2): drop the Ed25519 part once @fairmint/canton-protocol verifies Ed25519 without WebCrypto (D2; 0.2.1 still
  // uses crypto.subtle).
  const hasImport = typeof target["importKey"] === "function";
  const hasVerify = typeof target["verify"] === "function";
  let ed25519Status: CantonPrivyExpoCryptoStatus["ed25519"] = "present";
  if (!hasImport && !hasVerify) {
    install("importKey", importKey);
    install("verify", verify);
    ed25519Status = "installed";
  } else if (!hasImport || !hasVerify) {
    ed25519Status = "partial";
  }
  return Object.freeze({ digest: digestStatus, ed25519: ed25519Status });
}
