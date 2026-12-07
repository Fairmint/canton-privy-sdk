/**
 * The WebCrypto piece React Native lacks for the SDK's own checks: SHA-256 `crypto.subtle.digest`, which DA's
 * prepared-transaction hashing (`@canton-network/core-tx-hashing`, through `@fairmint/canton-protocol/transaction`)
 * calls itself. Ed25519 signature verification needs nothing from `crypto.subtle`: `@fairmint/canton-protocol` 0.8
 * verifies with WebCrypto where the platform has Ed25519 and with `@noble/curves` everywhere else.
 *
 * Minimum React Native setup, once, at the top of the app's entry file, before anything signs or verifies:
 *
 * 1. `TextEncoder` and `TextDecoder`: built into Hermes since React Native 0.74; on an older engine, load a polyfill
 *    such as `fast-text-encoding` first.
 * 2. `crypto.getRandomValues`: load `react-native-get-random-values` first (Privy's Expo SDK needs it too).
 * 3. Call `installCantonPrivyExpoCrypto()` from `@fairmint/canton-privy-sdk/expo`.
 *
 * The SDK then needs `TextEncoder`, `TextDecoder`, `fetch` and `crypto.getRandomValues` from the platform.
 */

import { sha256 } from "@noble/hashes/sha2.js";

/** What {@link installCantonPrivyExpoCrypto} did: `installed` now, or `present` already. */
export interface CantonPrivyExpoCryptoStatus {
  /** `crypto.subtle.digest` (SHA-256 only when installed here). */
  readonly digest: "installed" | "present";
  /**
   * Always `present`: Ed25519 verification needs nothing installed, since `@fairmint/canton-protocol` 0.8 verifies
   * without WebCrypto. The installer no longer adds `crypto.subtle.importKey` or `verify`, and never reports
   * `installed` or `partial`; the field and its type stay so existing code compiles.
   *
   * @deprecated Ed25519 verification works without `installCantonPrivyExpoCrypto`; only `digest` says anything.
   */
  readonly ed25519: "installed" | "present" | "partial";
}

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
 * `@noble/hashes`), which prepared-transaction hashing needs. Ed25519 verification needs nothing here (canton-protocol
 * verifies without WebCrypto), so it no longer adds `importKey` or `verify`. It never replaces anything the platform
 * (or another polyfill) already has, so call it whenever: it is idempotent, and a browser or Node is left untouched.
 * Call it explicitly, once, before the SDK hashes anything; importing the entry changes nothing.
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

  return Object.freeze({ digest: digestStatus, ed25519: "present" });
}
