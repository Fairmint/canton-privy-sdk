/** The app's Privy authorization key: one shape everywhere, and its key reference. */

import type { AuthorizationContext } from "@privy-io/node";
import { base64ToBytes, bytesToBase64 } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import type { PrivyAuthorizationKeyRef } from "../server/managed/types.js";
import { isRecord } from "./records.js";

/** The options of {@link privyNodeAuthorizationKey}. */
export interface PrivyNodeAuthorizationKeyOptions {
  readonly keyRef: string;
  readonly privateKey: string;
}

/**
 * The {@link PrivyAuthorizationKeyRef} of a Privy authorization private key (base64 PKCS#8 P-256, as Privy's
 * dashboard and `generateP256KeyPair` give it; whitespace and a `wallet-auth:` prefix are ignored): its public key, as
 * the base64 DER SPKI Privy names the wallet's owner with. The private key is neither returned nor kept.
 */
export async function privyNodeAuthorizationKey(
  input: PrivyNodeAuthorizationKeyOptions,
): Promise<PrivyAuthorizationKeyRef> {
  const unavailable = () =>
    new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization private key must be a base64 PKCS#8 P-256 key.",
    );
  if (!isRecord(input) || typeof input.keyRef !== "string") {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "An authorization keyRef is required.",
    );
  }
  const keyRef = input.keyRef.trim();
  if (!keyRef) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "An authorization keyRef is required.",
    );
  }
  if (typeof input.privateKey !== "string") throw unavailable();
  try {
    const der = base64ToBytes(
      input.privateKey.replace(/\s/gu, "").replace(/^wallet-auth:/u, ""),
    );
    const algorithm = { name: "ECDSA", namedCurve: "P-256" } as const;
    const privateKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      Uint8Array.from(der).buffer,
      algorithm,
      true,
      ["sign"],
    );
    const { d: _private, ...jwk } = await globalThis.crypto.subtle.exportKey(
      "jwk",
      privateKey,
    );
    const publicKey = await globalThis.crypto.subtle.importKey(
      "jwk",
      { ...jwk, key_ops: ["verify"] },
      algorithm,
      true,
      ["verify"],
    );
    const spki = new Uint8Array(
      await globalThis.crypto.subtle.exportKey("spki", publicKey),
    );
    return { keyRef, publicKeyDer: bytesToBase64(spki) };
  } catch {
    throw unavailable();
  }
}

/**
 * The app's Privy authorization key (P-256), passed once: the base64 PKCS#8 private key as Privy's dashboard and
 * `generateP256KeyPair` give it (whitespace and a `wallet-auth:` prefix are ignored), or a signer that keeps the key
 * elsewhere (a KMS): `sign(payload)` returns the base64 ECDSA P-256 signature over `payload`, as Privy's `sign_fns` do.
 * A KMS key names its public key (`publicKeyDer`, SPKI DER base64) for server and organization wallets, whose owner it
 * names; the SDK derives it from a private key itself. A server serves one network, so there is one key, never a
 * per-network map.
 */
export type CantonPrivyAuthorizationKey =
  | string
  | {
      sign(payload: Uint8Array): Promise<string>;
      readonly publicKeyDer?: string;
    };

/** The key reference the adapter of {@link CantonPrivyAuthorizationKey} names its one key by. */
export const APP_AUTHORIZATION_KEY_REF = "app";

/**
 * The {@link PrivyAuthorizationKeyRef} of the app's key: derived from a private key, or a KMS key's `publicKeyDer`
 * (checked by the core). `AUTHORIZATION_KEY_UNAVAILABLE` for a KMS key without one; never quotes the key.
 */
export async function appAuthorizationKeyRef(
  authorizationKey: CantonPrivyAuthorizationKey,
): Promise<PrivyAuthorizationKeyRef> {
  if (typeof authorizationKey === "string") {
    return privyNodeAuthorizationKey({
      keyRef: APP_AUTHORIZATION_KEY_REF,
      privateKey: authorizationKey,
    });
  }
  const publicKeyDer: unknown = isRecord(authorizationKey)
    ? authorizationKey.publicKeyDer
    : undefined;
  if (typeof publicKeyDer !== "string" || !publicKeyDer) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "A KMS authorization key needs its publicKeyDer (P-256 SPKI DER base64) for server and organization wallets.",
    );
  }
  return { keyRef: APP_AUTHORIZATION_KEY_REF, publicKeyDer };
}

/**
 * The Privy authorization context of {@link CantonPrivyAuthorizationKey}, or `AUTHORIZATION_KEY_UNAVAILABLE` (never
 * quoting the key). Checked here, so a bad key is refused when the adapter is built, not on its first signature.
 */
export function authorizationContextOf(
  authorizationKey: unknown,
): AuthorizationContext {
  if (typeof authorizationKey === "string") {
    const privateKey = authorizationKey
      .replace(/\s/gu, "")
      .replace(/^wallet-auth:/u, "");
    if (
      !/^[A-Za-z0-9+/]+={0,2}$/u.test(privateKey) ||
      !isP256Pkcs8(privateKey)
    ) {
      throw new CantonPrivyError(
        "AUTHORIZATION_KEY_UNAVAILABLE",
        "authorization-key",
        "The Privy authorization key must be a base64 PKCS#8 P-256 private key.",
      );
    }
    return { authorization_private_keys: [privateKey] };
  }
  if (
    isRecord(authorizationKey) &&
    typeof authorizationKey.sign === "function"
  ) {
    const signer = authorizationKey as {
      sign(payload: Uint8Array): Promise<string>;
    };
    return { sign_fns: [(payload) => signer.sign(payload)] };
  }
  throw new CantonPrivyError(
    "AUTHORIZATION_KEY_UNAVAILABLE",
    "authorization-key",
    "authorizationKey must be a base64 PKCS#8 P-256 private key or { sign(payload) }.",
  );
}

/** DER `id-ecPublicKey` (1.2.840.10045.2.1) and `prime256v1` (1.2.840.10045.3.1.7). */
const EC_PUBLIC_KEY_OID = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1_OID = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/**
 * Whether base64 text is a PKCS#8 P-256 private key: the DER structure (RFC 5208 over an RFC 5915 `ECPrivateKey`), the
 * EC algorithm on curve prime256v1, and a 32-byte non-zero scalar. Synchronous and runtime-neutral, so a malformed key
 * (another curve, an SPKI public key, base64 noise) is refused when the adapter is built.
 */
function isP256Pkcs8(base64: string): boolean {
  let der: Uint8Array;
  try {
    der = base64ToBytes(base64);
  } catch {
    return false;
  }
  const outer = readDer(der, 0);
  if (outer?.tag !== 0x30 || outer.end !== der.length) return false;
  const version = readDer(der, outer.start);
  if (!isSmallInteger(der, version, 0)) return false;
  const algorithm = readDer(der, version.end);
  if (algorithm?.tag !== 0x30 || algorithm.end > outer.end) return false;
  const algorithmOid = readDer(der, algorithm.start);
  const curveOid = algorithmOid && readDer(der, algorithmOid.end);
  if (
    !hasBytes(der, algorithmOid, 0x06, EC_PUBLIC_KEY_OID) ||
    !hasBytes(der, curveOid, 0x06, PRIME256V1_OID) ||
    curveOid.end !== algorithm.end
  ) {
    return false;
  }
  const wrapped = readDer(der, algorithm.end);
  if (wrapped?.tag !== 0x04 || wrapped.end > outer.end) return false;
  const ecKey = readDer(der, wrapped.start);
  if (ecKey?.tag !== 0x30 || ecKey.end !== wrapped.end) return false;
  const ecVersion = readDer(der, ecKey.start);
  if (!isSmallInteger(der, ecVersion, 1)) return false;
  const scalar = readDer(der, ecVersion.end);
  return (
    scalar?.tag === 0x04 &&
    scalar.end - scalar.start === 32 &&
    scalar.end <= ecKey.end &&
    der.subarray(scalar.start, scalar.end).some((byte) => byte !== 0)
  );
}

interface DerElement {
  readonly tag: number;
  readonly start: number;
  readonly end: number;
}

/** One DER element at `offset` (definite lengths up to two bytes), or undefined when it overruns the input. */
function readDer(der: Uint8Array, offset: number): DerElement | undefined {
  const tag = der[offset];
  let length = der[offset + 1];
  if (tag === undefined || length === undefined) return undefined;
  let start = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count < 1 || count > 2) return undefined;
    length = 0;
    for (let index = 0; index < count; index += 1) {
      const byte = der[start + index];
      if (byte === undefined) return undefined;
      length = length * 256 + byte;
    }
    start += count;
  }
  const end = start + length;
  return end <= der.length ? { tag, start, end } : undefined;
}

function isSmallInteger(
  der: Uint8Array,
  element: DerElement | undefined,
  value: number,
): element is DerElement {
  return (
    element?.tag === 0x02 &&
    element.end - element.start === 1 &&
    der[element.start] === value
  );
}

function hasBytes(
  der: Uint8Array,
  element: DerElement | undefined,
  tag: number,
  expected: readonly number[],
): element is DerElement {
  return (
    element?.tag === tag &&
    element.end - element.start === expected.length &&
    expected.every((byte, index) => der[element.start + index] === byte)
  );
}
