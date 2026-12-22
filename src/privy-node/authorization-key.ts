/** The app's Privy authorization key: one shape everywhere, and its key reference. */

import type { AuthorizationContext } from "@privy-io/node";
import { base64ToBytes, bytesToBase64 } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import type { PrivyAuthorizationKeyRef } from "../server/managed/types.js";
import { validateAuthorizationKey } from "../server/managed/records.js";
import { canonicalP256Spki } from "../server/managed/wallet.js";
import { isRecord } from "./records.js";

/** The options of {@link privyNodeAuthorizationKey}. */
export interface PrivyNodeAuthorizationKeyOptions {
  /** The app's own name for the key; the adapter signs with the key it names. */
  readonly keyRef: string;
  /** The base64 PKCS#8 private key; whitespace and a `wallet-auth:` prefix are ignored. */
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
 * A KMS key names its public key (`publicKeyDer`, SPKI DER base64) for server, organization and delegated wallets,
 * whose owner or signer it is; the SDK derives it from a private key itself. Its `sign()` must return the DER form, not
 * the raw 64 bytes. A server serves one network, so there is one key, never a per-network map.
 */
export type CantonPrivyAuthorizationKey =
  | string
  | {
      /** Returns the base64 DER ECDSA P-256 (SHA-256) signature over `payload`. */
      sign(payload: Uint8Array): Promise<string>;
      /** The key's public half, SPKI DER base64. Required for server, organization and delegated wallets. */
      readonly publicKeyDer?: string;
    };

/** The key reference `privyServerWallets` names the app's current key by. */
export const APP_AUTHORIZATION_KEY_REF = "app";

/** The most previous keys `privyServerWallets` takes; each is named `app-previous-1` and so on, in order. */
export const MAX_PREVIOUS_AUTHORIZATION_KEYS = 3;

/**
 * The {@link PrivyAuthorizationKeyRef} of the app's key: derived from a private key, or a KMS key's `publicKeyDer`,
 * proven by `sign()` once: a fixed probe (not a Privy request, so it authorizes nothing) must verify under that public
 * key, so a server wallet is never created owned by a key the app cannot sign with. `AUTHORIZATION_KEY_UNAVAILABLE` for
 * a KMS key without one, a malformed one, a failing `sign()` (the only retryable one), an answer that is not a DER
 * signature or one the key does not verify, each with its own message; never quotes the key or the signature.
 */
export async function appAuthorizationKeyRef(
  authorizationKey: CantonPrivyAuthorizationKey,
  /** The name of a previous key; the current one's by default. */
  keyRef: string = APP_AUTHORIZATION_KEY_REF,
): Promise<PrivyAuthorizationKeyRef> {
  if (typeof authorizationKey === "string") {
    return privyNodeAuthorizationKey({ keyRef, privateKey: authorizationKey });
  }
  const publicKeyDer: unknown = isRecord(authorizationKey)
    ? authorizationKey.publicKeyDer
    : undefined;
  if (typeof publicKeyDer !== "string" || !publicKeyDer) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "A KMS authorization key needs its publicKeyDer (P-256 SPKI DER base64) for server, organization and delegated wallets.",
    );
  }
  await proveKmsKey(authorizationKey, publicKeyDer);
  return { keyRef, publicKeyDer };
}

/** The app's current key and its previous ones, each under its own reference. */
export interface AppAuthorizationKeys {
  /**
   * The context `keyRef` signs with, or undefined for a reference that is not one of these keys. Only the current key
   * approves (`"approval"`); a previous one signs for the server wallets it still owns (`"raw-sign"`), nothing else.
   */
  context(
    keyRef: string,
    use: "raw-sign" | "approval",
  ): AuthorizationContext | undefined;
  /** The current key, once no two of the keys are the same. */
  current(): Promise<PrivyAuthorizationKeyRef>;
  /** The previous keys, each proven as {@link appAuthorizationKeyRef} proves the current one. */
  previous(): Promise<readonly PrivyAuthorizationKeyRef[]>;
}

/**
 * `privyServerWallets`' keys. A malformed one, more than {@link MAX_PREVIOUS_AUTHORIZATION_KEYS} previous ones, or a
 * previous KMS key without its `publicKeyDer` (no wallet's owner could be matched to it) is refused here. What takes an
 * asynchronous check is refused on first use, before any wallet is created: a key given twice, and a previous key that
 * is corrupted (its reference is named).
 */
export function appAuthorizationKeys(
  authorizationKey: CantonPrivyAuthorizationKey,
  previousAuthorizationKeys: unknown = [],
): AppAuthorizationKeys {
  const unavailable = (message: string) =>
    new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      message,
    );
  const currentContext = authorizationContextOf(authorizationKey);
  if (
    !Array.isArray(previousAuthorizationKeys) ||
    previousAuthorizationKeys.length > MAX_PREVIOUS_AUTHORIZATION_KEYS
  ) {
    throw unavailable(
      `previousAuthorizationKeys must be a list of at most ${String(MAX_PREVIOUS_AUTHORIZATION_KEYS)} authorization keys.`,
    );
  }
  const previous = Array.from(
    previousAuthorizationKeys as readonly CantonPrivyAuthorizationKey[],
    (key, index) => {
      const context = authorizationContextOf(key);
      // Kept in one form: a key given line-wrapped is the same key.
      const publicKeyDer =
        typeof key === "string" ? null : canonicalP256Spki(key.publicKeyDer);
      if (typeof key !== "string" && publicKeyDer === null) {
        throw unavailable(
          "A previous KMS authorization key needs its publicKeyDer (P-256 SPKI DER base64).",
        );
      }
      const keyRef = `${APP_AUTHORIZATION_KEY_REF}-previous-${String(index + 1)}`;
      return {
        key,
        keyRef,
        context,
        // Never probed: a KMS key that is down must not stop the wallets another previous key owns.
        ref: cached(async (): Promise<PrivyAuthorizationKeyRef> => {
          try {
            return typeof key === "string"
              ? await privyNodeAuthorizationKey({ keyRef, privateKey: key })
              : await validateAuthorizationKey({
                  keyRef,
                  publicKeyDer: publicKeyDer as string,
                });
          } catch {
            throw unavailable(
              `The previous authorization key ${keyRef} is not a valid P-256 key.`,
            );
          }
        }),
      };
    },
  );
  return {
    context: (keyRef, use) =>
      keyRef === APP_AUTHORIZATION_KEY_REF
        ? currentContext
        : use === "raw-sign"
          ? previous.find((entry) => entry.keyRef === keyRef)?.context
          : undefined,
    current: cached(async () => {
      const current = await appAuthorizationKeyRef(authorizationKey);
      const publicKeys = [
        canonicalP256Spki(current.publicKeyDer),
        ...(await Promise.all(
          previous.map(async ({ ref }) =>
            canonicalP256Spki((await ref()).publicKeyDer),
          ),
        )),
      ];
      if (new Set(publicKeys).size !== publicKeys.length) {
        throw unavailable(
          "previousAuthorizationKeys repeats a key, or holds the current authorizationKey.",
        );
      }
      return current;
    }),
    previous: () => Promise.all(previous.map(({ ref }) => ref())),
  };
}

/** `read`, asked again only after a failure (a KMS key that could not sign its probe). */
function cached<T>(read: () => Promise<T>): () => Promise<T> {
  let value: Promise<T> | undefined;
  return () =>
    (value ??= read().catch((error: unknown) => {
      value = undefined;
      throw error;
    }));
}

/** What a KMS key signs once to prove it holds its `publicKeyDer`: not JSON, so never a Privy request. */
const KMS_PROBE = new TextEncoder().encode(
  "canton-privy-sdk: authorization key probe v1",
);

/**
 * Proves that `sign()` makes a P-256 ECDSA signature (DER, base64, over SHA-256 of the payload, as Privy's own key
 * signing does) that `publicKeyDer` verifies, or throws `AUTHORIZATION_KEY_UNAVAILABLE` saying which part failed. Only
 * a `sign()` that throws is retryable, as when it fails to sign a request; its error may name a key handle, so it is
 * never quoted.
 */
async function proveKmsKey(
  key: { sign(payload: Uint8Array): Promise<string> },
  publicKeyDer: string,
): Promise<void> {
  const unavailable = (message: string, retryable = false) =>
    new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      message,
      { retryable },
    );
  let publicKey: CryptoKey;
  try {
    publicKey = await globalThis.crypto.subtle.importKey(
      "spki",
      Uint8Array.from(base64ToBytes(publicKeyDer)).buffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    throw unavailable(
      "The KMS authorization key's publicKeyDer must be a P-256 SPKI public key (DER base64).",
    );
  }
  let signature: unknown;
  try {
    signature = await key.sign(Uint8Array.from(KMS_PROBE));
  } catch {
    throw unavailable(
      "The Privy authorization key could not sign the request.",
      true,
    );
  }
  const raw = rawSignatureOf(signature);
  if (raw === undefined) {
    throw unavailable(
      "The KMS authorization key's sign() must return a base64 DER ECDSA signature.",
    );
  }
  const verified = await globalThis.crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    Uint8Array.from(raw).buffer,
    Uint8Array.from(KMS_PROBE).buffer,
  );
  if (!verified) {
    throw unavailable(
      "The KMS authorization key's sign() does not sign for its publicKeyDer.",
    );
  }
}

/** A KMS answer's 64-byte `r || s`, or undefined when it is not a base64 DER ECDSA P-256 signature. */
function rawSignatureOf(signature: unknown): Uint8Array | undefined {
  if (typeof signature !== "string") return undefined;
  try {
    return derSignatureToRaw(base64ToBytes(signature));
  } catch {
    return undefined;
  }
}

/** A DER ECDSA P-256 signature (`SEQUENCE { INTEGER r, INTEGER s }`) as WebCrypto's 64-byte `r || s`, or undefined. */
function derSignatureToRaw(der: Uint8Array): Uint8Array | undefined {
  const outer = readDer(der, 0);
  if (outer?.tag !== 0x30 || outer.end !== der.length) return undefined;
  const r = readDer(der, outer.start);
  const s = r && readDer(der, r.end);
  if (r?.tag !== 0x02 || s?.tag !== 0x02 || s.end !== outer.end) {
    return undefined;
  }
  const raw = new Uint8Array(64);
  for (const [index, element] of [r, s].entries()) {
    let bytes = der.subarray(element.start, element.end);
    while (bytes.length > 32 && bytes[0] === 0) bytes = bytes.subarray(1);
    if (bytes.length === 0 || bytes.length > 32) return undefined;
    raw.set(bytes, index * 32 + 32 - bytes.length);
  }
  return raw;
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
