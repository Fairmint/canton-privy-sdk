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
 * A server serves one network, so there is one key, never a per-network map.
 */
export type CantonPrivyAuthorizationKey =
  string | { sign(payload: Uint8Array): Promise<string> };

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
    if (!/^[A-Za-z0-9+/]+={0,2}$/u.test(privateKey)) {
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
