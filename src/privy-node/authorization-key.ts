/** An authorization key reference from a Privy authorization private key. */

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
