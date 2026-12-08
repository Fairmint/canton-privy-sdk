/**
 * The Ed25519 check of a Canton hash (a prepared transaction's 32-byte hash or a topology transaction's 34-byte
 * multi-hash) with `@fairmint/canton-protocol/signature`, before anything signed is used: a malformed key, hex payload
 * or base64 signature throws `CantonPrivyError` `INVALID_SIGNING_REQUEST`; anything else that is not a valid signature
 * resolves `false`. canton-protocol verifies with WebCrypto where the platform has Ed25519 and with `@noble/curves`
 * elsewhere, so a platform without WebCrypto Ed25519 (React Native, older browsers) verifies too. A failure never resolves `true`. Browser-safe. A CIP-0103
 * `signMessage` text is not a Canton hash: the provider's seam checks it with canton-protocol's
 * `verifyEd25519Signature` directly.
 * Internal: not part of the public API (apps use `verifyCantonHashSignature` from `@fairmint/canton-protocol/signature`).
 */
import { verifyCantonHashSignature } from "@fairmint/canton-protocol/signature";

import { base64ToBytes, hexToBytes } from "../core/encoding.js";
import { decodeCantonPublicKey } from "./keys.js";

const SIGNATURE_LENGTH = 64;

/**
 * Whether `signatureBase64` is the party key's Ed25519 signature over the Canton hash `payloadHex`: a 32-byte prepared
 * transaction hash or a 34-byte Canton hash (`1220` and a SHA-256 digest). Any other payload never verifies.
 */
export async function verifyHashSignature(input: {
  readonly publicKeyDer: string;
  readonly payloadHex: string;
  readonly signatureBase64: string;
}): Promise<boolean> {
  const publicKey = decodeCantonPublicKey(input.publicKeyDer);
  const hash = hexToBytes(input.payloadHex);
  const signature = base64ToBytes(input.signatureBase64);
  if (signature.length !== SIGNATURE_LENGTH) return false;
  try {
    // canton-protocol rejects a hash of another length and a key it (or WebCrypto) refuses: neither is a valid
    // signature.
    return (
      (await verifyCantonHashSignature({ hash, signature, publicKey })) === true
    );
  } catch {
    return false;
  }
}
