/**
 * Ed25519 signature checks before anything signed is used. A Canton hash (a prepared transaction's 32-byte hash or a
 * topology transaction's 34-byte multi-hash) is checked with `@fairmint/canton-protocol/signature`; a CIP-0103
 * `signMessage` text, which is not a Canton hash, with its `verifyEd25519Signature`. Both keep one contract: a malformed key, hex
 * payload or base64 signature throws `CantonPrivyError` `INVALID_SIGNING_REQUEST`; anything else that is not a valid
 * signature, including a platform without Ed25519, resolves `false`. A failure never resolves `true`. Browser-safe.
 * Internal: not part of the public API (apps use `verifyCantonHashSignature` from `@fairmint/canton-protocol/signature`).
 */
import {
  verifyCantonHashSignature,
  verifyEd25519Signature,
} from "@fairmint/canton-protocol/signature";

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
    // canton-protocol rejects a hash of another length, a key WebCrypto refuses and a platform without Ed25519: none
    // of them is a valid signature.
    return (
      (await verifyCantonHashSignature({ hash, signature, publicKey })) === true
    );
  } catch {
    return false;
  }
}

/** Whether `signatureBase64` is the party key's Ed25519 signature over `message`, the exact bytes signed. */
export async function verifyMessageSignature(input: {
  readonly publicKeyDer: string;
  readonly message: Uint8Array;
  readonly signatureBase64: string;
}): Promise<boolean> {
  const publicKey = decodeCantonPublicKey(input.publicKeyDer);
  const signature = base64ToBytes(input.signatureBase64);
  if (signature.length !== SIGNATURE_LENGTH) return false;
  try {
    // canton-protocol's WebCrypto check; a platform without Ed25519 (UNSUPPORTED) is not a valid signature here.
    return (
      (await verifyEd25519Signature({
        message: input.message,
        signature,
        publicKey,
      })) === true
    );
  } catch {
    return false;
  }
}
