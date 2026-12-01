/**
 * The node-sdk path's verifier for the static build: node-sdk's `verifyWalletOwnership` is exported from the package
 * root, which is Node-only, so a page cannot run it (a finding: the browser-safe `wallets` entry has the prover and
 * the message builder, not the verifier). This exact-match check in the page proves nothing to anyone but the
 * simulation (any script can call it with made-up input); a real app verifies on its server (`server.ts`), as the
 * local server does.
 *
 * Exact match: the message must be exactly what `buildWalletOwnershipMessage` gives for the challenge the page issued
 * and the expected party (domain, nonce, network, party and validity window all at once), the challenge must not have
 * expired, the key's Canton fingerprint must be the party's namespace, and the Ed25519 signature must verify over the
 * message's UTF-8 bytes.
 */
import { base64ToBytes } from "../../src/base64.js";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  buildWalletOwnershipMessage,
  type WalletOwnershipChallenge,
  type WalletOwnershipProof,
} from "@fairmint/canton-node-sdk/wallets";

import type { OwnershipVerdict } from "../../server/ownershipChallenges.js";

export async function verifyOwnershipInPage(
  proof: WalletOwnershipProof,
  expected: {
    readonly challenge: WalletOwnershipChallenge;
    readonly partyId: string;
    readonly now?: () => number;
  },
): Promise<OwnershipVerdict> {
  const fail = (reason: string, message: string): OwnershipVerdict => ({
    verified: false,
    verifiedBy: "page",
    reason,
    message,
  });
  const { challenge, partyId } = expected;
  const canonical = buildWalletOwnershipMessage({ ...challenge, partyId });
  if (proof.partyId !== partyId || proof.message !== canonical) {
    return fail(
      "message-mismatch",
      "The signed text is not the issued challenge for this party.",
    );
  }
  if ((expected.now ?? Date.now)() >= Date.parse(challenge.expiresAt)) {
    return fail("expired", "The challenge has expired.");
  }
  let fingerprint: string;
  let rawKey: Uint8Array;
  let signature: Uint8Array;
  try {
    fingerprint = fingerprintEd25519PublicKey(proof.publicKey);
    rawKey = base64ToBytes(proof.publicKey).slice(-32);
    signature = base64ToBytes(proof.signature);
  } catch {
    return fail("malformed-proof", "The key or signature is not base64.");
  }
  if (fingerprint !== partyId.slice(partyId.indexOf("::") + 2)) {
    return fail(
      "key-not-bound-to-party",
      "The key's Canton fingerprint is not the party's namespace.",
    );
  }
  let verified = false;
  try {
    const key = await globalThis.crypto.subtle.importKey(
      "raw",
      toArrayBuffer(rawKey),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    verified = await globalThis.crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      toArrayBuffer(signature),
      toArrayBuffer(new TextEncoder().encode(proof.message)),
    );
  } catch {
    verified = false;
  }
  return verified
    ? { verified: true, verifiedBy: "page", partyId }
    : fail("bad-signature", "The signature does not verify against the key.");
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}
