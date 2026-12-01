/**
 * Static build only: a stand-in for the node-sdk path's app server (`server.ts`), run in the page. node-sdk's challenger
 * and `verifyWalletOwnership` are Node-only by design ("a check in the browser proves nothing": any script can call it
 * with made-up input), so the static build answers the same two routes, in the challenger's wire format, with the
 * playground's hand-written challenge store and an exact-match check here. The page code (`wallet.ts`) is unchanged:
 * `requestWalletOwnershipVerdict` gets this as its `fetch`. A real app verifies on its server, as the local server does.
 *
 * Exact match: the message must be exactly what `buildWalletOwnershipMessage` gives for the challenge issued with the
 * token and its party (domain, nonce, network, party and validity window all at once), the challenge must not have
 * expired, the key's Canton fingerprint must be the party's namespace, and the Ed25519 signature must verify over the
 * message's UTF-8 bytes.
 */
import { base64ToBytes } from "../../src/base64.js";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  buildWalletOwnershipMessage,
  type WalletOwnershipChallenge,
  type WalletOwnershipProof,
  type WalletOwnershipVerdict,
} from "@fairmint/canton-node-sdk/wallets";

import type { ChallengeStore } from "../../server/ownershipChallenges.js";
import { NODE_SDK_OWNERSHIP_URLS } from "./wallet.js";

/** The challenger's two routes, answered in the page over `challenges` (the token is the challenge's nonce). */
export function createPageOwnershipRoutes(
  challenges: ChallengeStore,
  now: () => number = Date.now,
): (request: Request) => Promise<Response | null> {
  return async (request) => {
    const { pathname } = new URL(request.url);
    const { challengeUrl, verifyUrl } = NODE_SDK_OWNERSHIP_URLS;
    if (pathname !== challengeUrl && pathname !== verifyUrl) return null;
    const body = (await request.json()) as Record<string, unknown>;
    if (pathname === challengeUrl) {
      // As node-sdk's challenger: the CIP-0103 network id of the DA network the page names.
      const network = body["network"] === "mainnet" ? "mainnet" : "devnet";
      const challenge = challenges.issue(
        String(body["partyId"]),
        `canton:${network}`,
      );
      return Response.json({ data: { challenge, token: challenge.nonce } });
    }
    const issued = challenges.take(String(body["token"]));
    const proof = body["proof"];
    return Response.json({
      data: !issued
        ? failure(
            "challenge-used",
            "The challenge is unknown, already used or expired.",
          )
        : isProof(proof)
          ? await verifyOwnershipInPage(proof, { ...issued, now })
          : failure(
              "malformed-proof",
              "The proof is not an object of strings.",
            ),
    });
  };
}

export async function verifyOwnershipInPage(
  proof: WalletOwnershipProof,
  expected: {
    readonly challenge: WalletOwnershipChallenge;
    readonly partyId: string;
    readonly now?: () => number;
  },
): Promise<WalletOwnershipVerdict> {
  const { challenge, partyId } = expected;
  const now = (expected.now ?? Date.now)();
  const canonical = buildWalletOwnershipMessage({ ...challenge, partyId });
  if (proof.partyId !== partyId || proof.message !== canonical) {
    return failure(
      "malformed-message",
      "The signed text is not the issued challenge for this party.",
    );
  }
  if (now >= Date.parse(challenge.expiresAt)) {
    return failure("expired", "The challenge has expired.");
  }
  let fingerprint: string;
  let rawKey: Uint8Array;
  let signature: Uint8Array;
  try {
    fingerprint = fingerprintEd25519PublicKey(proof.publicKey);
    rawKey = base64ToBytes(proof.publicKey).slice(-32);
    signature = base64ToBytes(proof.signature);
  } catch {
    return failure("malformed-proof", "The key or signature is not base64.");
  }
  if (fingerprint !== partyId.slice(partyId.indexOf("::") + 2)) {
    return failure(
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
    ? {
        verified: true,
        partyId,
        publicKeyFingerprint: fingerprint,
        claimedNetwork: challenge.network ?? null,
        verifiedAt: new Date(now).toISOString(),
      }
    : failure(
        "bad-signature",
        "The signature does not verify against the key.",
      );
}

function failure(
  reason: Extract<WalletOwnershipVerdict, { verified: false }>["reason"],
  message: string,
): WalletOwnershipVerdict {
  return { verified: false, reason, message };
}

function isProof(value: unknown): value is WalletOwnershipProof {
  if (typeof value !== "object" || value === null) return false;
  const fields = value as Record<string, unknown>;
  return ["partyId", "publicKey", "message", "signature"].every(
    (key) => typeof fields[key] === "string",
  );
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}
