import { describe, expect, it } from "vitest";

import { bytesToBase64 } from "@fairmint/canton-privy-sdk";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  buildWalletOwnershipMessage,
  type WalletOwnershipChallenge,
  type WalletOwnershipProof,
} from "@fairmint/canton-node-sdk/wallets";

import { verifyOwnershipInPage } from "./ownership";

const NOW = Date.parse("2030-01-01T00:00:00.000Z");

async function signer() {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKey = bytesToBase64(
    new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
  );
  const partyId = `holder::${fingerprintEd25519PublicKey(publicKey)}`;
  const prove = async (
    challenge: WalletOwnershipChallenge,
    party = partyId,
    message = buildWalletOwnershipMessage({ ...challenge, partyId: party }),
  ): Promise<WalletOwnershipProof> => ({
    partyId: party,
    publicKey,
    message,
    signature: bytesToBase64(
      new Uint8Array(
        await crypto.subtle.sign(
          { name: "Ed25519" },
          pair.privateKey,
          new TextEncoder().encode(message),
        ),
      ),
    ),
  });
  return { partyId, prove };
}

const challenge: WalletOwnershipChallenge = {
  domain: "canton-privy-demo.localhost",
  nonce: "nonce-0123456789abcdef",
  issuedAt: new Date(NOW).toISOString(),
  expiresAt: new Date(NOW + 5 * 60_000).toISOString(),
  network: "canton:local-simulation",
};

describe("verifyOwnershipInPage", () => {
  it("verifies the exact issued challenge for the party", async () => {
    const { partyId, prove } = await signer();
    await expect(
      verifyOwnershipInPage(await prove(challenge), {
        challenge,
        partyId,
        now: () => NOW,
      }),
    ).resolves.toStrictEqual({ verified: true, verifiedBy: "page", partyId });
  });

  it("rejects a tampered message, a wrong nonce, an expired challenge and a key of another party", async () => {
    const { partyId, prove } = await signer();
    const expected = { challenge, partyId, now: () => NOW };

    const proof = await prove(challenge);
    const tampered = {
      ...proof,
      message: proof.message.replace("Nonce", "Nonce "),
    };
    await expect(
      verifyOwnershipInPage(tampered, expected),
    ).resolves.toMatchObject({
      verified: false,
      reason: "message-mismatch",
    });
    // Signed (validly) for another challenge.
    const otherNonce = await prove({
      ...challenge,
      nonce: "another-nonce-0123456789",
    });
    await expect(
      verifyOwnershipInPage(otherNonce, expected),
    ).resolves.toMatchObject({
      verified: false,
      reason: "message-mismatch",
    });
    await expect(
      verifyOwnershipInPage(proof, {
        ...expected,
        now: () => NOW + 5 * 60_000,
      }),
    ).resolves.toMatchObject({ verified: false, reason: "expired" });
    // A party whose namespace is not this key's fingerprint, though the message names it.
    const stranger = `holder::1220${"0".repeat(64)}`;
    await expect(
      verifyOwnershipInPage(await prove(challenge, stranger), {
        ...expected,
        partyId: stranger,
      }),
    ).resolves.toMatchObject({
      verified: false,
      reason: "key-not-bound-to-party",
    });
    // A signature over other bytes.
    await expect(
      verifyOwnershipInPage(
        {
          ...proof,
          signature: (await prove(challenge, partyId, `${proof.message} `))
            .signature,
        },
        expected,
      ),
    ).resolves.toMatchObject({ verified: false, reason: "bad-signature" });
  });
});
