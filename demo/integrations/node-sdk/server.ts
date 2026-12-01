/**
 * The node-sdk path, app server half: verify a wallet ownership proof with canton-node-sdk's `verifyWalletOwnership`
 * (the package root, Node only) against every field the server issued: the nonce, domain, network, validity window
 * and party. The challenge is taken once, so a proof verifies once.
 */
import { verifyWalletOwnership } from "@fairmint/canton-node-sdk";
import type { WalletOwnershipChallenge } from "@fairmint/canton-node-sdk/wallets";

import {
  OWNERSHIP_DOMAIN,
  type ChallengeTaker,
  type OwnershipVerdict,
} from "../../server/ownershipChallenges.js";

export function verifyNodeSdkOwnership(
  challenges: ChallengeTaker,
  nonce: string,
  proof: unknown,
  now: () => number = Date.now,
): OwnershipVerdict {
  const issued = challenges.take(nonce);
  if (!issued) {
    return {
      verified: false,
      verifiedBy: "server",
      reason: "unknown-challenge",
      message: "The challenge is unknown, already used or expired.",
    };
  }
  // A real app also checks here that `issued.partyId` belongs to the signed-in user.
  const { partyId } = issued;
  const challenge = issued.challenge satisfies WalletOwnershipChallenge;
  const result = verifyWalletOwnership(proof, {
    expectedNonce: challenge.nonce,
    expectedDomain: OWNERSHIP_DOMAIN,
    expectedPartyId: partyId,
    ...(challenge.network !== undefined
      ? { expectedNetwork: challenge.network }
      : {}),
    expectedIssuedAt: challenge.issuedAt,
    expectedExpiresAt: challenge.expiresAt,
    now: new Date(now()),
  });
  return result.verified
    ? { verified: true, verifiedBy: "server", partyId: result.partyId }
    : {
        verified: false,
        verifiedBy: "server",
        reason: result.reason,
        message: result.message,
      };
}
