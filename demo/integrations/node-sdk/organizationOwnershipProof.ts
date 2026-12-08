/**
 * An organization proves it owns its party: the app issues a node-sdk ownership challenge that lives as long as the
 * approval window, a member proposes signing it (`propose({ kind: "message" })`), two of three members approve, and
 * the app verifies the signature with node-sdk's `verifyWalletOwnership`, unchanged from a personal wallet's proof.
 * Nothing reaches the ledger.
 *
 * Run it with `npm run org:ownership-proof`.
 */
import { verifyWalletOwnership } from "@fairmint/canton-node-sdk";
import { buildWalletOwnershipMessage } from "@fairmint/canton-node-sdk/wallets";

import { OWNERSHIP_DOMAIN } from "../../server/ownershipChallenges.js";
import {
  OrganizationApp,
  RESUME_JOB,
  type OrgAuth,
} from "../../server/organization/organizationApp.js";
import { SIMULATION_NETWORK_ID } from "../../server/simulationService.js";

const HOUR = 60 * 60_000;
const ALICE: OrgAuth = { userId: "did:privy:alice" };
const BOB: OrgAuth = { userId: "did:privy:bob" };
const CAROL: OrgAuth = { userId: "did:privy:carol" };

export interface OwnershipProofResult {
  readonly partyId: string;
  /** The members' approvals after Alice's, against the threshold: 1 of 2. */
  readonly approvalsAfterFirst: {
    readonly approved: number;
    readonly threshold: number;
  };
  readonly verified: boolean;
  /** The same proof verified a second time: refused, since each challenge gets one verdict. */
  readonly verifiedAgain: boolean;
}

export async function runOrganizationOwnershipProof(
  log: (line: string) => void = () => {},
): Promise<OwnershipProofResult> {
  const app = await OrganizationApp.create();
  const accessTokens = {
    alice: app.privy.signIn(ALICE.userId),
    bob: app.privy.signIn(BOB.userId),
  };

  // 1. A 2-of-3 organization. Its party ID is known from the wallet's key, so it can prove ownership of it before
  //    (or without) allocating it; the other examples allocate it.
  const org = await app.createOrganization({
    organizationId: "acme",
    displayName: "Acme",
    partyHint: "acme",
    userIds: [ALICE.userId, BOB.userId, CAROL.userId],
    threshold: 2,
  });
  log(`Created wallet ${org.walletId}, owned by a 2-of-3 key quorum.`);

  // 2. The app issues a challenge valid for the whole approval window (a personal proof's 5 minutes would expire
  //    before the members approve) and records its text: the wallet's policy signs only messages the app issued.
  const ttlMs = 24 * HOUR;
  const issuedAt = Date.now();
  const challenge = {
    domain: OWNERSHIP_DOMAIN,
    nonce: Array.from(
      globalThis.crypto.getRandomValues(new Uint8Array(24)),
      (byte) => byte.toString(16).padStart(2, "0"),
    ).join(""),
    issuedAt: new Date(issuedAt).toISOString(),
    expiresAt: new Date(issuedAt + ttlMs).toISOString(),
    network: SIMULATION_NETWORK_ID,
  };
  const text = buildWalletOwnershipMessage({
    ...challenge,
    partyId: org.partyId,
  });
  app.issueMessage(org, text);

  // 3. Alice proposes signing exactly that text.
  const ticket = await app.organization(org, ALICE).propose({
    kind: "message",
    message: text,
    ttlMs,
  });
  if (ticket.kind !== "message") throw new Error("Expected a message ticket.");
  log(`Alice proposed signing:\n${ticket.message}`);

  // 4. Each member reads the text from the ticket (Privy's dashboard shows only hex) and approves with their own access
  //    token. Alice's approval leaves it pending; Bob's meets the threshold and Privy signs.
  const first = await app.organization(org, ALICE).approve(ticket, {
    userId: ALICE.userId,
    jwt: accessTokens.alice,
  });
  if (first.state !== "pending") throw new Error("Expected pending.");
  log(
    `Alice approved: ${String(first.approvals)} of ${String(first.required)}.`,
  );
  await app.organization(org, BOB).approve(ticket, {
    userId: BOB.userId,
    jwt: accessTokens.bob,
  });

  // 5. The app's job reads the signature back (as after Privy's webhook): the SDK returns it only once it verifies
  //    against the wallet's key and the current signers approved it.
  const signed = await app.organization(org, RESUME_JOB).status(ticket);
  if (signed.state !== "executed" || signed.kind !== "message") {
    throw new Error("Expected the signature.");
  }
  log(`Bob approved: signed as ${signed.partyId}.`);

  // 6. node-sdk verifies the proof against every field the app issued. The app takes the challenge back first, so
  //    each gets one verdict.
  const proof = {
    partyId: org.partyId,
    publicKey: org.publicKeyDer,
    message: signed.message,
    signature: signed.signature,
  };
  const verify = () =>
    app.takeMessage(org, proof.message) &&
    verifyWalletOwnership(proof, {
      expectedNonce: challenge.nonce,
      expectedDomain: challenge.domain,
      expectedNetwork: challenge.network,
      expectedIssuedAt: challenge.issuedAt,
      expectedExpiresAt: challenge.expiresAt,
      expectedPartyId: org.partyId,
      maxAgeMs: ttlMs,
    }).verified;
  const verified = verify();
  log(`node-sdk verifyWalletOwnership: ${String(verified)}.`);

  return {
    partyId: org.partyId,
    approvalsAfterFirst: {
      approved: first.approvals,
      threshold: first.required,
    },
    verified,
    verifiedAgain: verify(),
  };
}
