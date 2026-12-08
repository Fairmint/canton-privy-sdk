/**
 * The organization examples, end to end over the real SDK (backend, organization functions, the token-wallet rules,
 * the browser ticket check), with only Privy, the participant and the DA registry simulated.
 */
import { describe, expect, it, vi } from "vitest";

import { runMultiSignerOrganization } from "./multiSigner.js";
import { runOneSignerOrganization } from "./oneSigner.js";
import { OrganizationApp } from "./organizationApp.js";

const HOUR = 60 * 60_000;
const ALICE = { userId: "did:privy:alice" };
const BOB = { userId: "did:privy:bob" };
const MALLORY = { userId: "did:privy:mallory" };

describe("organization examples", () => {
  it("one signer: creates the party, accepts a mint offer and adds a backup signer on the same party", async () => {
    const lines: string[] = [];
    const result = await runOneSignerOrganization((line) => lines.push(line));

    expect(result.partyId).toMatch(/^acme-solo::1220[0-9a-f]{64}$/u);
    expect(result.mintAccepted.title).toBe("Accept mint offer");
    expect(result.tokens).toMatchObject({ holdings: 1, mintOffers: 0 });
    expect(result.signersAfter).toEqual([ALICE.userId, BOB.userId]);
    expect(result.partyIdAfterSignerChange).toBe(result.partyId);
    expect(lines.join("\n")).not.toMatch(/demo-access-token/u);
  });

  it("m of n: one approval leaves it pending, the second allocates; a replaced signer keeps the party", async () => {
    const result = await runMultiSignerOrganization();

    expect(result.partyApprovalsAfterFirst).toEqual({
      approved: 1,
      threshold: 2,
    });
    expect(result.partyId).toMatch(/^acme::1220[0-9a-f]{64}$/u);
    expect(result.signersAfter).toEqual([
      ALICE.userId,
      BOB.userId,
      "did:privy:dave",
    ]);
    expect(result.partyIdAfterSignerChange).toBe(result.partyId);
    expect(result.tokens).toMatchObject({ holdings: 1, mintOffers: 0 });
  });
});

describe("the example app's checks", () => {
  async function pendingParty() {
    const app = await OrganizationApp.create();
    const org = await app.createOrganization({
      organizationId: "acme",
      displayName: "Acme",
      partyHint: "acme",
      userIds: [ALICE.userId, BOB.userId],
      threshold: 2,
    });
    const ticket = await app.organization(org, ALICE).propose({
      kind: "party",
      partyHint: org.partyHint,
      ttlMs: 24 * HOUR,
    });
    await expect(
      app.organization(org, ALICE).status(ticket),
    ).resolves.toMatchObject({ state: "pending" });
    return { app, org, ticket };
  }

  it("refuses an approval by someone outside the quorum before Privy is asked", async () => {
    const { app, org, ticket } = await pendingParty();
    const authorize = vi.spyOn(app.privy, "authorizeIntent");

    await expect(
      app.organization(org, MALLORY).approve(ticket, {
        userId: MALLORY.userId,
        jwt: app.privy.signIn(MALLORY.userId),
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(authorize).not.toHaveBeenCalled();
    expect(app.ledger.getState().parties).toHaveLength(0);
  });

  it("the app's actor check refuses a caller it does not admit, even carrying a member's token", async () => {
    const { app, org, ticket } = await pendingParty();
    const authorize = vi.spyOn(app.privy, "authorizeIntent");

    await expect(
      app.organization(org, MALLORY).approve(ticket, {
        userId: BOB.userId,
        jwt: app.privy.signIn(BOB.userId),
      }),
    ).rejects.toMatchObject({ code: "POLICY_DENIED", rpcCode: 4100 });
    expect(authorize).not.toHaveBeenCalled();
    expect(app.ledger.getState().parties).toHaveLength(0);
  });

  it("the app's signer policy refuses a change to a single signer before Privy is asked", async () => {
    const { app, org } = await pendingParty();
    const open = vi.spyOn(app.privy, "createKeyQuorumUpdateIntent");

    await expect(
      app.organization(org, ALICE).propose({
        kind: "signers",
        to: { threshold: 1, userIds: [ALICE.userId] },
        ttlMs: 24 * HOUR,
      }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(open).not.toHaveBeenCalled();
  });

  it("the wallet's policy signs only a message the app issued for this organization", async () => {
    const { app, org } = await pendingParty();
    const open = vi.spyOn(app.privy, "createRawSignIntent");
    const issued = `Acme Corp. approves the 2027 budget. Reference 4b1f0c9e-7a2d-4e6b-8f3a-1c5d9e2b7a40.`;
    app.issueMessage(org, issued);
    const forged = issued.replace("approves", "rejects");

    await expect(
      app
        .organization(org, ALICE)
        .propose({ kind: "message", message: forged, ttlMs: HOUR }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(open).not.toHaveBeenCalled();
  });
});
