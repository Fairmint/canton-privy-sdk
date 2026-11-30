/**
 * The organization examples, end to end over the real SDK (backend, organization functions, node-sdk's token wallet,
 * the browser ticket check), with only Privy, the participant and the DA registry simulated.
 */
import { describe, expect, it, vi } from "vitest";

import {
  approveCantonPrivyOrganizationParty,
  proposeCantonPrivyOrganizationParty,
  proposeCantonPrivyOrganizationSigners,
} from "@fairmint/canton-privy-sdk/server";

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
    const proposal = await proposeCantonPrivyOrganizationParty({
      ...app.partyOptions(org, ALICE),
      partyHint: org.partyHint,
      ttlMs: 24 * HOUR,
    });
    if (proposal.status !== "pending") throw new Error("Expected pending.");
    return { app, org, ticket: proposal.ticket };
  }

  it("refuses an approval by someone outside the quorum before Privy is asked", async () => {
    const { app, org, ticket } = await pendingParty();
    const authorize = vi.spyOn(app.privy, "authorizeIntent");

    await expect(
      approveCantonPrivyOrganizationParty({
        ...app.partyOptions(org, MALLORY),
        ticket,
        approval: {
          userId: MALLORY.userId,
          jwt: app.privy.signIn(MALLORY.userId),
        },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(authorize).not.toHaveBeenCalled();
    expect(app.ledger.getState().parties).toHaveLength(0);
  });

  it("the app's actor check refuses a caller it does not admit, even carrying a member's token", async () => {
    const { app, org, ticket } = await pendingParty();
    const authorize = vi.spyOn(app.privy, "authorizeIntent");

    await expect(
      approveCantonPrivyOrganizationParty({
        ...app.partyOptions(org, MALLORY),
        ticket,
        approval: { userId: BOB.userId, jwt: app.privy.signIn(BOB.userId) },
      }),
    ).rejects.toMatchObject({ code: 4100 });
    expect(authorize).not.toHaveBeenCalled();
    expect(app.ledger.getState().parties).toHaveLength(0);
  });

  it("the app's signer policy refuses a change to a single signer before Privy is asked", async () => {
    const { app, org } = await pendingParty();
    const open = vi.spyOn(app.privy, "createKeyQuorumUpdateIntent");

    await expect(
      proposeCantonPrivyOrganizationSigners({
        ...app.signersOptions(org, ALICE),
        to: {
          threshold: 1,
          userIds: [ALICE.userId],
          authorizationPublicKeysDerBase64: [],
        },
        ttlMs: 24 * HOUR,
      }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(open).not.toHaveBeenCalled();
  });
});
