/** The organization ownership proof example, end to end over the real SDK and node-sdk's verification. */
import { describe, expect, it } from "vitest";

import { runOrganizationOwnershipProof } from "./organizationOwnershipProof.js";

describe("organization ownership proof", () => {
  it("two members approve the app's challenge, and node-sdk verifies the signature once", async () => {
    const result = await runOrganizationOwnershipProof();

    expect(result.approvalsAfterFirst).toEqual({ approved: 1, threshold: 2 });
    expect(result.partyId).toMatch(/^acme::1220[0-9a-f]{64}$/u);
    expect(result.verified).toBe(true);
    expect(result.verifiedAgain).toBe(false);
  });
});
