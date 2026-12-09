/** The organization signers-change example, end to end over the real SDK and node-sdk's builders. */
import { describe, expect, it } from "vitest";

import { runOrganizationSignersChange } from "./organizationSignersChange.js";

describe("organization signers change", () => {
  it("moves 2 of 3 to 3 of 4 on the same party, and the superseded proposal is proposed again and executes", async () => {
    const result = await runOrganizationSignersChange();

    expect(result.partyIdAfter).toBe(result.partyIdBefore);
    expect(result.signersAfter).toEqual({
      userIds: [
        "did:privy:alice",
        "did:privy:bob",
        "did:privy:dave",
        "did:privy:erin",
      ],
      threshold: 3,
    });
    expect(result.supersededTheWaitingProposal).toBe(true);
    // Adopting the change rejected its intent at Privy: final, and never executed.
    expect(result.oldProposal).toMatchObject({ state: "rejected" });
    expect(result.reproposedAfterTwo).toMatchObject({
      state: "pending",
      approvals: 2,
      required: 3,
    });
    expect(result.reproposed).toMatchObject({
      state: "executed",
      kind: "transaction",
    });
  });
});
