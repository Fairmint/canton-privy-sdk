/** The organization token-actions example, end to end over the real SDK and node-sdk's builders. */
import { describe, expect, it } from "vitest";

import { runOrganizationTokenActions } from "./organizationTokenActions.js";

describe("organization token actions", () => {
  it("proposes, approves and executes every answer and housekeeping action through node-sdk's prepare", async () => {
    const result = await runOrganizationTokenActions();

    expect(result.executed).toEqual([
      "mintOffer.accept",
      "mintOffer.reject",
      "transfer.reject",
      "transfer",
      "transfer.withdraw",
      "preapproval.create",
      "preapproval.remove",
    ]);
    expect(result.after).toEqual({
      available: "250.0000000000",
      mintOffers: 0,
      incoming: 0,
      outgoing: 0,
      preapprovals: 0,
    });
  });
});
