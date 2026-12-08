/** The organization send-and-burn example, end to end over the real SDK and node-sdk's builders. */
import { describe, expect, it } from "vitest";

import { runOrganizationSendBurn } from "./organizationSendBurn.js";

const HOUR = 60 * 60_000;

describe("organization send and burn", () => {
  it("sends within the deadline and the app's policy, refuses the rest, and files then cancels a burn request", async () => {
    const result = await runOrganizationSendBurn();

    // The offer outlives the approval window by node-sdk's 24 hours.
    expect(result.transfer.ttlMs).toBeGreaterThan(20 * HOUR);
    expect(Date.parse(result.outgoing.executeBefore)).toBe(
      result.transfer.executeBefore.getTime(),
    );
    expect(result.outgoing.amount).toBe("60.0000000000");
    expect(result.refused).toEqual({
      overCap: "POLICY_DENIED",
      unsavedRecipient: "POLICY_DENIED",
      deadlineTooSoon: "INVALID_SIGNING_REQUEST",
    });
    expect(result.burnReference).toBe("acme-redemption-0001");
    expect(result.available).toEqual({
      afterSend: "190.0000000000",
      afterBurn: "165.0000000000",
      afterCancel: "190.0000000000",
    });
  });
});
