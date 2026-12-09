/** The organization state example, end to end over the real SDK and node-sdk's wallet. */
import { describe, expect, it } from "vitest";

import { SIM_ALICE } from "../../server/simulatedRegistry.js";
import { runOrganizationState } from "./organizationState.js";

describe("organization state", () => {
  it("a member reads holdings, offers and mint offers without approval; an outsider reads nothing and the reader signs nothing", async () => {
    const result = await runOrganizationState();

    expect(result.balance).toEqual({
      unlocked: "220.0000000000",
      holdings: 1,
    });
    expect(result.outgoing).toEqual([
      { receiver: SIM_ALICE, amount: "30.0000000000" },
    ]);
    expect(result.incoming).toEqual([{ amount: "40.0000000000" }]);
    expect(result.mintOffers).toEqual([{ amount: "75.0000000000" }]);
    expect(result.outsiderRead).toBe(4100);
    expect(result.writeThroughReader).toBe(4200);
  });
});
