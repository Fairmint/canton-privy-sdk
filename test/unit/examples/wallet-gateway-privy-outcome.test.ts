import { describe, expect, test } from "vitest";

import { isOutcomeUnknown } from "../../../examples/wallet-gateway-privy/src/outcome.js";

/** The page of examples/wallet-gateway-privy must not call a transaction failed while the Gateway can still run it. */
describe("the Wallet Gateway example's submission errors", () => {
  test("dapp-sdk's timeout leaves the outcome unknown", () => {
    const timeout = Object.assign(
      new Error("Timed out waiting for transaction approval"),
      { code: -32002 },
    );
    expect(isOutcomeUnknown(timeout)).toBe(true);
    expect(isOutcomeUnknown({ code: -32002, message: "timeout" })).toBe(true);
  });

  test("a rejection is final, and other errors keep their message", () => {
    for (const error of [
      { code: -32003, message: "Transaction rejected" },
      { code: 4001, message: "User rejected" },
      new Error("Not connected."),
      "text",
      null,
    ]) {
      expect(isOutcomeUnknown(error)).toBe(false);
    }
  });
});
