import { describe, expect, test } from "vitest";

import { outcomeUnknown } from "../../../examples/wallet-gateway-privy/src/outcome.js";

/** The page of examples/wallet-gateway-privy must not call a transaction failed while the Gateway can still run it. */
describe("the Wallet Gateway example's submission errors", () => {
  test("the outcome is unknown after any error that is not a definite refusal", () => {
    for (const error of [
      // dapp-sdk's timeout, or a Gateway that could not be reached.
      Object.assign(new Error("Timed out"), { code: -32002 }),
      // The Gateway failed after it may have saved the transaction.
      { code: -32603, message: "Internal error" },
      // An answer that was cut short or is not JSON-RPC.
      new SyntaxError("Unexpected end of JSON input"),
      "text",
      null,
    ]) {
      expect(outcomeUnknown(error)).toMatch(
        /^unknown\. .*before you send again/u,
      );
    }
    expect(outcomeUnknown(new Error("why it failed"))).toContain(
      "why it failed",
    );
  });

  test("a refusal is final", () => {
    for (const code of [4001, 4100, 4200, -32003, -32600, -32601, -32602]) {
      expect(outcomeUnknown({ code, message: "refused" })).toBeNull();
    }
  });
});
