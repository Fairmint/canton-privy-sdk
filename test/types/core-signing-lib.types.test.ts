/**
 * `privySigningDriverMethods` is structurally `@canton-network/core-signing-lib`'s `Methods`, what a Wallet Gateway
 * signing driver's `controller(userId)` returns. Checked by `tsc -p tsconfig.test.json`.
 */
import type { Methods } from "@canton-network/core-signing-lib";
import { describe, expect, it } from "vitest";

import type { PrivySigningDriverMethods } from "../../src/privy-node.js";

function assignable(methods: PrivySigningDriverMethods): Methods {
  return methods;
}

describe("core-signing-lib Methods", () => {
  it("is satisfied by privySigningDriverMethods (checked by tsc)", () => {
    expect(assignable).toBeTypeOf("function");
  });
});
