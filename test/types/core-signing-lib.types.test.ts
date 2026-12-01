/**
 * `privySigningDriverMethods` is structurally `@canton-network/core-signing-lib`'s `Methods` (1.18), the nine methods a
 * Wallet Gateway signing driver's `controller(userId)` returns. Type-only: nothing from Digital Asset loads at runtime,
 * here or in the SDK. `tsc -p tsconfig.test.json` is the check.
 */
import type { Methods } from "@canton-network/core-signing-lib";
import { describe, expect, it } from "vitest";

import type { PrivySigningDriverMethods } from "../../src/privy-node.js";

/** Compiles only while the driver's methods are assignable to core-signing-lib's. */
function assignable(methods: PrivySigningDriverMethods): Methods {
  return methods;
}

describe("core-signing-lib Methods", () => {
  it("is satisfied by privySigningDriverMethods (checked by tsc)", () => {
    expect(assignable).toBeTypeOf("function");
  });
});
