/**
 * The SDK takes `@privy-io/react-auth`'s hooks structurally and never imports Privy. Against the real package (the
 * pinned devDependency, inside the supported optional peer range): `useSignRawHash().signRawHash`,
 * `useCreateWallet().createWallet` and `usePrivy().user` must stay assignable to the SDK's seams. `tsc -p
 * tsconfig.test.json` is the check; nothing from Privy loads at runtime here.
 */
import type { usePrivy } from "@privy-io/react-auth";
import type {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import { describe, expect, it } from "vitest";

import type {
  CantonPrivyHookState,
  CantonPrivyUserSignedWallet,
  PrivyUserLike,
} from "../../src/browser.js";

type PrivySignRawHash = ReturnType<typeof useSignRawHash>["signRawHash"];
type PrivyCreateWallet = ReturnType<typeof useCreateWallet>["createWallet"];
type PrivyUser = ReturnType<typeof usePrivy>["user"];

/** Compiles only while each Privy hook value is assignable to the SDK's seam. */
function assignable(
  signRawHash: PrivySignRawHash,
  createWallet: PrivyCreateWallet,
  user: PrivyUser,
) {
  const sign: CantonPrivyUserSignedWallet["signRawHash"] = signRawHash;
  const create: NonNullable<CantonPrivyHookState["createWallet"]> =
    createWallet;
  const linked: PrivyUserLike | null = user;
  return [sign, create, linked] as const;
}

describe("@privy-io/react-auth hooks fit the SDK's seams", () => {
  it("type-checks (tsc -p tsconfig.test.json)", () => {
    expect(typeof assignable).toBe("function");
  });
});
