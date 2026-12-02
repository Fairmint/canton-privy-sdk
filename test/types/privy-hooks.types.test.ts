/**
 * `/react` and `/expo` against the real Privy packages (the pinned devDependencies, inside the peer ranges):
 * `@privy-io/react-auth` 3.52 and `@privy-io/expo` 0.80. Each Privy hook output the entries feed to the session must
 * stay assignable to the session's seams, and both entries must keep one hook contract. `tsc -p tsconfig.test.json` is
 * the check; nothing from Privy or React loads at runtime here.
 */
import type {
  useIdentityToken as useExpoIdentityToken,
  usePrivy as useExpoPrivy,
} from "@privy-io/expo";
import type {
  useCreateWallet as useExpoCreateWallet,
  useSignRawHash as useExpoSignRawHash,
} from "@privy-io/expo/extended-chains";
import type {
  getIdentityToken,
  useIdentityToken,
  usePrivy,
} from "@privy-io/react-auth";
import type {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import { describe, expect, expectTypeOf, it } from "vitest";

import type {
  CantonPrivyHookState,
  CantonPrivyUserWalletOptions,
  Cip103Provider,
  PrivyUserLike,
} from "../../src/browser.js";
import type * as expo from "../../src/expo.js";
import type { CantonPrivyError } from "../../src/index.js";
import type * as react from "../../src/react.js";

type Seam = {
  readonly user: PrivyUserLike | null;
  readonly signRawHash: CantonPrivyHookState["signRawHash"];
  readonly createWallet: NonNullable<CantonPrivyHookState["createWallet"]>;
  readonly login: NonNullable<CantonPrivyHookState["login"]>;
  readonly getAccessToken: () => Promise<string | null>;
  readonly fetchIdentityToken: () => Promise<string | null>;
};

/** Compiles only while react-auth 3.52's hook outputs fit the seams `/react` feeds them to. */
function reactAuthFits(
  privy: ReturnType<typeof usePrivy>,
  identity: ReturnType<typeof useIdentityToken>,
  fetchIdentityToken: typeof getIdentityToken,
  create: ReturnType<typeof useCreateWallet>,
  sign: ReturnType<typeof useSignRawHash>,
): Seam & { readonly identityToken: string | null; readonly ready: boolean } {
  return {
    user: privy.user,
    ready: privy.ready && privy.authenticated,
    signRawHash: sign.signRawHash,
    createWallet: create.createWallet,
    login: privy.login,
    getAccessToken: privy.getAccessToken,
    identityToken: identity.identityToken,
    fetchIdentityToken,
  };
}

/** Compiles only while expo 0.80's hook outputs fit the same seams (Expo has no login modal). */
function expoFits(
  privy: ReturnType<typeof useExpoPrivy>,
  identity: ReturnType<typeof useExpoIdentityToken>,
  create: ReturnType<typeof useExpoCreateWallet>,
  sign: ReturnType<typeof useExpoSignRawHash>,
): Omit<Seam, "login"> & { readonly ready: boolean } {
  return {
    user: privy.user,
    ready: privy.isReady,
    signRawHash: sign.signRawHash,
    createWallet: create.createWallet,
    getAccessToken: privy.getAccessToken,
    fetchIdentityToken: identity.getIdentityToken,
  };
}

/** `userWallet` takes either SDK's user and signRawHash as they come. */
function userWalletFits(
  reactUser: ReturnType<typeof usePrivy>["user"],
  expoUser: ReturnType<typeof useExpoPrivy>["user"],
  reactSign: ReturnType<typeof useSignRawHash>["signRawHash"],
  expoSign: ReturnType<typeof useExpoSignRawHash>["signRawHash"],
): readonly Pick<CantonPrivyUserWalletOptions, "user" | "signRawHash">[] {
  return [
    { user: reactUser, signRawHash: reactSign },
    { user: expoUser, signRawHash: expoSign },
  ];
}

describe("Privy's hooks fit /react and /expo", () => {
  it("type-checks (tsc -p tsconfig.test.json)", () => {
    expect([reactAuthFits, expoFits, userWalletFits]).toHaveLength(3);
  });

  it("useCantonPrivy and useConfirmQueue have one contract in both entries", () => {
    expectTypeOf<typeof react.useCantonPrivy>().toEqualTypeOf<
      typeof expo.useCantonPrivy
    >();
    expectTypeOf<typeof react.useConfirmQueue>().toEqualTypeOf<
      typeof expo.useConfirmQueue
    >();
    expectTypeOf<Parameters<typeof react.useCantonPrivy>[0]>().toMatchTypeOf<{
      readonly url: string;
    }>();
    type Result = ReturnType<typeof react.useCantonPrivy>;
    expectTypeOf<Result["provider"]>().toEqualTypeOf<Cip103Provider | null>();
    expectTypeOf<Result["error"]>().toEqualTypeOf<CantonPrivyError | null>();
    expectTypeOf<Result["connect"]>().toEqualTypeOf<() => Promise<void>>();
    expectTypeOf<Result["snapshot"]["phase"]>().toEqualTypeOf<
      "login" | "wallet" | "load" | "choose-party" | "build-provider" | "ready"
    >();
    type Queue = ReturnType<typeof react.useConfirmQueue>;
    // Answers name the request they answer: a stale click can never settle another request.
    expectTypeOf<Queue["approve"]>().toEqualTypeOf<(id: number) => void>();
    expectTypeOf<Queue["reject"]>().toEqualTypeOf<(id: number) => void>();
    expectTypeOf<Queue["approve"]>()
      .parameter(0)
      .toEqualTypeOf<NonNullable<Queue["current"]>["id"]>();
    expectTypeOf<Result["onboard"]>().toEqualTypeOf<
      (options?: react.CantonPrivyHookOnboardOptions) => Promise<void>
    >();
    expectTypeOf<NonNullable<Queue["current"]>["lines"]>().toEqualTypeOf<
      readonly (readonly [label: string, value: string])[]
    >();
    expectTypeOf<
      ReturnType<typeof expo.installCantonPrivyExpoCrypto>["digest"]
    >().toEqualTypeOf<"installed" | "present">();
  });
});
