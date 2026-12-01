/**
 * The dapp-sdk adapter contract at the type level: `createCantonPrivyProviderAdapter` assigns to DA's `ProviderAdapter`
 * (`@canton-network/core-wallet-discovery` 1.18.0, what `@canton-network/dapp-sdk` 1.10.0 takes in
 * `sdk.init({ additionalAdapters })`), and its provider to the `Provider<RpcTypes>` DA's `provider()` returns. DA's packages are type-only
 * devDependencies: nothing here runs DA's code.
 */
import type { ProviderAdapter } from "@canton-network/core-wallet-discovery";
import { describe, expect, expectTypeOf, it } from "vitest";

import {
  createCantonPrivyProviderAdapter,
  type CantonPrivySessionLike,
  type Cip103AdapterProvider,
  type Cip103ProviderAdapter,
} from "../../src/browser.js";

describe("Cip103ProviderAdapter", () => {
  it("is a dapp-sdk ProviderAdapter", () => {
    expectTypeOf<Cip103ProviderAdapter>().toExtend<ProviderAdapter>();
    expectTypeOf(
      createCantonPrivyProviderAdapter,
    ).returns.toExtend<ProviderAdapter>();
  });

  it("hands dapp-sdk a Provider<RpcTypes>", () => {
    type DappProvider = ReturnType<ProviderAdapter["provider"]>;
    expectTypeOf<Cip103AdapterProvider>().toExtend<DappProvider>();
    expectTypeOf<
      Awaited<ReturnType<Cip103ProviderAdapter["restore"]>>
    >().toExtend<DappProvider | null>();
  });

  it("goes into additionalAdapters as it is", () => {
    const init = (session: CantonPrivySessionLike) => {
      const additionalAdapters: ProviderAdapter[] = [
        createCantonPrivyProviderAdapter({ session, name: "Privy" }),
      ];
      return additionalAdapters;
    };
    expect(typeof init).toBe("function");
  });
});
