/**
 * `createCantonPrivyProviderAdapter` assigns to DA's `ProviderAdapter` (`@canton-network/core-wallet-discovery`, a
 * type-only devDependency), what `@canton-network/dapp-sdk` takes in `sdk.init({ additionalAdapters })`.
 */
import type { ProviderAdapter } from "@canton-network/core-wallet-discovery";
import { describe, expectTypeOf, it } from "vitest";

import {
  createCantonPrivyProviderAdapter,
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
});
