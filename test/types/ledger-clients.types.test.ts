/**
 * The ledger transport contract against real clients, at the type level: DA's `LedgerProvider`
 * (`@canton-network/core-provider-ledger` 1.18.0, what `@canton-network/wallet-sdk` 1.7.0 builds) and this package's
 * `createLedgerApiFetch` assign to `CantonLedgerApi` with no glue, and both go straight into `createCantonPrivyServer`.
 * DA's packages are type-only devDependencies: nothing here runs DA's code. (node-sdk's half lives in
 * `examples/devnet-reference`, which pins node-sdk; this package has no node-sdk dependency of any kind.)
 */
import type { LedgerProvider } from "@canton-network/core-provider-ledger";
import { describe, expect, expectTypeOf, it } from "vitest";

import {
  createLedgerApiFetch,
  type CantonLedgerApi,
  type CantonPrivyServerOptions,
} from "../../src/server.js";

describe("CantonLedgerApi", () => {
  it("is satisfied by DA's LedgerProvider as it is", () => {
    expectTypeOf<LedgerProvider>().toExtend<CantonLedgerApi>();
    const options = (provider: LedgerProvider) =>
      ({
        ledgerApi: provider,
        userId: "app-user",
      }) satisfies Pick<
        CantonPrivyServerOptions<unknown>,
        "ledgerApi" | "userId"
      >;
    expect(typeof options).toBe("function");
  });

  it("is satisfied by createLedgerApiFetch", () => {
    expectTypeOf(createLedgerApiFetch).returns.toExtend<CantonLedgerApi>();
    const ledgerApi: CantonLedgerApi = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => "token",
    });
    expect(typeof ledgerApi.request).toBe("function");
  });

  it("takes the calls the core makes", () => {
    const call = (api: CantonLedgerApi) =>
      api.request(
        {
          method: "ledgerApi",
          params: {
            requestMethod: "get",
            resource: "/v2/parties/{party}",
            path: { party: "alice::1220" },
            query: { pageSize: 10 },
          },
        },
        { semantics: "read" },
      );
    expectTypeOf(call).returns.toEqualTypeOf<Promise<unknown>>();
  });
});
