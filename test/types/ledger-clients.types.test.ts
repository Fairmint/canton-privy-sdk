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
  type CantonLedgerPort,
  type CantonPartyPort,
  type CantonPrivyPolicy,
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

describe("CantonPrivyServerOptions", () => {
  // The options every shape shares; only how the server reaches the participant varies.
  interface Common {
    readonly audience: string;
    readonly networkId: string;
    readonly secret: string;
    readonly policy: CantonPrivyPolicy<unknown>;
  }
  type Options = CantonPrivyServerOptions<unknown>;
  interface Api {
    readonly ledgerApi: CantonLedgerApi;
    readonly userId: string;
  }

  it("takes ledgerApi with userId, and at most one replaced port", () => {
    expectTypeOf<Common & Api>().toExtend<Options>();
    expectTypeOf<
      Common & Api & { readonly identityProviderId: string }
    >().toExtend<Options>();
    expectTypeOf<
      Common & Api & { readonly parties: CantonPartyPort }
    >().toExtend<Options>();
    expectTypeOf<
      Common & Api & { readonly parties: false }
    >().toExtend<Options>();
    expectTypeOf<
      Common & Api & { readonly ledger: CantonLedgerPort }
    >().toExtend<Options>();
  });

  it("takes a ledger port without ledgerApi, with or without a party port", () => {
    expectTypeOf<
      Common & { readonly ledger: CantonLedgerPort }
    >().toExtend<Options>();
    expectTypeOf<
      Common & {
        readonly ledger: CantonLedgerPort;
        readonly parties: CantonPartyPort;
      }
    >().toExtend<Options>();
    expectTypeOf<
      Common & { readonly ledger: CantonLedgerPort; readonly parties: false }
    >().toExtend<Options>();
  });

  it("refuses every other shape", () => {
    // Neither ledgerApi nor ledger: there is no default transport.
    expectTypeOf<Common>().not.toExtend<Options>();
    expectTypeOf<
      Common & { readonly parties: CantonPartyPort }
    >().not.toExtend<Options>();
    // ledgerApi without userId.
    expectTypeOf<
      Common & { readonly ledgerApi: CantonLedgerApi }
    >().not.toExtend<Options>();
    // userId or identityProviderId without ledgerApi.
    expectTypeOf<
      Common & { readonly ledger: CantonLedgerPort; readonly userId: string }
    >().not.toExtend<Options>();
    expectTypeOf<
      Common & {
        readonly ledger: CantonLedgerPort;
        readonly identityProviderId: string;
      }
    >().not.toExtend<Options>();
    // ledgerApi with both ports replaced would serve nothing.
    expectTypeOf<
      Common &
        Api & {
          readonly ledger: CantonLedgerPort;
          readonly parties: CantonPartyPort | false;
        }
    >().not.toExtend<Options>();
  });

  it("is checked at the call site", () => {
    const shapes = (common: Common, ledgerApi: CantonLedgerApi) => {
      const accepted: Options = { ...common, ledgerApi, userId: "app-user" };
      // @ts-expect-error ledgerApi needs userId.
      const noUser: Options = { ...common, ledgerApi };
      // @ts-expect-error neither ledgerApi nor ledger.
      const neither: Options = { ...common };
      return [accepted, noUser, neither];
    };
    expect(typeof shapes).toBe("function");
  });
});
