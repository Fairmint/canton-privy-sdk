/**
 * The CIP-0103 provider's typed method and event maps against DA's dApp API types, at the type level:
 * `@canton-network/core-wallet-dapp-rpc-client` 1.18.0 (`RpcTypes`, what dapp-sdk and wallet-sdk call a provider with)
 * and `@canton-network/core-wallet-discovery` 1.18.0 (`ProviderAdapter`, whose `provider()` dapp-sdk connects to). DA's
 * packages are type-only devDependencies: the SDK keeps its own structural types and imports nothing from DA.
 */
import type {
  ConnectResult,
  LedgerApiParams,
  ListAccountsResult,
  MessageSignatureEvent,
  PrepareExecuteParams,
  RpcTypes,
  StatusEvent,
  TxChangedEvent,
  Wallet,
} from "@canton-network/core-wallet-dapp-rpc-client";
import type { ProviderAdapter } from "@canton-network/core-wallet-discovery";
import { describe, expect, expectTypeOf, it } from "vitest";

import type {
  Cip103ConnectResult,
  Cip103LedgerApiParams,
  Cip103MessageSignatureEvent,
  Cip103PrepareExecuteParams,
  Cip103ProviderEvents,
  Cip103RpcMethods,
  Cip103StatusEvent,
  Cip103TxChangedEvent,
  Cip103Wallet,
} from "../../src/index.js";
import type { Cip103Provider } from "../../src/browser.js";

/** What dapp-sdk's `DappClient` and `DiscoveryClient` take: DA's `Provider<RpcTypes>`. */
type DaProvider = ReturnType<ProviderAdapter["provider"]>;

/** For each DA method: true when DA's params are ours (a DA caller's request typechecks against this provider). */
type DaParamsAccepted = {
  [M in keyof RpcTypes]: [RpcTypes[M]["params"]] extends [
    Cip103RpcMethods[M]["params"],
  ]
    ? true
    : false;
};

/** For each DA method: true when our result is DA's (a DA caller reads this provider's answer as it expects). */
type ResultsDelivered = {
  [M in keyof RpcTypes]: [Cip103RpcMethods[M]["result"]] extends [
    RpcTypes[M]["result"],
  ]
    ? true
    : false;
};

type AllTrue = { [M in keyof RpcTypes]: true };

describe("Cip103Provider against DA's dApp API", () => {
  it("is a DA Provider<RpcTypes> as it is, so dapp-sdk and wallet-sdk take it with no glue", () => {
    expectTypeOf<Cip103Provider>().toExtend<DaProvider>();
    const adapterProvider = (provider: Cip103Provider): DaProvider => provider;
    expect(typeof adapterProvider).toBe("function");
  });

  it("names exactly DA's methods, with DA's params accepted and DA's results delivered", () => {
    expectTypeOf<keyof Cip103RpcMethods>().toEqualTypeOf<keyof RpcTypes>();
    expectTypeOf<DaParamsAccepted>().toEqualTypeOf<AllTrue>();
    expectTypeOf<ResultsDelivered>().toEqualTypeOf<AllTrue>();
  });

  it("shares DA's shapes for params, results and events", () => {
    expectTypeOf<PrepareExecuteParams>().toExtend<Cip103PrepareExecuteParams>();
    expectTypeOf<LedgerApiParams>().toExtend<Cip103LedgerApiParams>();
    expectTypeOf<Cip103ConnectResult>().toExtend<ConnectResult>();
    expectTypeOf<ConnectResult>().toExtend<Cip103ConnectResult>();
    expectTypeOf<Cip103StatusEvent>().toExtend<StatusEvent>();
    expectTypeOf<Cip103Wallet>().toExtend<Wallet>();
    expectTypeOf<Wallet>().toExtend<Cip103Wallet>();
    expectTypeOf<Cip103Wallet[]>().toExtend<ListAccountsResult>();
    expectTypeOf<Cip103TxChangedEvent>().toExtend<TxChangedEvent>();
    expectTypeOf<TxChangedEvent>().toExtend<Cip103TxChangedEvent>();
    expectTypeOf<Cip103MessageSignatureEvent>().toExtend<MessageSignatureEvent>();
    expectTypeOf<MessageSignatureEvent>().toExtend<Cip103MessageSignatureEvent>();
    expectTypeOf<
      Cip103ProviderEvents["accountsChanged"]
    >().toExtend<ListAccountsResult>();
  });

  it("types each request and event by its method", () => {
    const calls = async (provider: Cip103Provider) => {
      expectTypeOf(
        await provider.request({ method: "status" }),
      ).toEqualTypeOf<Cip103StatusEvent>();
      expectTypeOf(
        await provider.request({ method: "listAccounts" }),
      ).toEqualTypeOf<Cip103Wallet[]>();
      expectTypeOf(
        await provider.request({
          method: "prepareExecute",
          params: { commands: [{ CreateCommand: {} }] },
        }),
      ).toEqualTypeOf<null>();
      provider.on("txChanged", (event) => {
        expectTypeOf(event).toEqualTypeOf<Cip103TxChangedEvent>();
      });
    };
    expect(typeof calls).toBe("function");
  });
});
