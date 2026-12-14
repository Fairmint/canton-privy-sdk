/**
 * CIP-0103 conformance: the provider driven the way DA's own clients drive a wallet, end to end through the backend and
 * the built-in ledger port to a participant in memory. The calls are the ones `@canton-network/core-acs-reader`'s
 * `AcsService`/`ACSReader` and `@canton-network/dapp-sdk`'s `DappClient` make (dapp-sdk 1.10's `DappClient` sends
 * `prepareExecuteAndWait` itself, here through `createCantonPrivyProviderAdapter`), plus a generic client that waits on
 * `prepareExecute` and `txChanged`, issued through the provider typed as DA's `Provider<RpcTypes>` (type-only imports:
 * no DA code runs). dapp-sdk's remote controller, which reads `userUrl` from `prepareExecute`'s answer, is out of scope:
 * this wallet answers `null` and approves in the page. A CIP-0103 provider usable by dapp-sdk, wallet-sdk, node-sdk or any CIP-0103 client.
 */
import type {
  LedgerApiParams,
  PrepareExecuteParams,
  TxChangedEvent,
} from "@canton-network/core-wallet-dapp-rpc-client";
import type { ProviderAdapter } from "@canton-network/core-wallet-discovery";
import { describe, expect, it } from "vitest";

import {
  createCantonPrivyFetchTransport,
  createCantonPrivyProvider,
  createCantonPrivyProviderAdapter,
} from "../../src/browser.js";
import { bytesToBase64 } from "../../src/core/encoding.js";
import type { Cip103Command } from "../../src/index.js";
import type { CantonLedgerApi } from "../../src/server.js";
import { createBuiltInLedgerPort } from "../../src/server/ledger/ports.js";
import {
  AUDIENCE,
  NETWORK_ID,
  buildPreparedTransaction,
  createEd25519Key,
  createTestBackend,
  fromHex,
  privyCantonWallet,
  signRawHashWith,
  type TestHashingScheme,
} from "../support/index.js";

/** What dapp-sdk connects to: DA's `Provider<RpcTypes>`. */
type DaProvider = ReturnType<ProviderAdapter["provider"]>;

const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const HOLDING =
  "#splice-api-token-holding-v1:Splice.Api.Token.HoldingV1:Holding";

function mintOfferAccept(contractId: string): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

interface ParticipantCall {
  readonly requestMethod: string;
  readonly resource: string;
  readonly body?: unknown;
  readonly query?: unknown;
}

/** A participant's Ledger JSON API in memory, behind the transport the built-in port takes. */
function participant() {
  const calls: ParticipantCall[] = [];
  let prepares = 0;
  let executes = 0;
  const ledgerApi: CantonLedgerApi = {
    async request({ params }) {
      calls.push(params);
      const body = params.body as Record<string, unknown> | undefined;
      switch (params.resource) {
        case "/v2/interactive-submission/prepare": {
          prepares += 1;
          // Under the requested scheme, with the requested maxRecordTime when one is sent (V3 and V4).
          const maxRecordTime = body?.["maxRecordTime"];
          const built = await buildPreparedTransaction({
            partyId: (body?.["actAs"] as string[])[0] ?? "",
            commandId: body?.["commandId"] as string,
            synchronizerId: body?.["synchronizerId"] as string,
            note: String(prepares),
            scheme: body?.["hashingSchemeVersion"] as TestHashingScheme,
            ...(typeof maxRecordTime === "string" ? { maxRecordTime } : {}),
          });
          return {
            preparedTransaction: built.preparedTransaction,
            preparedTransactionHash: bytesToBase64(
              fromHex(built.preparedTransactionHashHex),
            ),
            hashingSchemeVersion: built.hashingSchemeVersion,
          };
        }
        case "/v2/interactive-submission/executeAndWait":
          executes += 1;
          return {
            updateId: `update-${String(executes)}`,
            completionOffset: 40 + executes,
          };
        case "/v2/state/ledger-end":
          return { offset: 7 };
        case "/v2/state/active-contracts-page":
          return { activeContracts: [], nextPageToken: "" };
        default:
          return [];
      }
    },
  };
  return { ledgerApi, calls, executes: () => executes };
}

async function setup() {
  const key = await createEd25519Key();
  const ledger = participant();
  const { backend } = await createTestBackend({
    ledger: createBuiltInLedgerPort({
      ledgerApi: ledger.ledgerApi,
      userId: "app-user",
    }) as never,
  });
  const provider = await createCantonPrivyProvider({
    audience: AUDIENCE,
    networkId: NETWORK_ID,
    partyId: key.partyId,
    wallet: {
      kind: "user",
      privyWallet: privyCantonWallet(key),
      signRawHash: signRawHashWith(key),
      appConfirm: async () => true,
    },
    transport: createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: async (_url, init) => {
        const response = await backend.handle(JSON.parse(String(init?.body)), {
          type: "session",
        });
        return new Response(JSON.stringify(response.body), {
          status: response.status,
        });
      },
    }),
  });
  // Typed as DA's provider: every call below typechecks against DA's `RpcTypes`.
  const da: DaProvider = provider;
  return { key, ledger, da, provider };
}

/** The participant's last read of `resource`. */
function lastRead(calls: readonly ParticipantCall[], resource: string) {
  return calls.filter((call) => call.resource === resource).at(-1);
}

describe("CIP-0103 conformance: DA's ACSReader-style reads", () => {
  it("serves AcsService's reads, with query {} or { limit }, filtered to the party", async () => {
    const { key, ledger, da } = await setup();
    const ledgerApi = (params: LedgerApiParams) =>
      da.request({ method: "ledgerApi", params });
    const templateFilter = {
      cumulative: [
        {
          identifierFilter: {
            InterfaceFilter: {
              value: {
                interfaceId: HOLDING,
                includeCreatedEventBlob: true,
                includeInterfaceView: true,
              },
            },
          },
        },
      ],
    };

    // fetchActiveContractsUntilComplete: ledger end with an empty query.
    await expect(
      ledgerApi({
        resource: "/v2/state/ledger-end",
        requestMethod: "get",
        query: {},
      }),
    ).resolves.toEqual({ offset: 7 });
    expect(lastRead(ledger.calls, "/v2/state/ledger-end")).toEqual({
      requestMethod: "get",
      resource: "/v2/state/ledger-end",
    });

    // getActiveContracts with parties (filterByParty) and a limit.
    await expect(
      ledgerApi({
        resource: "/v2/state/active-contracts",
        requestMethod: "post",
        body: {
          eventFormat: {
            filtersByParty: { [key.partyId]: templateFilter },
            verbose: false,
          },
          activeAtOffset: 7,
        },
        query: { limit: 200 },
      }),
    ).resolves.toEqual([]);
    expect(lastRead(ledger.calls, "/v2/state/active-contracts")).toEqual({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: {
        activeAtOffset: 7,
        eventFormat: {
          filtersByParty: { [key.partyId]: templateFilter },
          verbose: false,
        },
      },
      query: { limit: 200 },
    });

    // getActiveContracts without parties: DA filters for any party, which the backend rebuilds for this party.
    await ledgerApi({
      resource: "/v2/state/active-contracts",
      requestMethod: "post",
      body: {
        eventFormat: {
          filtersByParty: {},
          verbose: false,
          filtersForAnyParty: templateFilter,
        },
        activeAtOffset: 7,
      },
      query: {},
    });
    expect(
      (
        lastRead(ledger.calls, "/v2/state/active-contracts")?.body as {
          eventFormat: unknown;
        }
      ).eventFormat,
    ).toEqual({
      filtersByParty: { [key.partyId]: templateFilter },
      verbose: false,
    });

    // getPaginatedActiveContracts: no query at all.
    await expect(
      ledgerApi({
        requestMethod: "post",
        resource: "/v2/state/active-contracts-page",
        body: {
          eventFormat: {
            filtersByParty: { [key.partyId]: templateFilter },
            verbose: false,
          },
          activeAtOffset: 7,
          maxPageSize: 200,
        },
      }),
    ).resolves.toEqual({ activeContracts: [], nextPageToken: "" });

    // fetchUpdates (ACSReader's cache) and the until-complete loop: /v2/updates with a limit and an idle timeout.
    await expect(
      ledgerApi({
        resource: "/v2/updates",
        requestMethod: "post",
        body: {
          beginExclusive: 0,
          endInclusive: 7,
          updateFormat: {
            includeTransactions: {
              eventFormat: {
                filtersByParty: { [key.partyId]: templateFilter },
                verbose: false,
              },
              transactionShape: "TRANSACTION_SHAPE_ACS_DELTA",
            },
          },
        },
        query: { limit: 100, stream_idle_timeout_ms: 1000 },
      }),
    ).resolves.toEqual([]);
    expect(lastRead(ledger.calls, "/v2/updates")).toEqual({
      requestMethod: "post",
      resource: "/v2/updates",
      body: {
        beginExclusive: 0,
        endInclusive: 7,
        updateFormat: {
          includeTransactions: {
            eventFormat: {
              filtersByParty: { [key.partyId]: templateFilter },
              verbose: false,
            },
            transactionShape: "TRANSACTION_SHAPE_ACS_DELTA",
          },
        },
      },
      query: { limit: 100, stream_idle_timeout_ms: 1000 },
    });

    // A path parameter is refused clearly (4200), before the participant is asked.
    const before = ledger.calls.length;
    await expect(
      ledgerApi({
        resource: "/v2/parties/{party}",
        requestMethod: "get",
        path: { party: key.partyId },
      }),
    ).rejects.toMatchObject({ code: 4200 });
    expect(ledger.calls).toHaveLength(before);
  });
});

describe("CIP-0103 conformance: DA's DappClient-style calls", () => {
  it("connects, reports status and accounts, and reads", async () => {
    const { key, da } = await setup();
    await expect(da.request({ method: "connect" })).resolves.toMatchObject({
      isConnected: true,
      isNetworkConnected: true,
    });
    const status = await da.request({ method: "status" });
    expect(status.connection.isConnected).toBe(true);
    expect(status.network?.networkId).toBe(NETWORK_ID);
    const accounts = await da.request({ method: "listAccounts" });
    expect(accounts).toEqual([
      expect.objectContaining({
        primary: true,
        partyId: key.partyId,
        status: "allocated",
        networkId: NETWORK_ID,
      }),
    ]);
    await expect(da.request({ method: "getPrimaryAccount" })).resolves.toEqual(
      accounts[0],
    );
    await expect(da.request({ method: "getActiveNetwork" })).resolves.toEqual({
      networkId: NETWORK_ID,
    });
    await expect(
      da.request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      }),
    ).resolves.toEqual({ offset: 7 });
  });

  it("runs prepareExecuteAndWait, with several commands", async () => {
    const { ledger, da } = await setup();
    const params: PrepareExecuteParams = {
      commandId: "dapp-1",
      commands: [
        mintOfferAccept(
          "00a100000000000000000000000000000000000000000000000000000000000000",
        ),
        mintOfferAccept(
          "00a200000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
    };
    await expect(
      da.request({ method: "prepareExecuteAndWait", params }),
    ).resolves.toEqual({
      tx: {
        status: "executed",
        commandId: "dapp-1",
        payload: { updateId: "update-1", completionOffset: 41 },
      },
    });
    const prepare = lastRead(
      ledger.calls,
      "/v2/interactive-submission/prepare",
    );
    expect((prepare?.body as { commands: unknown }).commands).toEqual(
      params.commands,
    );
    expect(ledger.executes()).toBe(1);
  });

  it("runs DappClient's connect then prepareExecuteAndWait through the provider adapter", async () => {
    const { ledger, provider } = await setup();
    const adapter: ProviderAdapter = createCantonPrivyProviderAdapter({
      session: {
        connect: async () => provider,
        restore: async () => null,
        dispose: () => undefined,
      },
    });
    // What dapp-sdk 1.10's DappClient does with the adapter's provider: connect, then prepareExecuteAndWait directly.
    const da: DaProvider = adapter.provider();
    await expect(da.request({ method: "connect" })).resolves.toMatchObject({
      isConnected: true,
    });
    const events: TxChangedEvent[] = [];
    da.on("txChanged", (event: TxChangedEvent) => events.push(event));
    await expect(
      da.request({
        method: "prepareExecuteAndWait",
        params: {
          commandId: "adapter-1",
          commands: [
            mintOfferAccept(
              "00c100000000000000000000000000000000000000000000000000000000000000",
            ),
          ],
        },
      }),
    ).resolves.toEqual({
      tx: {
        status: "executed",
        commandId: "adapter-1",
        payload: { updateId: "update-1", completionOffset: 41 },
      },
    });
    expect(events.map((event) => event.status)).toEqual([
      "pending",
      "signed",
      "executed",
    ]);
    expect(ledger.executes()).toBe(1);
  });

  it("serves a generic client that waits on prepareExecute's txChanged events, executing once", async () => {
    const { ledger, da } = await setup();
    // A generic CIP-0103 client: a command id of its own, prepareExecute, then the txChanged event for that id.
    const prepareExecuteAndWait = async (params: PrepareExecuteParams) => {
      const commandId = params.commandId ?? crypto.randomUUID();
      const outcome = new Promise<{ tx: TxChangedEvent }>((resolve, reject) => {
        const listener = (event: TxChangedEvent) => {
          if (event.commandId !== commandId) return;
          if (event.status === "failed") {
            da.removeListener("txChanged", listener);
            reject(new Error(event.error?.message ?? "failed"));
          }
          if (event.status === "executed") {
            da.removeListener("txChanged", listener);
            resolve({ tx: event });
          }
        };
        da.on("txChanged", listener);
      });
      await expect(
        da.request({
          method: "prepareExecute",
          params: { ...params, commandId },
        }),
      ).resolves.toBeNull();
      return outcome;
    };
    await expect(
      prepareExecuteAndWait({
        commands: [
          mintOfferAccept(
            "00b100000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      }),
    ).resolves.toMatchObject({
      tx: { status: "executed", payload: { updateId: "update-1" } },
    });
    // Two at once: the second waits its turn instead of being refused.
    const [first, second] = await Promise.all([
      prepareExecuteAndWait({
        commands: [
          mintOfferAccept(
            "00b200000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      }),
      prepareExecuteAndWait({
        commands: [
          mintOfferAccept(
            "00b300000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      }),
    ]);
    expect(
      [first.tx, second.tx].map((tx) =>
        tx.status === "executed" ? tx.payload.updateId : tx.status,
      ),
    ).toEqual(["update-2", "update-3"]);
    expect(ledger.executes()).toBe(3);
  });
});
