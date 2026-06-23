import type {
  CantonActiveContractsInput,
  CantonActiveContractsResult,
  CantonBalanceInput,
  CantonBalanceResult,
  CantonCcTransferPrepareInput,
  CantonCcTransferPrepareResult,
  CantonCcTransferSubmitInput,
  CantonCcTransferSubmitResult,
  CantonConnectedSynchronizersResult,
  CantonExternalPartyPrepareInput,
  CantonExternalPartyPrepareResult,
  CantonExternalPartySubmitInput,
  CantonExternalPartySubmitResult,
  CantonProvider,
  CantonProviderBalanceInput,
  CantonProviderBalanceResult,
  CantonProviderTransferPrepareInput,
  CantonProviderTransferPrepareResult,
  CantonProviderTransferSubmitInput,
  CantonProviderTransferSubmitResult,
  CantonWalletPartiesInput,
  CantonWalletPartiesResult,
  CantonWalletSessionResult,
} from "./contracts.js";

export type CantonWalletRequestMethod = "GET" | "POST";

export interface CantonWalletClientRequestOptions {
  readonly method?: CantonWalletRequestMethod;
  readonly body?: unknown;
}

export type CantonWalletClientRequest = <TResult>(
  path: string,
  options?: CantonWalletClientRequestOptions,
) => Promise<TResult>;

export interface CreateCantonWalletClientOptions {
  readonly basePath?: string;
  readonly routeBasePath?: string;
}

export interface CantonWalletClient {
  readonly fetchCantonWalletSession: (
    provider: CantonProvider,
  ) => Promise<CantonWalletSessionResult>;
  readonly fetchCantonConnectedSynchronizers: (input: {
    readonly provider: CantonProvider;
  }) => Promise<CantonConnectedSynchronizersResult>;
  readonly prepareCantonExternalParty: (
    input: CantonExternalPartyPrepareInput,
  ) => Promise<CantonExternalPartyPrepareResult>;
  readonly submitCantonExternalPartySignature: (
    input: CantonExternalPartySubmitInput,
  ) => Promise<CantonExternalPartySubmitResult>;
  readonly prepareCantonCcTransfer: (
    input: CantonCcTransferPrepareInput,
  ) => Promise<CantonCcTransferPrepareResult>;
  readonly submitCantonCcTransfer: (
    input: CantonCcTransferSubmitInput,
  ) => Promise<CantonCcTransferSubmitResult>;
  readonly prepareCantonProviderTransfer: (
    input: CantonProviderTransferPrepareInput,
  ) => Promise<CantonProviderTransferPrepareResult>;
  readonly submitCantonProviderTransfer: (
    input: CantonProviderTransferSubmitInput,
  ) => Promise<CantonProviderTransferSubmitResult>;
  readonly fetchCantonProviderBalance: (
    input: CantonProviderBalanceInput,
  ) => Promise<CantonProviderBalanceResult>;
  readonly fetchCantonWalletParties: (
    input: CantonWalletPartiesInput,
  ) => Promise<CantonWalletPartiesResult>;
  readonly fetchCantonActiveContracts: (
    input: CantonActiveContractsInput,
  ) => Promise<CantonActiveContractsResult>;
  readonly fetchCantonExternalPartyBalance: (
    input: CantonBalanceInput,
  ) => Promise<CantonBalanceResult>;
}

export function createCantonWalletRoutePaths(routeBasePath = "/canton-wallet") {
  const basePath = normalizeRouteBasePath(routeBasePath);
  const route = (path: string) => joinBasePath(basePath, path);
  return {
    activeContracts: route("active-contracts"),
    balance: route("balance"),
    ccTransferPrepare: route("cc-transfer-prepare"),
    ccTransferSubmit: route("cc-transfer-submit"),
    connectedSynchronizers: route("connected-synchronizers"),
    externalPartyPrepare: route("external-party-prepare"),
    externalPartySubmit: route("external-party-submit"),
    parties: route("parties"),
    providerBalance: route("provider-balance"),
    providerTransferPrepare: route("provider-transfer-prepare"),
    providerTransferSubmit: route("provider-transfer-submit"),
    session: route("session"),
  } as const;
}

export type CantonWalletRoutePaths = ReturnType<
  typeof createCantonWalletRoutePaths
>;

export const CANTON_WALLET_ROUTE_PATHS = createCantonWalletRoutePaths();

export function createCantonWalletClient(
  request: CantonWalletClientRequest,
  options: CreateCantonWalletClientOptions = {},
): CantonWalletClient {
  const routePaths = createCantonWalletRoutePaths(options.routeBasePath);
  const requestPath = <TResult>(
    path: string,
    requestOptions?: CantonWalletClientRequestOptions,
  ) => request<TResult>(joinBasePath(options.basePath, path), requestOptions);
  const post = <TResult>(path: string, body: unknown) =>
    requestPath<TResult>(path, { method: "POST", body });

  return {
    fetchCantonWalletSession(provider) {
      const search = new URLSearchParams({ provider });
      return requestPath<CantonWalletSessionResult>(
        `${routePaths.session}?${search.toString()}`,
      );
    },
    fetchCantonConnectedSynchronizers(input) {
      return post<CantonConnectedSynchronizersResult>(
        routePaths.connectedSynchronizers,
        input,
      );
    },
    prepareCantonExternalParty(input) {
      return post<CantonExternalPartyPrepareResult>(
        routePaths.externalPartyPrepare,
        input,
      );
    },
    submitCantonExternalPartySignature(input) {
      return post<CantonExternalPartySubmitResult>(
        routePaths.externalPartySubmit,
        input,
      );
    },
    prepareCantonCcTransfer(input) {
      return post<CantonCcTransferPrepareResult>(
        routePaths.ccTransferPrepare,
        input,
      );
    },
    submitCantonCcTransfer(input) {
      return post<CantonCcTransferSubmitResult>(
        routePaths.ccTransferSubmit,
        input,
      );
    },
    prepareCantonProviderTransfer(input) {
      return post<CantonProviderTransferPrepareResult>(
        routePaths.providerTransferPrepare,
        input,
      );
    },
    submitCantonProviderTransfer(input) {
      return post<CantonProviderTransferSubmitResult>(
        routePaths.providerTransferSubmit,
        input,
      );
    },
    fetchCantonProviderBalance(input) {
      return post<CantonProviderBalanceResult>(
        routePaths.providerBalance,
        input,
      );
    },
    fetchCantonWalletParties(input) {
      return post<CantonWalletPartiesResult>(routePaths.parties, input);
    },
    fetchCantonActiveContracts(input) {
      return post<CantonActiveContractsResult>(
        routePaths.activeContracts,
        input,
      );
    },
    fetchCantonExternalPartyBalance(input) {
      return post<CantonBalanceResult>(routePaths.balance, input);
    },
  };
}

function normalizeRouteBasePath(routeBasePath: string): string {
  const trimmed = routeBasePath.trim();
  if (!trimmed) return "/canton-wallet";
  return `/${trimmed.replace(/^\/+|\/+$/g, "")}`;
}

function joinBasePath(basePath: string | undefined, path: string): string {
  if (!basePath) return path;
  return `${basePath.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}
