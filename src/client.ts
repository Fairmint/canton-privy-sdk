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
  CantonTransferPreapprovalPrepareInput,
  CantonTransferPreapprovalPrepareResult,
  CantonTransferPreapprovalSubmitInput,
  CantonTransferPreapprovalSubmitResult,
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
  readonly prepareCantonTransferPreapproval: (
    input: CantonTransferPreapprovalPrepareInput,
  ) => Promise<CantonTransferPreapprovalPrepareResult>;
  readonly submitCantonTransferPreapproval: (
    input: CantonTransferPreapprovalSubmitInput,
  ) => Promise<CantonTransferPreapprovalSubmitResult>;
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
    transferPreapprovalPrepare: route("transfer-preapproval-prepare"),
    transferPreapprovalSubmit: route("transfer-preapproval-submit"),
  } as const;
}

export type CantonWalletRoutePaths = ReturnType<
  typeof createCantonWalletRoutePaths
>;
export type CantonWalletRouteName = keyof CantonWalletRoutePaths;

export const CANTON_WALLET_ROUTE_PATHS = createCantonWalletRoutePaths();
export const CANTON_WALLET_ROUTE_METHODS = {
  activeContracts: "POST",
  balance: "POST",
  ccTransferPrepare: "POST",
  ccTransferSubmit: "POST",
  connectedSynchronizers: "GET",
  externalPartyPrepare: "POST",
  externalPartySubmit: "POST",
  parties: "GET",
  providerBalance: "POST",
  providerTransferPrepare: "POST",
  providerTransferSubmit: "POST",
  session: "GET",
  transferPreapprovalPrepare: "POST",
  transferPreapprovalSubmit: "POST",
} as const satisfies Record<CantonWalletRouteName, CantonWalletRequestMethod>;

export function createCantonWalletClient(
  request: CantonWalletClientRequest,
  options: CreateCantonWalletClientOptions = {},
): CantonWalletClient {
  const routePaths = createCantonWalletRoutePaths(options.routeBasePath);
  const requestPath = <TResult>(
    path: string,
    requestOptions?: CantonWalletClientRequestOptions,
  ) => request<TResult>(joinBasePath(options.basePath, path), requestOptions);
  const queryPath = <TResult>(
    routeName: CantonWalletRouteName,
    path: string,
    query: Record<string, string | undefined>,
  ) => {
    const search = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) search.set(key, value);
    }
    const queryString = search.toString();
    const requestPathWithQuery = queryString ? `${path}?${queryString}` : path;
    return requestPath<TResult>(requestPathWithQuery, {
      method: CANTON_WALLET_ROUTE_METHODS[routeName],
    });
  };
  const post = <TResult>(
    routeName: CantonWalletRouteName,
    path: string,
    body: unknown,
  ) =>
    requestPath<TResult>(path, {
      method: CANTON_WALLET_ROUTE_METHODS[routeName],
      body,
    });

  return {
    fetchCantonWalletSession(provider) {
      return queryPath<CantonWalletSessionResult>(
        "session",
        routePaths.session,
        {
          provider,
        },
      );
    },
    fetchCantonConnectedSynchronizers(input) {
      return queryPath<CantonConnectedSynchronizersResult>(
        "connectedSynchronizers",
        routePaths.connectedSynchronizers,
        { provider: input.provider },
      );
    },
    prepareCantonExternalParty(input) {
      return post<CantonExternalPartyPrepareResult>(
        "externalPartyPrepare",
        routePaths.externalPartyPrepare,
        input,
      );
    },
    submitCantonExternalPartySignature(input) {
      return post<CantonExternalPartySubmitResult>(
        "externalPartySubmit",
        routePaths.externalPartySubmit,
        input,
      );
    },
    prepareCantonCcTransfer(input) {
      return post<CantonCcTransferPrepareResult>(
        "ccTransferPrepare",
        routePaths.ccTransferPrepare,
        input,
      );
    },
    submitCantonCcTransfer(input) {
      return post<CantonCcTransferSubmitResult>(
        "ccTransferSubmit",
        routePaths.ccTransferSubmit,
        input,
      );
    },
    prepareCantonProviderTransfer(input) {
      return post<CantonProviderTransferPrepareResult>(
        "providerTransferPrepare",
        routePaths.providerTransferPrepare,
        input,
      );
    },
    submitCantonProviderTransfer(input) {
      return post<CantonProviderTransferSubmitResult>(
        "providerTransferSubmit",
        routePaths.providerTransferSubmit,
        input,
      );
    },
    prepareCantonTransferPreapproval(input) {
      return post<CantonTransferPreapprovalPrepareResult>(
        "transferPreapprovalPrepare",
        routePaths.transferPreapprovalPrepare,
        input,
      );
    },
    submitCantonTransferPreapproval(input) {
      return post<CantonTransferPreapprovalSubmitResult>(
        "transferPreapprovalSubmit",
        routePaths.transferPreapprovalSubmit,
        input,
      );
    },
    fetchCantonProviderBalance(input) {
      return post<CantonProviderBalanceResult>(
        "providerBalance",
        routePaths.providerBalance,
        input,
      );
    },
    fetchCantonWalletParties(input) {
      return queryPath<CantonWalletPartiesResult>(
        "parties",
        routePaths.parties,
        {
          provider: input.provider,
          publicKeyBase64: input.publicKeyBase64,
          partyName: input.partyName,
        },
      );
    },
    fetchCantonActiveContracts(input) {
      return post<CantonActiveContractsResult>(
        "activeContracts",
        routePaths.activeContracts,
        input,
      );
    },
    fetchCantonExternalPartyBalance(input) {
      return post<CantonBalanceResult>("balance", routePaths.balance, input);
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
