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

export const CANTON_WALLET_ROUTE_PATHS = {
  activeContracts: "/canton-wallet/active-contracts",
  balance: "/canton-wallet/balance",
  ccTransferPrepare: "/canton-wallet/cc-transfer-prepare",
  ccTransferSubmit: "/canton-wallet/cc-transfer-submit",
  connectedSynchronizers: "/canton-wallet/connected-synchronizers",
  externalPartyPrepare: "/canton-wallet/external-party-prepare",
  externalPartySubmit: "/canton-wallet/external-party-submit",
  parties: "/canton-wallet/parties",
  providerBalance: "/canton-wallet/provider-balance",
  providerTransferPrepare: "/canton-wallet/provider-transfer-prepare",
  providerTransferSubmit: "/canton-wallet/provider-transfer-submit",
  session: "/canton-wallet/session",
} as const;

export function createCantonWalletClient(
  request: CantonWalletClientRequest,
  options: CreateCantonWalletClientOptions = {},
): CantonWalletClient {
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
        `${CANTON_WALLET_ROUTE_PATHS.session}?${search.toString()}`,
      );
    },
    fetchCantonConnectedSynchronizers(input) {
      return post<CantonConnectedSynchronizersResult>(
        CANTON_WALLET_ROUTE_PATHS.connectedSynchronizers,
        input,
      );
    },
    prepareCantonExternalParty(input) {
      return post<CantonExternalPartyPrepareResult>(
        CANTON_WALLET_ROUTE_PATHS.externalPartyPrepare,
        input,
      );
    },
    submitCantonExternalPartySignature(input) {
      return post<CantonExternalPartySubmitResult>(
        CANTON_WALLET_ROUTE_PATHS.externalPartySubmit,
        input,
      );
    },
    prepareCantonCcTransfer(input) {
      return post<CantonCcTransferPrepareResult>(
        CANTON_WALLET_ROUTE_PATHS.ccTransferPrepare,
        input,
      );
    },
    submitCantonCcTransfer(input) {
      return post<CantonCcTransferSubmitResult>(
        CANTON_WALLET_ROUTE_PATHS.ccTransferSubmit,
        input,
      );
    },
    prepareCantonProviderTransfer(input) {
      return post<CantonProviderTransferPrepareResult>(
        CANTON_WALLET_ROUTE_PATHS.providerTransferPrepare,
        input,
      );
    },
    submitCantonProviderTransfer(input) {
      return post<CantonProviderTransferSubmitResult>(
        CANTON_WALLET_ROUTE_PATHS.providerTransferSubmit,
        input,
      );
    },
    fetchCantonProviderBalance(input) {
      return post<CantonProviderBalanceResult>(
        CANTON_WALLET_ROUTE_PATHS.providerBalance,
        input,
      );
    },
    fetchCantonWalletParties(input) {
      return post<CantonWalletPartiesResult>(
        CANTON_WALLET_ROUTE_PATHS.parties,
        input,
      );
    },
    fetchCantonActiveContracts(input) {
      return post<CantonActiveContractsResult>(
        CANTON_WALLET_ROUTE_PATHS.activeContracts,
        input,
      );
    },
    fetchCantonExternalPartyBalance(input) {
      return post<CantonBalanceResult>(
        CANTON_WALLET_ROUTE_PATHS.balance,
        input,
      );
    },
  };
}

function joinBasePath(basePath: string | undefined, path: string): string {
  if (!basePath) return path;
  return `${basePath.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}
