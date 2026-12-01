/**
 * The node-sdk wiring: canton-node-sdk 0.0.301's `LedgerJsonApiClient` as the server's `ledgerApi`. This adapter lives in
 * the example, never in the SDK (which has no node-sdk dependency of any kind).
 *
 * TODO: switch to `client.request` once canton-node-sdk publishes `LedgerJsonApiClient.request({ method: "ledgerApi",
 * params }, { signal, semantics })` (open branch, not in 0.0.301): server.ts then passes `ledgerApi: client` and
 * `nodeSdkLedgerApi` goes away. scripts/check-wirings.mjs keeps the adapter at 20 lines or fewer until then.
 */
import {
  CantonRuntime,
  LedgerJsonApiClient,
  type NetworkType,
} from "@fairmint/canton-node-sdk";
import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

/** canton-node-sdk's Ledger JSON API client for `apiUrl` (no trailing slash), authenticated by the same token source as DA's wiring. */
export function nodeSdkLedgerClient(options: {
  readonly network: NetworkType;
  readonly apiUrl: string;
  readonly token: () => Promise<string>;
}): LedgerJsonApiClient {
  return new LedgerJsonApiClient(
    new CantonRuntime({
      network: options.network,
      apis: {
        LEDGER_JSON_API: {
          apiUrl: options.apiUrl,
          auth: {
            grantType: "client_credentials",
            clientId: "canton-privy-devnet-reference",
            tokenGenerator: options.token,
          },
        },
      },
    }),
  );
}

// adapter:start
export function nodeSdkLedgerApi(client: LedgerJsonApiClient): CantonLedgerApi {
  return {
    request: ({ params: p }, options) => {
      const path = (p.path ?? {}) as Record<string, string>;
      const fill = (_: string, k: string) => encodeURIComponent(path[k] ?? "");
      const query = new URLSearchParams(p.query as Record<string, string>);
      const search = query.size === 0 ? "" : `?${query.toString()}`;
      const url = `${client.getApiUrl()}${p.resource.replace(/\{(\w+)\}/gu, fill)}${search}`;
      const control = options?.signal ? { signal: options.signal } : {};
      const auth = { includeBearerToken: true };
      if (p.requestMethod.toLowerCase() === "get") {
        return client.makeGetRequest(url, auth, control);
      }
      const mode = options?.semantics === "read" ? ("read" as const) : null;
      const post = mode ? { ...control, requestSemantics: mode } : control;
      return client.makePostRequest(url, p.body, auth, post);
    },
  };
}
// adapter:end
