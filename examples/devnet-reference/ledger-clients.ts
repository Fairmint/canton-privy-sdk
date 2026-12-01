/**
 * Each wiring's Ledger JSON API client for the scripts (the evidence recorder and the LocalNet smoke), built exactly as
 * server.ts builds it. server.ts keeps its own `ledgerApi` lines inline, so the two wirings read side by side there.
 */
import { AuthTokenProvider } from "@canton-network/core-wallet-auth";
import { LedgerProvider } from "@canton-network/wallet-sdk";
import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import type { LedgerClientKind, ReferenceEnv } from "./env.js";
import { nodeSdkLedgerApi, nodeSdkLedgerClient } from "./node-sdk-transport.js";

export function ledgerApiFor(
  env: ReferenceEnv,
  wiring: LedgerClientKind,
): CantonLedgerApi {
  const accessTokenProvider = new AuthTokenProvider(env.ledgerAuth);
  const baseUrl = env.ledgerApiUrl;
  if (wiring === "wallet-sdk") {
    return new LedgerProvider({ baseUrl, accessTokenProvider });
  }
  return nodeSdkLedgerApi(
    nodeSdkLedgerClient({
      network: env.nodeSdkNetwork,
      apiUrl: baseUrl,
      token: () => accessTokenProvider.getAccessToken(),
    }),
  );
}
