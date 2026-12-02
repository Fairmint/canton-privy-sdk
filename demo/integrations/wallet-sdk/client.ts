/**
 * The wallet-sdk path's HTTP client: the page's calls to the app server's routes (`routes.ts`). Browser-safe.
 */
import type { OwnershipChallenge } from "../../server/ownershipChallenges.js";
import type { AppFetch } from "../tokenWallet.js";
import type { WalletSdkAppApi } from "./server.js";
import { WALLET_SDK_ROUTES } from "./routes.js";

export function createWalletSdkClient(
  appFetch: AppFetch = (url, init) => fetch(url, init),
): WalletSdkAppApi {
  async function post<T>(path: string, body: unknown): Promise<T> {
    const response = await appFetch(`${WALLET_SDK_ROUTES}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const value: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const error =
        typeof value === "object" && value !== null && "error" in value
          ? String(value.error)
          : `The app server returned ${String(response.status)}.`;
      throw new Error(error);
    }
    // The app server's own answer, in the shape `routes.ts` sends.
    return value as T;
  }
  return {
    state: (partyId) => post("/state", { partyId }),
    build: (action) => post("/build", { action }),
    ownershipChallenge: async (partyId) =>
      (
        await post<{ readonly challenge: OwnershipChallenge }>(
          "/ownership/challenge",
          { partyId },
        )
      ).challenge,
    verifyOwnership: (nonce, proof) =>
      post("/ownership/verify", { nonce, proof }),
  };
}
