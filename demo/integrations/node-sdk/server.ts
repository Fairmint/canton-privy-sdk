/**
 * The node-sdk path, app server half: canton-node-sdk's challenger (`createWalletOwnershipChallenger`, the package
 * root, Node only) mounted at the page's two ownership routes. The SDK owns the whole check: a MACed challenge token
 * bound to the signed-in user (`subject`) and the host, a nonce store so each challenge gets one verdict, the TTL, and
 * `verifyWalletOwnership` against every field it issued. Fetch API in and out.
 */
import { createWalletOwnershipChallenger } from "@fairmint/canton-node-sdk";

import { NODE_SDK_OWNERSHIP_URLS } from "./wallet.js";

export function createNodeSdkRoutes(options: {
  /** The MAC secret: 32+ random bytes from the app's configuration. */
  readonly secret: string | Uint8Array;
  /**
   * The signed-in user's stable id. A real app authenticates the request first and reads it from its session; only
   * that user can have the proof verified.
   */
  readonly subject: (request: Request) => string;
}): (request: Request) => Promise<Response | null> {
  const challenger = createWalletOwnershipChallenger({
    secret: options.secret,
    purpose: "canton-privy-demo:wallet-ownership",
  });
  return async (request) => {
    const { pathname } = new URL(request.url);
    if (request.method !== "POST") return null;
    if (pathname === NODE_SDK_OWNERSHIP_URLS.challengeUrl) {
      return challenger.handleChallenge(request, {
        subject: options.subject(request),
      });
    }
    if (pathname === NODE_SDK_OWNERSHIP_URLS.verifyUrl) {
      return challenger.handleVerify(request, {
        subject: options.subject(request),
      });
    }
    return null;
  };
}
