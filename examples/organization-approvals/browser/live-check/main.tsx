/**
 * The page `scripts/live-privy-browser-checks.mjs` drives with Playwright: the member's browser half of an
 * organization approval, against Privy's real React SDK. It exposes `window.liveCheck` instead of buttons and runs
 * the same code as the member's page (`../main.tsx`): `readPrivyIntent` and `checkApprovalRequest` from
 * `../privy-intent.ts`, and `signCantonPrivyOrganizationApproval` with Privy's `useAuthorizationSignature`.
 *
 * It returns findings only (statuses, booleans, IDs); no token leaves the page. The signature it returns is relayed
 * by the script to Privy, as the example's server would.
 *
 * Open `/?appId=<Privy app id>`; the Privy app must allow the page's origin (`http://127.0.0.1:5173`).
 */
import {
  PrivyProvider,
  useAuthorizationSignature,
  useLoginWithEmail,
  usePrivy,
} from "@privy-io/react-auth";
import { signCantonPrivyOrganizationApproval } from "@fairmint/canton-privy-sdk/browser";
import { useEffect } from "react";
import { createRoot } from "react-dom/client";

import { checkApprovalRequest, readPrivyIntent } from "../privy-intent";

const APP_ID = new URLSearchParams(location.search).get("appId") ?? "";

type Verified = Parameters<
  typeof signCantonPrivyOrganizationApproval
>[0]["verified"];

/** The fields `signUnchecked` reads from its made-up request (the SDK checks the whole shape). */
interface UncheckedRequest {
  readonly input: {
    readonly method: string;
    readonly url: string;
    readonly body: unknown;
    readonly headers: {
      readonly "privy-app-id": string;
      readonly "privy-request-expiry"?: string;
    };
  };
}

/** How the member's `GET /v1/intents/<id>` went, from the browser. */
export interface IntentRead {
  /** Privy answered and the intent passed `readPrivyIntent`. */
  readonly ok: boolean;
  /** Privy's HTTP status, when the browser could read the answer (CORS allowed it). */
  readonly status: number | null;
  /** `fetch` itself failed: CORS (or the network) blocked the request. */
  readonly corsBlocked: boolean;
  readonly walletId?: string;
  readonly hashHex?: string;
  /** The error's name and message when `readPrivyIntent` refused (it never quotes a token). */
  readonly error?: string;
}

export interface LiveCheck {
  readonly appId: string;
  ready(): boolean;
  /** The signed-in user's ID, or null. */
  userId(): string | null;
  login(email: string, code: string): Promise<string>;
  logout(): Promise<void>;
  /** `badToken`: send a made-up token instead of the member's (the control read). */
  readIntent(intentId: string, badToken?: boolean): Promise<IntentRead>;
  /**
   * Reads the intent from Privy, accepts the server's request only if it is that intent's, then signs it with
   * `signCantonPrivyOrganizationApproval` and Privy's `generateAuthorizationSignature`.
   */
  approve(
    intentId: string,
    approvalRequest: unknown,
  ): Promise<{ userId: string; signature: string; timestamp: number }>;
  /**
   * Signs a request for a made-up intent (no Privy read): only whether Privy's `generateAuthorizationSignature`
   * signs what the SDK hands it, headless. Returns the signature's DER length.
   */
  signUnchecked(
    approvalRequest: unknown,
    verified: { intentId: string; hashHex: string; expiresAtMs: number },
  ): Promise<{ derBytes: number; isDer: boolean; timestamp: number }>;
}

declare global {
  interface Window {
    liveCheck?: LiveCheck;
  }
}

const describe = (error: unknown) =>
  error instanceof Error
    ? `${error.name}${"code" in error ? ` ${String(error.code)}` : ""}: ${error.message}`
    : "unknown";

function Harness() {
  const { ready, authenticated, user, getAccessToken, logout } = usePrivy();
  const { sendCode, loginWithCode } = useLoginWithEmail();
  const { generateAuthorizationSignature } = useAuthorizationSignature();

  useEffect(() => {
    async function token(): Promise<string> {
      const accessToken = await getAccessToken();
      if (!accessToken) throw new Error("No Privy access token.");
      return accessToken;
    }

    async function readIntent(
      intentId: string,
      badToken = false,
    ): Promise<IntentRead> {
      let status: number | null = null;
      let corsBlocked = false;
      const fetchImpl: typeof fetch = async (input, init) => {
        try {
          const response = await fetch(input, init);
          // Readable only when Privy's CORS headers allow this origin; a blocked answer makes fetch throw.
          status = response.status;
          return response;
        } catch (error) {
          corsBlocked = true;
          throw error;
        }
      };
      try {
        const read = await readPrivyIntent({
          appId: APP_ID,
          intentId,
          accessToken: badToken ? "not-a-privy-token" : await token(),
          fetchImpl,
        });
        return {
          ok: true,
          status,
          corsBlocked,
          walletId: read.intent.walletId,
          hashHex: read.intent.hashHex,
        };
      } catch (error) {
        return {
          ok: false,
          status,
          corsBlocked,
          error: describe(error),
        };
      }
    }

    const check: LiveCheck = {
      appId: APP_ID,
      ready: () => ready,
      userId: () => (authenticated && user ? user.id : null),
      async login(email, code) {
        await sendCode({ email });
        await loginWithCode({ code });
        return "requested";
      },
      logout: () => logout(),
      readIntent,
      async approve(intentId, approvalRequest) {
        if (!user) throw new Error("Not signed in.");
        const privy = await readPrivyIntent({
          appId: APP_ID,
          intentId,
          accessToken: await token(),
        });
        const expiresAtMs =
          privy.requestExpiry === undefined
            ? Date.now() + 5 * 60_000
            : Number(privy.requestExpiry);
        const ticket = {
          kind: "transaction",
          intentId,
          hashHex: privy.intent.hashHex,
        } as const;
        // The server's request is accepted only if it is exactly the intent Privy showed this member.
        const request = checkApprovalRequest({
          request: approvalRequest,
          privy,
          verified: ticket,
          appId: APP_ID,
        });
        const signed = await signCantonPrivyOrganizationApproval({
          request,
          // No ledger here, so no ticket to verify: the hash and the intent are Privy's own, as read above.
          verified: { ...ticket, expiresAtMs } as unknown as Verified,
          intentRequest: {
            ...privy.request,
            ...(privy.requestExpiry === undefined
              ? {}
              : { requestExpiry: privy.requestExpiry }),
          },
          appId: APP_ID,
          userId: user.id,
          generateAuthorizationSignature,
        });
        return {
          userId: signed.userId,
          signature: signed.signature,
          timestamp: signed.timestamp,
        };
      },
      async signUnchecked(approvalRequest, verified) {
        if (!user) throw new Error("Not signed in.");
        // A made-up intent has nothing to read from Privy: the request is compared with itself.
        const input = (approvalRequest as UncheckedRequest).input;
        const signed = await signCantonPrivyOrganizationApproval({
          request: approvalRequest,
          verified: {
            kind: "transaction",
            ...verified,
          } as unknown as Verified,
          intentRequest: {
            method: input.method,
            url: input.url,
            body: input.body,
            ...(input.headers["privy-request-expiry"] === undefined
              ? {}
              : { requestExpiry: input.headers["privy-request-expiry"] }),
          },
          appId: input.headers["privy-app-id"],
          userId: user.id,
          generateAuthorizationSignature,
        });
        const der = Uint8Array.from(atob(signed.signature), (c) =>
          c.charCodeAt(0),
        );
        return {
          derBytes: der.length,
          isDer: der[0] === 0x30,
          timestamp: signed.timestamp,
        };
      },
    };
    window.liveCheck = check;
  }, [
    ready,
    authenticated,
    user,
    getAccessToken,
    logout,
    sendCode,
    loginWithCode,
    generateAuthorizationSignature,
  ]);

  return (
    <p>
      {ready
        ? authenticated
          ? `signed in ${user?.id ?? ""}`
          : "ready"
        : "loading"}
    </p>
  );
}

createRoot(document.getElementById("root")!).render(
  <PrivyProvider
    appId={APP_ID}
    // The checks only log in and sign with the user's key: no embedded wallet is created on login (the outsider test
    // account is shared, and its login must not change it).
    config={{
      embeddedWallets: {
        ethereum: { createOnLogin: "off" },
        solana: { createOnLogin: "off" },
      },
    }}
  >
    <Harness />
  </PrivyProvider>,
);
