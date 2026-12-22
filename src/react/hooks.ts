/**
 * `useCantonPrivy` and `useConfirmQueue` over `@privy-io/react-auth` (3.52): Privy's own hooks (`usePrivy`,
 * `useIdentityToken`, and `useCreateWallet` / `useSignRawHash` from `extended-chains`) feed the browser session.
 */

import {
  getIdentityToken,
  useIdentityToken,
  useLogin,
  usePrivy,
} from "@privy-io/react-auth";
import { useState } from "react";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import type {
  PrivyHookInputs,
  UseCantonPrivyOptions,
  UseCantonPrivyResult,
  UseConfirmQueueResult,
} from "../browser/session/hooks.js";
import {
  useCantonPrivyWith,
  useSharedConfirmQueue,
} from "../internal/react-hooks.js";
import { createModalLoginBridge } from "./login.js";

/**
 * The user's Canton wallet through Privy, in one hook: call it under Privy's `PrivyProvider`, render
 * `useConfirmQueue()` (or pass `confirm`), then `connect()`. A returning visit recovers the user's party silently.
 *
 * Call it once, near the app's root and under Privy's `PrivyProvider`, and share the result (a React context). Each call
 * is its own session: two calls do not see each other's wallet, party or error. Unmounting it disconnects its provider,
 * and a transaction already sent then ends as outcome unknown, so do not call it in a page the user navigates away from.
 *
 * ```tsx
 * const Canton = createContext<UseCantonPrivyResult | null>(null);
 *
 * function CantonWallet({ children }: { children: ReactNode }) {
 *   const canton = useCantonPrivy({ url: "/api/canton" });
 *   return <Canton.Provider value={canton}>{children}</Canton.Provider>;
 * }
 * ```
 *
 * The session pushes Privy's state at every render (login, user, the `canton` wallet), creates the user's `canton`
 * wallet when they have none, and sends Privy's access token (`authorization: Bearer`) and identity token
 * (`privy-id-token`) to `url` unless `getHeaders` is given (read at each call, so a refreshed token is sent). A new
 * `url`, `storageKey`, `hintBase`, `maxPreparedTtlMs` or `timeoutMs` starts a new session; the other options are read at
 * each use, so they may be made inline. `connect` and `onboard` are stable; called before the session exists (from a
 * mount effect), they wait for it.
 *
 * `provider.request({ method: "disconnect" })` disconnects the provider and `connect()` connects it again.
 */
export function useCantonPrivy(
  options: UseCantonPrivyOptions,
): UseCantonPrivyResult {
  const privy = usePrivy();
  const { identityToken } = useIdentityToken();
  const { createWallet } = useCreateWallet();
  const { signRawHash } = useSignRawHash();
  const [bridge] = useState(createModalLoginBridge);
  const { login } = useLogin({
    onComplete: () => bridge.complete(),
    onError: (error) => bridge.fail(error),
  });

  const inputs: PrivyHookInputs = {
    state: {
      ready: privy.ready,
      authenticated: privy.authenticated,
      user: privy.user,
      signRawHash,
      createWallet,
      login: () => bridge.login(() => login()),
    },
    getAccessToken: () => privy.getAccessToken(),
    identityToken: () => identityToken,
    fetchIdentityToken: () => getIdentityToken(),
  };
  return useCantonPrivyWith(options, inputs);
}

/**
 * The page's approval dialog: the request `useCantonPrivy` (without its own `confirm`) is waiting on, and its answers.
 * Render `current.title` and every line in full, key the dialog by `current.id` so a new request remounts it, and
 * answer with that id (`approve(current.id)`): an id that is no longer the open request's does nothing.
 */
export function useConfirmQueue(): UseConfirmQueueResult {
  return useSharedConfirmQueue();
}
