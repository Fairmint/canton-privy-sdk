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
 * ```tsx
 * const { snapshot, connect, provider, error } = useCantonPrivy({ url: "/api/canton" });
 * ```
 *
 * The session pushes Privy's state at every render (login, user, the `canton` wallet), creates the user's `canton`
 * wallet when they have none, and sends Privy's access token (`authorization: Bearer`) and identity token
 * (`privy-id-token`) to `url` unless `getHeaders` is given (read at each call, so a refreshed token is sent). A new
 * `url`, `storageKey` or `storage` starts a new session. `connect` and `onboard` are stable; called before the session
 * exists (from a mount effect), they wait for it.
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
