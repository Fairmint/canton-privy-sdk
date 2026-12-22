/**
 * `useCantonPrivy` and `useConfirmQueue` over `@privy-io/expo` (0.80): Privy's own hooks (`usePrivy`,
 * `useIdentityToken`, and `useCreateWallet` / `useSignRawHash` from `@privy-io/expo/extended-chains`) feed the session.
 */

import { useIdentityToken, usePrivy } from "@privy-io/expo";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/expo/extended-chains";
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

/**
 * The user's Canton wallet through Privy in an Expo app, in one hook. Same contract as `/react`'s `useCantonPrivy`,
 * with two differences: Expo has no login modal, so log the user in with Privy's own login hooks first (`connect()`
 * refuses a logged-out user with `PRIVY_IDENTITY_REQUIRED`); and React Native has no `localStorage`, so pass
 * `storage: AsyncStorage` to remember the party between launches.
 *
 * Call it once, near the app's root and under Privy's `PrivyProvider`, and share the result (a React context). Each call
 * is its own session: two calls do not see each other's wallet, party or error. Unmounting it disconnects its provider,
 * and a transaction already sent then ends as outcome unknown, so do not call it in a page the user navigates away from.
 *
 * Call `installCantonPrivyExpoCrypto()` once at startup, before this hook signs anything.
 */
export function useCantonPrivy(
  options: UseCantonPrivyOptions,
): UseCantonPrivyResult {
  const privy = usePrivy();
  const { getIdentityToken } = useIdentityToken();
  const { createWallet } = useCreateWallet();
  const { signRawHash } = useSignRawHash();

  const inputs: PrivyHookInputs = {
    state: {
      ready: privy.isReady,
      authenticated: privy.user !== null,
      user: privy.user,
      signRawHash,
      createWallet,
    },
    getAccessToken: () => privy.getAccessToken(),
    identityToken: () => null,
    fetchIdentityToken: () => getIdentityToken(),
  };
  return useCantonPrivyWith(options, inputs);
}

/** The app's approval dialog, as in `/react`: the open request, answered by its id. */
export function useConfirmQueue(): UseConfirmQueueResult {
  return useSharedConfirmQueue();
}
