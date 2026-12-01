/**
 * `useCantonPrivy` and `useConfirmQueue` over `@privy-io/expo` (0.80): Privy's own hooks (`usePrivy`,
 * `useIdentityToken`, and `useCreateWallet` / `useSignRawHash` from `@privy-io/expo/extended-chains`) feed the session.
 */

import { useIdentityToken, usePrivy } from "@privy-io/expo";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/expo/extended-chains";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";

import {
  createCantonPrivyHookController,
  INITIAL_STATE,
  sharedConfirmQueue,
  type CantonPrivyHookController,
  type CantonPrivyHookOnboardOptions,
  type PrivyHookInputs,
  type UseCantonPrivyOptions,
  type UseCantonPrivyResult,
  type UseConfirmQueueResult,
} from "../browser/session/hooks.js";

const noSubscription = () => () => {};
const initialState = () => INITIAL_STATE;

/**
 * The user's Canton wallet through Privy in an Expo app, in one hook. Same contract as `/react`'s `useCantonPrivy`,
 * with two differences: Expo has no login modal, so log the user in with Privy's own login hooks first (`connect()`
 * refuses a logged-out user with `PRIVY_IDENTITY_REQUIRED`); and React Native has no `localStorage`, so pass
 * `storage: AsyncStorage` to remember the party between launches.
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
  const inputsRef = useRef(inputs);
  inputsRef.current = inputs;
  const confirmRef = useRef(options.confirm);
  confirmRef.current = options.confirm;

  const [controller, setController] =
    useState<CantonPrivyHookController | null>(null);
  const { url, storageKey, storage, getHeaders, fetch } = options;
  useEffect(() => {
    const created = createCantonPrivyHookController(
      {
        url,
        ...(storageKey !== undefined ? { storageKey } : {}),
        ...(storage !== undefined ? { storage } : {}),
        ...(getHeaders ? { getHeaders } : {}),
        ...(fetch ? { fetch } : {}),
      },
      () => inputsRef.current,
      () => confirmRef.current ?? sharedConfirmQueue().confirm,
    );
    created.session.update(inputsRef.current.state);
    void created.session.restore();
    setController(created);
    return () => {
      created.dispose();
    };
    // getHeaders and fetch are read when the session starts; a new url, storageKey or storage starts another.
  }, [url, storageKey, storage]);

  // Privy's state, every render: the session publishes only what changed.
  useEffect(() => {
    controller?.session.update(inputs.state);
  });

  const state = useSyncExternalStore(
    controller?.subscribe ?? noSubscription,
    controller?.getState ?? initialState,
    controller?.getState ?? initialState,
  );
  const connect = useCallback(
    () => controller?.connect() ?? Promise.resolve(),
    [controller],
  );
  const onboard = useCallback(
    (onboardOptions?: CantonPrivyHookOnboardOptions) =>
      controller?.onboard(onboardOptions) ?? Promise.resolve(),
    [controller],
  );
  return {
    snapshot: state.snapshot,
    connect,
    onboard,
    provider: state.snapshot.provider,
    error: state.error,
  };
}

/** The app's approval dialog, as in `/react`: the open request and its answers, bound to the request rendered. */
export function useConfirmQueue(): UseConfirmQueueResult {
  const queue = sharedConfirmQueue();
  const current = useSyncExternalStore(
    queue.subscribe,
    queue.getSnapshot,
    queue.getSnapshot,
  );
  const approve = useCallback(() => {
    if (current) queue.settle(current.id, true);
  }, [queue, current]);
  const reject = useCallback(() => {
    if (current) queue.settle(current.id, false);
  }, [queue, current]);
  return { current, approve, reject };
}
