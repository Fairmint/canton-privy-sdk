/**
 * `useCantonPrivy` and `useConfirmQueue` over `@privy-io/react-auth` (3.52): Privy's own hooks (`usePrivy`,
 * `useIdentityToken`, and `useCreateWallet` / `useSignRawHash` from `extended-chains`) feed the browser session.
 */

import {
  getIdentityToken,
  useIdentityToken,
  usePrivy,
} from "@privy-io/react-auth";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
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
 * The user's Canton wallet through Privy, in one hook: call it under Privy's `PrivyProvider`, render
 * `useConfirmQueue()` (or pass `confirm`), then `connect()`. A returning visit recovers the user's party silently.
 *
 * ```tsx
 * const { snapshot, connect, provider, error } = useCantonPrivy({ url: "/api/canton" });
 * ```
 *
 * The session pushes Privy's state at every render (login, user, the `canton` wallet), creates the user's `canton`
 * wallet when they have none, and sends Privy's access token (`authorization: Bearer`) and identity token
 * (`privy-id-token`) to `url` unless `getHeaders` is given. A new `url`, `storageKey` or `storage` starts a new
 * session.
 */
export function useCantonPrivy(
  options: UseCantonPrivyOptions,
): UseCantonPrivyResult {
  const privy = usePrivy();
  const { identityToken } = useIdentityToken();
  const { createWallet } = useCreateWallet();
  const { signRawHash } = useSignRawHash();

  const inputs: PrivyHookInputs = {
    state: {
      ready: privy.ready,
      authenticated: privy.authenticated,
      user: privy.user,
      signRawHash,
      createWallet,
      login: () => privy.login(),
    },
    getAccessToken: () => privy.getAccessToken(),
    identityToken: () => identityToken,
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

/**
 * The page's approval dialog: the request `useCantonPrivy` (without its own `confirm`) is waiting on, and its answers.
 * Render `current.title` and every line in full; key the dialog by `current.id` so a new request remounts it.
 */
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
