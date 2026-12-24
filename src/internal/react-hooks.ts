/**
 * The React side of `useCantonPrivy` and `useConfirmQueue`, shared by `/react` and `/expo`: each entry maps its Privy
 * SDK's hook outputs to {@link PrivyHookInputs} and calls {@link useCantonPrivyWith}. Imports only `react`.
 */

import {
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";

import {
  createCantonPrivyHookActions,
  createCantonPrivyHookController,
  hookSessionState,
  INITIAL_STATE,
  sharedConfirmQueue,
  type CantonPrivyHookController,
  type PrivyHookInputs,
  type UseCantonPrivyOptions,
  type UseCantonPrivyResult,
  type UseConfirmQueueResult,
} from "../browser/session/hooks.js";

const noSubscription = () => () => {};
const initialState = () => INITIAL_STATE;

/**
 * `useCantonPrivy` over one Privy SDK's `inputs` (this render's). Every option and input is read through a ref, so the
 * session always sees the latest render's `getHeaders`, `fetch`, `confirm`, `storage` and Privy state. Only a new `url`,
 * `storageKey`, `hintBase`, `maxPreparedTtlMs` or `timeoutMs` (strings and numbers, compared by value) starts a new
 * session, never an object made inline. `connect` and `onboard` are stable, and a call before the session exists (a mount
 * effect) waits for it.
 */
export function useCantonPrivyWith(
  options: UseCantonPrivyOptions,
  inputs: PrivyHookInputs,
): UseCantonPrivyResult {
  const inputsRef = useRef(inputs);
  inputsRef.current = inputs;
  const optionsRef = useRef(options);
  optionsRef.current = options;
  const [actions] = useState(createCantonPrivyHookActions);

  const [controller, setController] =
    useState<CantonPrivyHookController | null>(null);
  const { url, storageKey, hintBase, maxPreparedTtlMs, timeoutMs } = options;
  useEffect(() => {
    const created = createCantonPrivyHookController(
      () => optionsRef.current,
      () => inputsRef.current,
    );
    created.session.update(
      hookSessionState(optionsRef.current, inputsRef.current),
    );
    void created.session.restore();
    const detach = actions.attach(created);
    setController(created);
    return () => {
      detach();
      created.dispose();
    };
  }, [actions, url, storageKey, hintBase, maxPreparedTtlMs, timeoutMs]);

  // Privy's state, every render: the session publishes only what changed.
  useEffect(() => {
    controller?.session.update(hookSessionState(options, inputs));
  });

  const state = useSyncExternalStore(
    controller?.subscribe ?? noSubscription,
    controller?.getState ?? initialState,
    controller?.getState ?? initialState,
  );
  return {
    snapshot: state.snapshot,
    connect: actions.connect,
    onboard: actions.onboard,
    provider: state.snapshot.provider,
    error: state.error,
    session: actions.session,
  };
}

/** The page's approval dialog over the shared queue: the open request, and answers that name the request they answer. */
export function useSharedConfirmQueue(): UseConfirmQueueResult {
  const queue = sharedConfirmQueue();
  const current = useSyncExternalStore(
    queue.subscribe,
    queue.getSnapshot,
    queue.getSnapshot,
  );
  const approve = useCallback((id: number) => queue.settle(id, true), [queue]);
  const reject = useCallback((id: number) => queue.settle(id, false), [queue]);
  return { current, approve, reject };
}
