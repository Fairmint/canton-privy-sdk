/**
 * What `useCantonPrivy` does, without React or Privy: the connection, the session, the Privy headers and the last
 * action's error, as one observable controller. `/react` and `/expo` wrap it in their hooks and feed it each Privy
 * SDK's hook outputs. Internal: not exported from `/browser`.
 */

import { CantonPrivyError, isCantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyStorageLike } from "../../internal/observable.js";
import { notifyListeners } from "../../internal/observable.js";
import type { Cip103Provider } from "../../provider/core.js";
import {
  connectCantonPrivy,
  type CantonPrivyConnection,
} from "../connection.js";
import {
  createCantonPrivyConfirmQueue,
  type CantonPrivyConfirmQueue,
  type CantonPrivyConfirmRequest,
} from "../confirm-queue.js";
import {
  createPrivyIdentityTokenReader,
  type PrivyIdentityTokenReader,
} from "../identity-token.js";
import type {
  CantonPrivyAppConfirm,
  PrivyCantonBrowserWallet,
} from "../user-wallet.js";
import { sessionFailure } from "./connect.js";
import { createCantonPrivySession } from "./create.js";
import type {
  CantonPrivyHookState,
  CantonPrivySession,
  CantonPrivySessionSnapshot,
} from "./types.js";

/** The session snapshot `useCantonPrivy` returns. */
export type CantonPrivySnapshot = CantonPrivySessionSnapshot;

/** The request `useConfirmQueue` shows: a title and labelled lines, every value in full. */
export type CantonPrivyApprovalRequest = CantonPrivyConfirmRequest;

/** The options of `onboard` from `useCantonPrivy`. */
export interface CantonPrivyHookOnboardOptions {
  /**
   * The party's hint (trimmed). `onboard` runs `connect` with it: it waits for Privy, the wallet and any restore in
   * flight, then chooses the key's party with this hint when this participant hosts it (a lookup: nothing signed),
   * else creates a new party under it (the user approves its topology). Left out, `onboard` is `connect`.
   */
  readonly partyHint?: string;
}

/** The options of `useCantonPrivy` (`/react` and `/expo`). */
export interface UseCantonPrivyOptions {
  /** The app's `canton-privy-rpc` route, where `server.handle` is mounted (for example `/api/canton`). */
  readonly url: string;
  /**
   * The app's approval dialog. Defaults to the page's shared queue, which `useConfirmQueue()` renders: render it, or
   * pass your own.
   */
  readonly confirm?: CantonPrivyAppConfirm;
  /** Where the hint each wallet used last is remembered. Defaults to `canton-privy`. */
  readonly storageKey?: string;
  /**
   * The storage for that hint. Defaults to `localStorage` in a browser and none in React Native: pass
   * `AsyncStorage` there (its methods answer with promises).
   */
  readonly storage?: CantonPrivyStorageLike | null;
  /**
   * The headers of every call to `url`. Defaults to Privy's access token as `authorization: Bearer <token>` and its
   * identity token as `privy-id-token`, each left out while Privy has none.
   */
  readonly getHeaders?: () =>
    | Readonly<Record<string, string>>
    | Promise<Readonly<Record<string, string>>>;
  /** Defaults to `globalThis.fetch`. */
  readonly fetch?: typeof fetch;
  /**
   * `canton` wallet addresses that are not the user's own: an organization's wallets the user is a member of, which
   * Privy lists among the user's linked accounts. Passed to the session as `excludedWalletAddresses` at every render
   * (see `CantonPrivyHookState`): they are never listed, selected, held or counted as the user's wallet. Read at every
   * render, so a list fetched after mount applies once it arrives. Must be an array of strings: anything else makes
   * the session's `update` throw `INVALID_SIGNING_REQUEST`.
   */
  readonly excludedWalletAddresses?: readonly string[];
}

/** The state `useCantonPrivy` passes to the session's `update`: Privy's, with the app's `excludedWalletAddresses`. */
export function hookSessionState(
  options: UseCantonPrivyOptions,
  inputs: PrivyHookInputs,
): PrivyHookInputs["state"] {
  return options.excludedWalletAddresses === undefined
    ? inputs.state
    : {
        ...inputs.state,
        excludedWalletAddresses: options.excludedWalletAddresses,
      };
}

/** What `useCantonPrivy` returns. */
export interface UseCantonPrivyResult {
  /** The session's snapshot: `phase` (`login`, `wallet`, `load`, `choose-party`, `build-provider`, `ready`) and more. */
  readonly snapshot: CantonPrivySnapshot;
  /**
   * Runs the whole setup (login, wallet, party, provider; see `CantonPrivySessionLike.connect`). Never rejects: a
   * failure is in `error`.
   */
  connect(): Promise<void>;
  /** Uses or creates the party with `partyHint` (see {@link CantonPrivyHookOnboardOptions}). Never rejects. */
  onboard(options?: CantonPrivyHookOnboardOptions): Promise<void>;
  /** The CIP-0103 provider once `snapshot.phase` is `ready`, else null. */
  readonly provider: Cip103Provider | null;
  /** The last failure of `connect`, `onboard` or the session's own steps, or null. */
  readonly error: CantonPrivyError | null;
}

/**
 * What `useConfirmQueue` returns: the open request, and answers that name the request they answer. Key the dialog by
 * `current.id` and pass that id to the buttons (`onClick={() => approve(current.id)}`), so a click can only answer the
 * request its dialog showed.
 */
export interface UseConfirmQueueResult {
  /** The open request, or null. Show `title` and every line in full: this dialog is the only consent. */
  readonly current: CantonPrivyApprovalRequest | null;
  /**
   * Approves the request with this `id` while it is the open one. Any other id (a request closed meanwhile by an
   * answer or an abort, even when another request opened in its place) does nothing.
   */
  approve(id: number): void;
  /** Declines the request with this `id` while it is the open one; any other id does nothing. */
  reject(id: number): void;
}

/** Privy's hook outputs as both SDKs give them, mapped by each entry. */
export interface PrivyHookInputs {
  readonly state: CantonPrivyHookState;
  /** Privy's access token, or null. */
  readonly getAccessToken: () => Promise<string | null>;
  /** The identity token Privy holds now, or null (react-auth's `useIdentityToken().identityToken`). */
  readonly identityToken: () => string | null;
  /** Fetches the identity token (react-auth's `getIdentityToken`, Expo's `useIdentityToken().getIdentityToken`). */
  readonly fetchIdentityToken: () => Promise<string | null>;
}

/**
 * The hooks' `connect` and `onboard`, stable for the component's life: a call before the controller exists (a child's
 * mount effect runs before the hook's, and StrictMode remounts) waits for the next one `attach`es, then runs on it.
 */
export interface CantonPrivyHookActions {
  connect(): Promise<void>;
  onboard(options?: CantonPrivyHookOnboardOptions): Promise<void>;
  /** Makes `controller` the one calls run on, starts the calls waiting for it, and returns the detach. */
  attach(controller: CantonPrivyHookController): () => void;
}

/** Creates the hooks' stable {@link CantonPrivyHookActions}. */
export function createCantonPrivyHookActions(): CantonPrivyHookActions {
  let current: CantonPrivyHookController | null = null;
  let waiting: ((controller: CantonPrivyHookController) => void)[] = [];
  const dispatch = (
    call: (controller: CantonPrivyHookController) => Promise<void>,
  ): Promise<void> => {
    if (current) return call(current);
    return new Promise<void>((resolve) => {
      waiting.push((controller) => resolve(call(controller)));
    });
  };
  return {
    connect: () => dispatch((controller) => controller.connect()),
    onboard: (onboardOptions) =>
      dispatch((controller) => controller.onboard(onboardOptions)),
    attach(controller) {
      current = controller;
      const queued = waiting;
      waiting = [];
      for (const run of queued) run(controller);
      return () => {
        if (current === controller) current = null;
      };
    },
  };
}

/** What the hooks hold: a session and its connection for one `url`, and the last action's error. */
export interface CantonPrivyHookController {
  readonly connection: CantonPrivyConnection;
  readonly session: CantonPrivySession;
  readonly identityToken: PrivyIdentityTokenReader;
  subscribe(listener: () => void): () => void;
  getState(): {
    readonly snapshot: CantonPrivySnapshot;
    readonly error: CantonPrivyError | null;
  };
  connect(): Promise<void>;
  onboard(options?: CantonPrivyHookOnboardOptions): Promise<void>;
  dispose(): void;
}

/** The snapshot before the session exists (the first render): logged out, nothing loaded. */
export const INITIAL_SNAPSHOT: CantonPrivySnapshot = Object.freeze({
  phase: "login",
  operation: null,
  busy: false,
  walletStep: "loading",
  wallets: Object.freeze([]) as readonly PrivyCantonBrowserWallet[],
  wallet: null,
  keyFingerprint: null,
  context: null,
  parties: null,
  partiesComplete: false,
  suggestedHint: "",
  partyId: null,
  provider: null,
  lastChoice: null,
  buildFailed: false,
  error: null,
});

export const INITIAL_STATE = Object.freeze({
  snapshot: INITIAL_SNAPSHOT,
  error: null,
});

let sharedQueue: CantonPrivyConfirmQueue | null = null;

/** The page's one approval queue: `useCantonPrivy`'s default `confirm`, rendered by `useConfirmQueue`. */
export function sharedConfirmQueue(): CantonPrivyConfirmQueue {
  sharedQueue ??= createCantonPrivyConfirmQueue();
  return sharedQueue;
}

/** Each failure's `CantonPrivyError`, the same object every time for the same failure. */
const wrapped = new WeakMap<object, CantonPrivyError>();

function asError(
  failure: CantonPrivySnapshot["error"],
): CantonPrivyError | null {
  if (failure === null) return null;
  if (isCantonPrivyError(failure.error)) return failure.error;
  const known = wrapped.get(failure);
  if (known) return known;
  const error = sessionFailure(failure);
  wrapped.set(failure, error);
  return error;
}

function actionError(caught: unknown): CantonPrivyError {
  return isCantonPrivyError(caught)
    ? caught
    : new CantonPrivyError(
        "STATE_CONFLICT",
        "state",
        "The Canton wallet setup failed.",
        { cause: caught, retryable: true },
      );
}

/**
 * Creates the hooks' controller. `options()` and `inputs()` are read through getters, so the hooks pass their latest
 * render's options and Privy outputs through refs: `url`, `storageKey` and `storage` are read once here (a new one
 * starts another controller), while `getHeaders`, `fetch` and `confirm` are read at each call, so a refreshed
 * credential in `getHeaders` is the one sent. Call `session.update(inputs().state)` on every render.
 */
export function createCantonPrivyHookController(
  options: () => UseCantonPrivyOptions,
  inputs: () => PrivyHookInputs,
): CantonPrivyHookController {
  const { url, storageKey, storage } = options();
  const listeners = new Set<() => void>();
  let lastError: CantonPrivyError | null = null;
  let state: ReturnType<CantonPrivyHookController["getState"]> = INITIAL_STATE;

  const identityToken = createPrivyIdentityTokenReader({
    current: () => inputs().identityToken(),
    fetch: () => inputs().fetchIdentityToken(),
    userId: () => {
      const id = inputs().state.user?.id;
      return typeof id === "string" && id !== "" ? id : null;
    },
  });
  const privyHeaders = async (): Promise<Readonly<Record<string, string>>> => {
    const [accessToken, idToken] = await Promise.all([
      inputs().getAccessToken(),
      identityToken(),
    ]);
    return {
      ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
      ...(idToken ? { "privy-id-token": idToken } : {}),
    };
  };
  const connection = connectCantonPrivy({
    url,
    getHeaders: () => (options().getHeaders ?? privyHeaders)(),
    // The app's fetch is read at each call; without one, the global fetch is looked up at call time and called as
    // `globalThis.fetch(...)`, with its own receiver. (Browsers also accept an undefined receiver for it; only another
    // object as receiver throws "Illegal invocation". The explicit call does not rely on that.)
    fetch: (input, init) => {
      const appFetch = options().fetch;
      return appFetch ? appFetch(input, init) : globalThis.fetch(input, init);
    },
  });
  const session = createCantonPrivySession({
    transport: () => connection.transport,
    loadContext: async (signal) => {
      const config = await connection.config({ signal });
      return { audience: config.audience, networkId: config.networkId };
    },
    confirm: (intent, confirmOptions) =>
      (options().confirm ?? sharedConfirmQueue().confirm)(
        intent,
        confirmOptions,
      ),
    ...(storageKey !== undefined ? { storageKey } : {}),
    ...(storage !== undefined ? { storage } : {}),
    identityTokenReader: identityToken,
  });

  const read = () => {
    const snapshot = session.getSnapshot();
    const error = lastError ?? asError(snapshot.error);
    if (snapshot !== state.snapshot || error !== state.error) {
      state = Object.freeze({ snapshot, error });
    }
    return state;
  };
  const changed = () => {
    read();
    notifyListeners(listeners);
  };
  const unsubscribe = session.subscribe(changed);

  // Only the latest connect()/onboard() reports: an older call that settles after a newer one started (a second
  // click supersedes the first login) must not overwrite the newer call's outcome.
  let latestRun = 0;
  const run = async (action: () => Promise<unknown>) => {
    const id = ++latestRun;
    lastError = null;
    changed();
    try {
      await action();
    } catch (caught) {
      if (id !== latestRun) return;
      lastError = actionError(caught);
      changed();
    }
  };
  return {
    connection,
    session,
    identityToken,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getState: read,
    connect: () => run(() => session.connect()),
    onboard: (onboardOptions = {}) =>
      run(() =>
        session.connect(
          onboardOptions.partyHint === undefined
            ? {}
            : { partyHint: onboardOptions.partyHint },
        ),
      ),
    dispose() {
      unsubscribe();
      session.dispose();
      listeners.clear();
    },
  };
}
