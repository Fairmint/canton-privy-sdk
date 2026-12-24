/**
 * What `useCantonPrivy` does, without React or Privy: the connection, the session, the Privy headers and the last
 * action's error, as one observable controller. `/react` and `/expo` wrap it in their hooks and feed it each Privy
 * SDK's hook outputs. Internal: not exported from `/browser`.
 */

import { CantonPrivyError, isCantonPrivyError } from "../../core/errors.js";
import type {
  CantonChoiceDescriber,
  CantonKnownContracts,
} from "../../core/intent.js";
import type { CantonPrivyStorageLike } from "../../internal/observable.js";
import {
  defaultLocalStorage,
  notifyListeners,
} from "../../internal/observable.js";
import type { CantonPrivyPartyPolicy } from "../../internal/party-choice.js";
import type { Cip103Provider } from "../../provider/core.js";
import {
  connectCantonPrivy,
  type CantonPrivyConnection,
  type CantonPrivyServerConfig,
} from "../connection.js";
import {
  createConfirmQueue,
  type CantonPrivyConfirmQueue,
  type CantonPrivyConfirmRequest,
  type ConfirmQueueParts,
} from "../confirm-queue.js";
import {
  createPrivyIdentityTokenReader,
  type PrivyIdentityTokenReader,
} from "../identity-token.js";
import type {
  CantonPrivyAppConfirm,
  PrivyCantonBrowserWallet,
} from "../user-wallet.js";
import type { CantonPrivyAdapterSession } from "../provider-adapter.js";
import { sessionFailure } from "./connect.js";
import { createCantonPrivySession } from "./create.js";
import { EMPTY_WALLETS, readUserId } from "./helpers.js";
import type {
  CantonPrivyHookState,
  CantonPrivySession,
  CantonPrivySessionConnectOptions,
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
  /**
   * The app's own prompts for `useConfirmQueue`, as `createCantonPrivyConfirmQueue` takes them: a command a describer
   * matches shows the app's words instead of the SDK's description or raw JSON. Read at each request; an inline array is
   * fine. Defaults to none. Only for the shared queue: with `confirm` it throws `INVALID_SIGNING_REQUEST`.
   */
  readonly describers?: readonly CantonChoiceDescriber[];
  /**
   * The contracts the app already read, so an accept, reject, withdraw or cancel in `useConfirmQueue` names the
   * contract it acts on. Called at each request; one that throws is ignored. Defaults to none. Only for the shared
   * queue: with `confirm` it throws `INVALID_SIGNING_REQUEST`.
   */
  readonly knownContracts?: () => CantonKnownContracts | null | undefined;
  /**
   * The base of the hint `connect` gives a new party: `wallet`, then `wallet-2` and so on. Defaults to `wallet`. Public
   * and permanent on the ledger: never personal data. A new value starts a new session.
   */
  readonly hintBase?: string;
  /**
   * The app's stored party for this user (`storedPartyId`) and why it would refuse a choice, as the app's server
   * answered them. The stored party is looked up exactly, even when the participant's party list is cut short, so
   * `connect` recovers it instead of creating another. When the participant does not have it (its other hosts may not
   * have accepted it yet) and hosts no other party of the key, `connect` creates it again under its own hint. Read each time the parties are loaded or one was chosen: when the
   * value comes from your server, call `connect` once it has arrived. A party already in use is kept, also one this
   * browser remembered and the returning visit recovered first: `onboard({ partyHint })` changes it. Defaults to none:
   * the hint this browser remembers, else the first hosted party.
   */
  readonly partyPolicy?: CantonPrivyPartyPolicy;
  /**
   * The longest prepared-operation lifetime accepted, for a new party and every transaction. Defaults to 5 minutes; 1 ms
   * to 24 hours, anything else throws `INVALID_SIGNING_REQUEST`. Must be at least the server's `ttlMs`: set both when you
   * raise it, or every new party and transaction is refused before the user is asked. A new value starts a new session.
   */
  readonly maxPreparedTtlMs?: number;
  /**
   * The deadline of each call to `url` in milliseconds, from its start (`getHeaders` included) to the answer read; not
   * the time the user takes to approve. 1 to 2147483647, anything else throws `INVALID_SIGNING_REQUEST`. Unbounded by
   * default, so a call that never answers holds `connect` for ever. A read, a prepare or a call not sent yet that runs
   * out is not submitted and can be retried. An `execute` or a party creation already sent is outcome unknown: do not
   * resubmit it, look it up. A new value starts a new session.
   */
  readonly timeoutMs?: number;
  /** Where the hint each wallet used last is remembered. Defaults to `canton-privy`. */
  readonly storageKey?: string;
  /**
   * The storage for that hint. Defaults to `localStorage` in a browser and none in React Native: pass
   * `AsyncStorage` there (its methods answer with promises). Read at each use, so an object made inline at every render
   * is fine and never starts a new session.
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
   * render, so a list fetched after mount applies once it arrives.
   *
   * `null` means not known yet: pass it until your backend has answered. Meanwhile no wallet is listed, selected,
   * created or restored, nothing is signed, and `connect` waits, with no bound of its own. An app that cannot learn the
   * list must keep `null` and show its own error. `undefined` means none. Any other value than null or an array of
   * strings makes the session's `update` throw `INVALID_SIGNING_REQUEST`.
   */
  readonly excludedWalletAddresses?: readonly string[] | null;
}

/** Refuses options that contradict each other: `confirm` replaces the shared queue the describing options are for. */
function checkHookOptions(options: UseCantonPrivyOptions): void {
  if (options.confirm === undefined) return;
  for (const name of ["describers", "knownContracts"] as const) {
    if (options[name] !== undefined) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        `${name} is for the shared queue useConfirmQueue renders: with your own confirm, pass it to createCantonPrivyConfirmQueue or describeCantonPrivySigningIntent instead.`,
      );
    }
  }
}

/** The state `useCantonPrivy` passes to the session's `update`: Privy's, with the app's `excludedWalletAddresses`. */
export function hookSessionState(
  options: UseCantonPrivyOptions,
  inputs: PrivyHookInputs,
): PrivyHookInputs["state"] {
  checkHookOptions(options);
  if (options.excludedWalletAddresses === null) {
    return {
      ...inputs.state,
      walletsReady: false,
      wallets: EMPTY_WALLETS,
      // Fail closed: a wallet kept from before the list became unknown might be on it.
      signRawHash: () =>
        Promise.reject(
          new CantonPrivyError(
            "PRIVY_LINKED_WALLET_REQUIRED",
            "identity",
            "excludedWalletAddresses is not known yet (null): nothing is signed until it is.",
            { retryable: true },
          ),
        ),
    };
  }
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
  /**
   * This hook's session for `createCantonPrivyProviderAdapter` (`/browser`), which makes the wallet one of Canton's
   * `dapp-sdk` or `dapp-sdk-react`. The same object at every render. Its `connect` rejects with the failure, which is
   * then not in `error`. Its `dispose` does nothing: the hook owns the session.
   */
  readonly session: CantonPrivyAdapterSession;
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
  /** The hooks' `session`: `connect` and `restore` wait for the controller too. */
  readonly session: CantonPrivyAdapterSession;
  /** Makes `controller` the one calls run on, starts the calls waiting for it, and returns the detach. */
  attach(controller: CantonPrivyHookController): () => void;
}

/** Creates the hooks' stable {@link CantonPrivyHookActions}. */
export function createCantonPrivyHookActions(): CantonPrivyHookActions {
  let current: CantonPrivyHookController | null = null;
  let waiting: ((controller: CantonPrivyHookController) => void)[] = [];
  const dispatch = <T>(
    call: (controller: CantonPrivyHookController) => Promise<T>,
  ): Promise<T> => {
    if (current) return call(current);
    return new Promise<T>((resolve) => {
      waiting.push((controller) => resolve(call(controller)));
    });
  };
  return {
    connect: () => dispatch((controller) => controller.connect()),
    onboard: (onboardOptions) =>
      dispatch((controller) => controller.onboard(onboardOptions)),
    session: Object.freeze({
      connect: (connectOptions?: CantonPrivySessionConnectOptions) =>
        dispatch((controller) => controller.connectSession(connectOptions)),
      restore: () => dispatch((controller) => controller.restoreSession()),
      dispose: () => {},
    }),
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
  /** The session's own `connect` for the latest render's user: resolves the provider, and rejects with the failure. */
  connectSession(
    options?: CantonPrivySessionConnectOptions,
  ): Promise<Cip103Provider>;
  /** The session's own `restore` for the latest render's user. */
  restoreSession(): Promise<Cip103Provider | null>;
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

let sharedQueue: ConfirmQueueParts | null = null;

function sharedQueueParts(): ConfirmQueueParts {
  sharedQueue ??= createConfirmQueue();
  return sharedQueue;
}

/** The page's one approval queue: `useCantonPrivy`'s default `confirm`, rendered by `useConfirmQueue`. */
export function sharedConfirmQueue(): CantonPrivyConfirmQueue {
  return sharedQueueParts().queue;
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

/** Who is logged in to Privy, to tell whose failure an error was. */
interface PrivyLogin {
  readonly authenticated: boolean;
  /** The user's `id`, or null when logged out or not known yet. */
  readonly userId: string | null;
}

/** The app's storage as it is now, for a session that outlives the render that passed it. */
function currentStorage(
  options: () => UseCantonPrivyOptions,
): CantonPrivyStorageLike {
  const storage = () => {
    const given = options().storage;
    return given === undefined ? defaultLocalStorage() : given;
  };
  return {
    getItem: (key) => storage()?.getItem(key) ?? null,
    setItem: (key, value) => storage()?.setItem(key, value),
    removeItem: (key) => storage()?.removeItem(key),
  };
}

/**
 * Creates the hooks' controller. `options()` and `inputs()` are read through getters, so the hooks pass their latest
 * render's options and Privy outputs through refs: `url`, `storageKey`, `hintBase`, `maxPreparedTtlMs` and `timeoutMs`
 * are read once here (a new one starts another controller), while the others are read at each use, so a refreshed
 * credential in `getHeaders` is the one sent. Call `session.update(hookSessionState(options(), inputs()))` on every
 * render.
 */
export function createCantonPrivyHookController(
  options: () => UseCantonPrivyOptions,
  inputs: () => PrivyHookInputs,
): CantonPrivyHookController {
  checkHookOptions(options());
  const { url, storageKey, hintBase, maxPreparedTtlMs, timeoutMs } = options();
  const listeners = new Set<() => void>();
  let lastError: CantonPrivyError | null = null;
  /** The provider when `lastError` was recorded: another one since means the wallet recovered. */
  let providerAtError: Cip103Provider | null = null;
  let state: ReturnType<CantonPrivyHookController["getState"]> = INITIAL_STATE;

  const identityToken = createPrivyIdentityTokenReader({
    current: () => inputs().identityToken(),
    fetch: () => inputs().fetchIdentityToken(),
    userId: () => readUserId(inputs().state.user),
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
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    getHeaders: () => (options().getHeaders ?? privyHeaders)(),
    // The app's fetch is read at each call; without one, the global fetch is looked up at call time and called as
    // `globalThis.fetch(...)`, with its own receiver. (Browsers also accept an undefined receiver for it; only another
    // object as receiver throws "Illegal invocation". The explicit call does not rely on that.)
    fetch: (input, init) => {
      const appFetch = options().fetch;
      return appFetch ? appFetch(input, init) : globalThis.fetch(input, init);
    },
  });
  /**
   * The backend's config. Calls share one pending read, so this user may join one sent with an earlier user's
   * credentials: when that one fails, it is read again with this user's own.
   */
  let sharedRead: {
    readonly promise: Promise<unknown>;
    readonly departures: number;
  } | null = null;
  const readConfig = async (
    signal: AbortSignal,
  ): Promise<CantonPrivyServerConfig> => {
    const answer = connection.config({ signal });
    if (signal.aborted) return answer;
    const promise = connection.config();
    if (sharedRead?.promise !== promise) sharedRead = { promise, departures };
    const joinedEarlierUsers = sharedRead.departures !== departures;
    try {
      return await answer;
    } catch (caught) {
      if (!joinedEarlierUsers || signal.aborted) throw caught;
      // The same way: the next user may join this read in turn.
      return readConfig(signal);
    }
  };
  const session = createCantonPrivySession({
    transport: () => connection.transport,
    loadContext: async (signal) => {
      const config = await readConfig(signal);
      const { partyPolicy } = options();
      return {
        audience: config.audience,
        networkId: config.networkId,
        ...(partyPolicy !== undefined ? { partyPolicy } : {}),
      };
    },
    confirm: (intent, confirmOptions) => {
      const { confirm, describers, knownContracts } = options();
      if (confirm) return confirm(intent, confirmOptions);
      return sharedQueueParts().confirmWith(
        {
          ...(describers !== undefined ? { describers } : {}),
          ...(knownContracts !== undefined ? { knownContracts } : {}),
        },
        intent,
        confirmOptions,
      );
    },
    ...(hintBase !== undefined ? { hintBase } : {}),
    ...(maxPreparedTtlMs !== undefined ? { maxPreparedTtlMs } : {}),
    ...(storageKey !== undefined ? { storageKey } : {}),
    storage: currentStorage(options),
    identityTokenReader: identityToken,
  });

  const readLogin = (): PrivyLogin => {
    const { authenticated, user } = inputs().state;
    return { authenticated, userId: authenticated ? readUserId(user) : null };
  };
  let login = readLogin();
  // Bumped when a user leaves (a logout, or another user in their place).
  let departures = 0;

  /**
   * Drops `lastError` once it no longer describes this user's wallet: the login changed since it was recorded, or a
   * provider was built (a restore or another call recovered). The session does the same for its own error.
   */
  const dropOutdatedError = (snapshot: CantonPrivySnapshot) => {
    const next = readLogin();
    const left =
      login.authenticated &&
      (!next.authenticated ||
        (login.userId !== null &&
          next.userId !== null &&
          next.userId !== login.userId));
    const entered = !login.authenticated && next.authenticated;
    // The same login's `id` may arrive late, or be missing for a moment: neither is another user.
    login = {
      authenticated: next.authenticated,
      userId: next.userId ?? (left || entered ? null : login.userId),
    };
    if (left) departures += 1;
    if (
      left ||
      entered ||
      (snapshot.provider !== null && snapshot.provider !== providerAtError)
    ) {
      lastError = null;
    }
  };

  const read = () => {
    const snapshot = session.getSnapshot();
    dropOutdatedError(snapshot);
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
  // The latest render's user asks: an effect that connects may run before the one that hands the session that render.
  const connectNow = async (
    connectOptions?: CantonPrivySessionConnectOptions,
  ): Promise<Cip103Provider> => {
    session.update(hookSessionState(options(), inputs()));
    return session.connect(connectOptions);
  };
  const run = async (action: () => Promise<unknown>) => {
    const id = ++latestRun;
    lastError = null;
    changed();
    const departuresAtStart = departures;
    try {
      await action();
    } catch (caught) {
      if (id !== latestRun) return;
      // Settles the login first. The user who asked has left: their failure is not the next user's.
      read();
      if (departures !== departuresAtStart) return;
      lastError = actionError(caught);
      providerAtError = session.getSnapshot().provider;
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
    connect: () => run(() => connectNow()),
    onboard: (onboardOptions = {}) =>
      run(() =>
        connectNow(
          onboardOptions.partyHint === undefined
            ? {}
            : { partyHint: onboardOptions.partyHint },
        ),
      ),
    connectSession: connectNow,
    async restoreSession() {
      session.update(hookSessionState(options(), inputs()));
      return session.restore();
    },
    dispose() {
      unsubscribe();
      session.dispose();
      listeners.clear();
    },
  };
}
