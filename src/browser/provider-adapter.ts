/**
 * The Privy session as a wallet for DA's dapp-sdk: `sdk.init({ additionalAdapters: [createCantonPrivyProviderAdapter(
 * { session })] })`. Structurally dapp-sdk's `ProviderAdapter` (`@canton-network/core-wallet-discovery`); this package
 * imports nothing from DA. The adapter only connects the session: every request is the session's CIP-0103 provider's,
 * so approvals, signature checks and refusals are the same as with the provider used directly.
 */

import { CantonPrivyError } from "../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import type { Cip103Provider } from "../provider/core.js";
import { validateIdentifier } from "../provider/seam.js";
import type { CantonPrivySessionLike } from "./session/types.js";

/**
 * What the adapter needs from a Privy session (a {@link CantonPrivySessionLike}, such as `createCantonPrivySession`
 * returns): `connect()` resolves the provider for the party the user chose (the session runs login, wallet and party
 * steps as it needs), `restore()` the provider of a returning visit without asking the user anything, or null. The page
 * owns the session: the adapter never calls `dispose()`.
 */
export type CantonPrivyAdapterSession = Pick<
  CantonPrivySessionLike,
  "connect" | "restore" | "dispose"
>;

/** What {@link createCantonPrivyProviderAdapter} takes. */
export interface CantonPrivyProviderAdapterOptions {
  /** The session, or any object with its `connect`, `restore` and `dispose`. */
  readonly session: CantonPrivyAdapterSession;
  /** The wallet picker's id for this wallet. Defaults to `privy`. */
  readonly providerId?: string;
  /** The name the wallet picker shows. Defaults to `Privy`. */
  readonly name?: string;
  /** An image URL (or data URL) for the wallet picker. */
  readonly icon?: string;
}

/** The wallet picker's entry for this wallet (dapp-sdk's `WalletInfo`). */
export interface Cip103ProviderAdapterInfo {
  readonly providerId: string;
  readonly name: string;
  readonly type: "browser";
  readonly description: string;
  readonly icon?: string;
}

/**
 * The provider dapp-sdk talks to: it forwards every request to the session's provider once `connect` resolved it,
 * and re-emits that provider's events (`statusChanged`, `accountsChanged`, `txChanged`, ...). Its signatures are
 * dapp-sdk's `Provider` ones, whose result and event types the caller picks.
 */
export interface Cip103AdapterProvider {
  /** Sends one CIP-0103 request; rejects with a `CantonProviderError`. */
  request<TResult = unknown>(args: {
    readonly method: string;
    readonly params?: unknown;
  }): Promise<TResult>;
  /** Subscribes to an event of the session's provider. */
  on<TArg>(
    event: string,
    listener: (...args: TArg[]) => void,
  ): Cip103AdapterProvider;
  /** Removes a listener added with `on`. */
  removeListener<TArg>(
    event: string,
    listener: (...args: TArg[]) => void,
  ): Cip103AdapterProvider;
  /** Calls the event's listeners; true when there was one. */
  emit<TArg>(event: string, ...args: TArg[]): boolean;
}

/** A dapp-sdk wallet adapter (structurally `ProviderAdapter` from `@canton-network/core-wallet-discovery`). */
export interface Cip103ProviderAdapter {
  readonly providerId: string;
  readonly name: string;
  readonly type: "browser";
  readonly icon?: string;
  /** The wallet picker's entry for this wallet. */
  getInfo(): Cip103ProviderAdapterInfo;
  /** Always true: the session runs in the page. */
  detect(): Promise<boolean>;
  /** A new provider, not connected until dapp-sdk sends it `connect`. */
  provider(): Cip103AdapterProvider;
  /**
   * Detaches every provider this adapter returned and ends a `connect` still running. It does not disconnect or dispose
   * the session.
   */
  teardown(): void;
  /** A returning visit's provider, already connected, or null when the session has nothing to restore. */
  restore(): Promise<Cip103AdapterProvider | null>;
}

type Listener = (...args: unknown[]) => void;

const DESCRIPTION = "Connect with your Privy Canton wallet";

function notConnected(method: string): CantonProviderError {
  return new CantonProviderError(
    CODES.disconnected,
    `The Privy wallet is not connected; ${method} was not sent and nothing was submitted.`,
    { submitted: false },
  );
}

/**
 * The session's failure as a provider error, with the failure as its local `cause`: 4001 when the user declined, else
 * 4900. An SDK failure keeps its own message (bounded, no values), its category (a timeout is no abort), and its code as `data.backendCode`. One whose outcome
 * is unknown (a party creation whose answer was lost, or an error the SDK does not know) has no `data.submitted` and
 * `outcome` `unknown`: the party may exist, and connecting again finds it.
 */
function connectFailed(error: unknown): CantonProviderError {
  if (error instanceof CantonProviderError) return error;
  if (!(error instanceof CantonPrivyError)) {
    return new CantonProviderError(
      CODES.disconnected,
      "The Privy session could not connect a Canton wallet.",
      undefined,
      { cause: error, outcome: "unknown" },
    );
  }
  if (error.code === "USER_REJECTED") {
    return new CantonProviderError(
      CODES.userRejected,
      error.message,
      { submitted: false },
      { cause: error },
    );
  }
  const data = {
    backendCode: error.code,
    retryable: error.retryable,
    category: error.category,
    ...(error.retryAfterMs !== undefined
      ? { retryAfterMs: error.retryAfterMs }
      : {}),
  };
  return error.outcome === "unknown"
    ? new CantonProviderError(CODES.disconnected, error.message, data, {
        cause: error,
        outcome: "unknown",
      })
    : new CantonProviderError(
        CODES.disconnected,
        error.message,
        { submitted: false, ...data },
        { cause: error },
      );
}

/**
 * A dapp-sdk `ProviderAdapter` over a Privy session. dapp-sdk calls `provider()` synchronously and then sends it
 * `connect`; the returned provider asks the session for the real one at that point. `restore()` hands dapp-sdk a
 * returning visit's provider. A user who declines while connecting is 4001; any other failure is 4900, with `outcome`
 * `unknown` and no `data.submitted` when a party creation may have run. Requests other than `connect`, `isConnected` and
 * `disconnect` are refused 4900 with `data.submitted: false` until a provider is connected.
 */
export function createCantonPrivyProviderAdapter(
  options: CantonPrivyProviderAdapterOptions,
): Cip103ProviderAdapter {
  const session = options.session;
  if (
    typeof session !== "object" ||
    session === null ||
    typeof session.connect !== "function" ||
    typeof session.restore !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "session must have connect() and restore().",
    );
  }
  const providerId = validateIdentifier(
    options.providerId ?? "privy",
    "providerId",
  );
  const name = validateIdentifier(options.name ?? "Privy", "name");
  const icon = options.icon;
  if (icon !== undefined && (typeof icon !== "string" || icon.length === 0)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "icon must be a non-empty string.",
    );
  }
  const live = new Set<{ close(): void }>();

  function wrap(initial: Cip103Provider | null): Cip103AdapterProvider {
    const listeners = new Map<string, Set<Listener>>();
    const forwarders = new Map<string, Listener>();
    let bound: Cip103Provider | null = null;
    let closed = false;
    const closing = new AbortController();

    const attach = (event: string) => {
      if (!bound || forwarders.has(event)) return;
      const forward: Listener = (...args) => {
        wrapper.emit(event, ...args);
      };
      forwarders.set(event, forward);
      bound.on(event, forward);
    };
    const detachAll = () => {
      if (bound) {
        for (const [event, forward] of forwarders) {
          bound.removeListener(event, forward);
        }
      }
      forwarders.clear();
    };
    const bind = (provider: Cip103Provider) => {
      if (bound === provider) return;
      detachAll();
      bound = provider;
      for (const event of listeners.keys()) attach(event);
    };
    const handle = {
      close() {
        closed = true;
        // A connect still running ends with it: no approval opens for a provider nobody holds.
        closing.abort();
        detachAll();
        bound = null;
        live.delete(handle);
      },
    };

    async function forward(args: {
      readonly method: string;
      readonly params?: unknown;
    }): Promise<unknown> {
      const method =
        typeof args === "object" &&
        args !== null &&
        typeof args.method === "string"
          ? args.method
          : null;
      if (method === "connect") {
        if (closed) throw notConnected("connect");
        let provider: Cip103Provider;
        try {
          provider = await session.connect({ signal: closing.signal });
        } catch (error) {
          throw connectFailed(error);
        }
        if (closed) {
          // The session finished anyway: it may have created a party.
          throw new CantonProviderError(
            CODES.disconnected,
            "The Privy wallet adapter was torn down while it connected; connect again.",
            undefined,
            { outcome: "unknown" },
          );
        }
        bind(provider);
        return provider.request({ method: "connect" });
      }
      if (bound) return bound.request(args);
      if (method === "disconnect") return null;
      if (method === "isConnected") {
        return { isConnected: false, isNetworkConnected: false };
      }
      throw notConnected(method ?? "the request");
    }

    const wrapper: Cip103AdapterProvider = {
      request: <TResult>(args: {
        readonly method: string;
        readonly params?: unknown;
      }) =>
        // dapp-sdk's Provider lets the caller name the result type; the session's provider answers per CIP-0103.
        forward(args) as Promise<TResult>,
      on<TArg>(event: string, listener: (...args: TArg[]) => void) {
        let set = listeners.get(event);
        if (!set) {
          set = new Set();
          listeners.set(event, set);
        }
        // The listener receives the provider's event arguments as they are.
        set.add(listener as Listener);
        attach(event);
        return wrapper;
      },
      removeListener<TArg>(event: string, listener: (...args: TArg[]) => void) {
        const set = listeners.get(event);
        if (set) {
          set.delete(listener as Listener);
          if (set.size === 0) {
            listeners.delete(event);
            const forwarder = forwarders.get(event);
            if (forwarder && bound) bound.removeListener(event, forwarder);
            forwarders.delete(event);
          }
        }
        return wrapper;
      },
      emit<TArg>(event: string, ...args: TArg[]) {
        const set = listeners.get(event);
        if (!set || set.size === 0) return false;
        for (const listener of [...set]) {
          try {
            listener(...args);
          } catch {
            // A listener's failure must not change the request's outcome.
          }
        }
        return true;
      },
    };
    if (initial) bind(initial);
    live.add(handle);
    return wrapper;
  }

  const info: Cip103ProviderAdapterInfo = Object.freeze({
    providerId,
    name,
    type: "browser",
    description: DESCRIPTION,
    ...(icon === undefined ? {} : { icon }),
  });

  return Object.freeze({
    providerId,
    name,
    type: "browser" as const,
    ...(icon === undefined ? {} : { icon }),
    getInfo: () => info,
    detect: async () => true,
    provider: () => wrap(null),
    teardown() {
      for (const handle of [...live]) handle.close();
    },
    async restore() {
      const provider = await session.restore();
      return provider ? wrap(provider) : null;
    },
  });
}
