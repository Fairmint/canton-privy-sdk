/**
 * The CIP-0103 provider and party onboarding, shared by both wallet kinds. Not a package entry point. Browser-safe:
 * nothing here may import server code. Each wallet kind supplies a {@link Cip103SigningSeam} (who approves, and how
 * the wallet signs); everything else (prepare, the checks on what the backend returned, signature verification,
 * execute, events and error codes) is this one path.
 */

import { parsePartyId } from "@fairmint/canton-protocol/party";
import {
  CIP103_MAX_QUEUED_REQUESTS,
  type Cip103Account,
  type Cip103ProviderEvents,
  type Cip103RequestArgs,
  type Cip103RpcMethods,
  type Cip103Wallet,
} from "../core/cip103-types.js";
import { base64ToBytes, bytesToBase64 } from "../core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorPhase,
} from "../core/errors.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import type { CantonPrivyWalletKind } from "../core/party.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import { CANTON_PRIVY_SDK_VERSION } from "../core/version.js";
import type { CantonPrivyTransport } from "../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
} from "../internal/cip103.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../internal/keys.js";
import { DEFAULT_PREPARED_TTL_MS } from "../internal/lifetime.js";
import { registerCantonPrivyProvider } from "../internal/registry.js";
import {
  ledgerApi,
  prepareExecute,
  prepareExecuteAndWait,
  signMessage,
} from "./requests.js";
import {
  validateClient,
  validateIdentifier,
  validateRequestTtl,
} from "./seam.js";

/**
 * A CIP-0103 provider (EIP-1193 style) usable by dapp-sdk, wallet-sdk, node-sdk or any CIP-0103 client: `request` is
 * typed by {@link Cip103RpcMethods} and the events by {@link Cip103ProviderEvents}, the same names and shapes as DA's
 * dApp API `RpcTypes`, so it is assignable to DA's `Provider<RpcTypes>` as it is.
 *
 * Requests that wait for approval (`prepareExecute`, `prepareExecuteAndWait`, `signMessage`) run one at a time, in
 * order: while one waits, up to {@link CIP103_MAX_QUEUED_REQUESTS} more wait in line, and one past that is refused
 * (-32005 limit exceeded, `submitted: false`). A disconnect refuses everything in line (4900, `submitted: false`).
 */
export interface Cip103Provider {
  /** Sends one request; rejects only with a `CantonProviderError`. */
  request<M extends keyof Cip103RpcMethods>(
    args: Cip103RequestArgs<M>,
  ): Promise<Cip103RpcMethods[M]["result"]>;
  /**
   * Any other request, for CIP-0103 clients that type `method` as a string and params as `unknown`: checked at run
   * time, an unknown method is refused (4200).
   */
  request(args: {
    readonly method: string;
    readonly params?: unknown;
  }): Promise<unknown>;
  /** Subscribes to an event; returns the provider. */
  on<E extends keyof Cip103ProviderEvents>(
    event: E,
    listener: (event: Cip103ProviderEvents[E]) => void,
  ): Cip103Provider;
  /** Any other event name: this provider emits only {@link Cip103ProviderEvents}. */
  on(event: string, listener: (...args: never[]) => void): Cip103Provider;
  /** Removes a listener added with `on`; returns the provider. */
  removeListener<E extends keyof Cip103ProviderEvents>(
    event: E,
    listener: (event: Cip103ProviderEvents[E]) => void,
  ): Cip103Provider;
  removeListener(
    event: string,
    listener: (...args: never[]) => void,
  ): Cip103Provider;
  /** Calls the event's listeners; true when there was one. For the provider itself: an app has no reason to call it. */
  emit<E extends keyof Cip103ProviderEvents>(
    event: E,
    payload: Cip103ProviderEvents[E],
  ): boolean;
  emit(event: string, ...args: unknown[]): boolean;
}

/**
 * How one wallet kind approves and signs. The core calls `authorize` once the backend prepared the operation (or, for
 * a message, once the message passed its checks), then `sign` with whatever `authorize` returned. A user's `authorize`
 * is waited for only until the prepared operation expires (see `authorizeOperation`). `sign` returns the
 * 64 raw signature bytes; the core verifies them, so a seam never verifies its own output.
 */
export interface Cip103SigningSeam<TContext> {
  readonly kind: CantonPrivyWalletKind;
  /** The wallet's Ed25519 key, canonical DER base64. */
  readonly publicKeyDer: string;
  readonly providerType: "browser" | "remote";
  readonly authorize: (
    intent: CantonPrivySigningIntent,
    options: { readonly signal: AbortSignal },
  ) => Promise<TContext>;
  readonly sign: (input: {
    readonly bytes: Uint8Array;
    readonly intent: CantonPrivySigningIntent;
    readonly context: TContext;
    /** The prepared operation's expiry; absent for a message. */
    readonly expiresAtMs?: number;
    readonly signal: AbortSignal;
    /** Throws if the prepared operation is no longer signable. Call it before any irreversible step. */
    readonly recheck: () => void;
  }) => Promise<Uint8Array>;
}

const NETWORK_ID_PATTERN = /^canton:[A-Za-z0-9_-]{1,32}$/u;

/** The provider state its requests change: whether it is connected, and how many times it has disconnected. */
export interface ProviderState {
  connected: boolean;
  /** Counts disconnects, so a turn granted before one is refused even after a reconnect. */
  disconnects: number;
}

/**
 * A request's turn in line, granted only while the provider is still connected as it was when the request queued.
 * `signal` aborts when the provider disconnects; `end` stops tracking it and hands the turn on.
 */
export interface ProviderTurn {
  readonly signal: AbortSignal;
  readonly end: () => void;
}

/** What one provider's requests share, built once by {@link createCip103ProviderCore}. */
export interface ProviderContext<TContext> {
  readonly publicKeyDer: string;
  readonly fingerprint: string;
  readonly partyId: string;
  readonly audience: string;
  readonly client: CantonPrivyTransport;
  readonly maxPreparedTtlMs: number;
  readonly now: () => number;
  readonly abortPhase: CantonPrivyErrorPhase;
  readonly wireAccount: Cip103Account;
  readonly state: ProviderState;
  readonly fail: (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
    /** What threw, kept locally as the error's `cause`. */
    cause?: unknown,
  ) => CantonProviderError;
  readonly requireConnected: (data?: Readonly<Record<string, unknown>>) => void;
  readonly track: () => {
    readonly signal: AbortSignal;
    readonly release: () => boolean;
  };
  /**
   * Takes a place in line among the approval requests (see {@link Cip103Provider}): the promise resolves, on this
   * request's turn, to the {@link ProviderTurn}, already tracked so a later disconnect aborts it. Throws at once, before
   * anything was prepared, when the line is full (-32005) or the provider is disconnected (4900); the promise rejects
   * (4900) when the provider disconnected at any point after the request queued and before its turn began, including
   * a disconnect between the turn being handed on and the request resuming. Each refusal carries `data` as given plus
   * `submitted: false`.
   */
  readonly enqueue: (
    data?: Readonly<Record<string, unknown>>,
  ) => Promise<ProviderTurn>;
  /** Emits one event to its listeners; a listener's throw never reaches the request. */
  readonly emit: <E extends keyof Cip103ProviderEvents>(
    event: E,
    payload: Cip103ProviderEvents[E],
  ) => void;
  readonly provider: Cip103Provider;
  readonly seam: Cip103SigningSeam<TContext>;
  readonly allowMessage: ((message: string) => boolean) | undefined;
}

/**
 * The CIP-0103 provider for one party. The seam decides who approves and how the wallet signs; this core runs every
 * method the same way for both wallet kinds:
 *
 * - `prepareExecuteAndWait`: 1 to `MAX_COMMANDS_PER_SUBMISSION` (32) commands as one transaction: backend `prepare`,
 *   check the prepared operation, `authorize`, recheck, `sign`, recheck and verify the signature, backend `execute`
 *   (once: the binding token is claimed, and the ledger deduplicates the command). `txChanged` follows it: `pending`,
 *   `signed`, then `executed` or `failed` with the error. Before the backend executes, a failure is 4001 (declined, or
 *   the managed policy denied it), 4900 (disconnected), -32005 (too many requests waiting) or a not-submitted code
 *   (-32602, -32000, ...), each with `data.submitted: false`. After it, a ledger rejection is -32003 and anything else
 *   -32002 (outcome unknown: do not resubmit under a new command ID; no `failed` event, since it may have executed).
 * - `prepareExecute`: the same run, answered with `null` once the params are checked and the request is in line; the
 *   outcome arrives only through `txChanged`, where -32002 is a `failed` event too (its only channel).
 * - `signMessage`: Ed25519 over the message's UTF-8 bytes, base64. Only text of 64-8192 bytes without control
 *   characters. For `server`, a message is signed only if `allowMessage` allows it and the policy authorizes it.
 * - `ledgerApi`: relayed to the backend, which serves its reads only and rebuilds their filters for this party. `query`
 *   may be empty or carry `limit` and `stream_idle_timeout_ms`; `path` is refused (4200).
 *
 * The approval requests (`prepareExecute`, `prepareExecuteAndWait`, `signMessage`) run one at a time, in order, with
 * at most `CIP103_MAX_QUEUED_REQUESTS` (8) waiting.
 */
export function createCip103ProviderCore<TContext>(options: {
  readonly seam: Cip103SigningSeam<TContext>;
  readonly audience: string;
  readonly partyId: string;
  readonly networkId: string;
  readonly client: CantonPrivyTransport;
  readonly allowMessage?: (message: string) => boolean;
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
}): Cip103Provider {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { seam } = options;
  const publicKeyDer = canonicalCantonPublicKey(seam.publicKeyDer);
  const fingerprint = cantonPublicKeyFingerprint(publicKeyDer);
  const partyId = options.partyId;
  const parsed = parsePartyId(partyId);
  if (
    !isBoundedIdentifier(partyId) ||
    parsed === null ||
    parsed.namespace !== fingerprint
  ) {
    throw invalid(
      "partyId must be hint::namespace, where namespace is the wallet key's Canton fingerprint.",
    );
  }
  const hint = parsed.partyHint;
  const networkId = options.networkId;
  if (typeof networkId !== "string" || !NETWORK_ID_PATTERN.test(networkId)) {
    throw invalid(
      "networkId must be canton:<name>, for example canton:devnet.",
    );
  }
  const audience = validateIdentifier(options.audience, "audience");
  const client = validateClient(options.client);
  if (
    options.allowMessage !== undefined &&
    typeof options.allowMessage !== "function"
  ) {
    throw invalid("allowMessage must be a function.");
  }
  const allowMessage = options.allowMessage;
  const maxPreparedTtlMs = validateRequestTtl(
    options.maxPreparedTtlMs ?? DEFAULT_PREPARED_TTL_MS,
  );
  const now = options.now ?? Date.now;
  const abortPhase: CantonPrivyErrorPhase =
    seam.kind === "user" ? "browser-sign" : "raw-sign";

  const account: Cip103Wallet = Object.freeze({
    primary: true,
    partyId,
    status: "allocated",
    hint,
    // The raw 32-byte key, as CIP-0103 wallets report it.
    publicKey: bytesToBase64(base64ToBytes(publicKeyDer).slice(-32)),
    namespace: fingerprint,
    networkId,
    signingProviderId: "privy",
  });
  const wireAccount: Cip103Account = Object.freeze({
    partyId,
    publicKeyDer,
  });

  const state: ProviderState = { connected: true, disconnects: 0 };
  const inFlight = new Set<AbortController>();
  const listeners = new Map<string, Set<(...args: never[]) => void>>();
  /** Whether an approval request holds the turn, and the requests waiting for it, in order. */
  let turnHeld = false;
  const waiting: {
    readonly grant: () => void;
    readonly refuse: (error: CantonProviderError) => void;
    readonly data: Readonly<Record<string, unknown>> | undefined;
  }[] = [];

  const fail = (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
    cause?: unknown,
  ) => new CantonProviderError(code, message, data, { cause });
  const connection = () => ({
    isConnected: state.connected,
    isNetworkConnected: state.connected,
  });
  const status = () => ({
    provider: {
      id: "privy",
      version: CANTON_PRIVY_SDK_VERSION,
      providerType: seam.providerType,
      walletKind: seam.kind,
    },
    connection: connection(),
    network: { networkId },
  });
  const requireConnected = (data?: Readonly<Record<string, unknown>>) => {
    if (!state.connected) {
      throw fail(
        CODES.disconnected,
        "The Privy Canton provider is disconnected.",
        data,
      );
    }
  };
  const track = () => {
    const controller = new AbortController();
    inFlight.add(controller);
    return {
      signal: controller.signal,
      release: () => inFlight.delete(controller),
    };
  };
  const handOn = () => {
    const next = waiting.shift();
    if (next) next.grant();
    else turnHeld = false;
  };
  const turn = () => {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      handOn();
    };
  };
  const enqueue = (
    data?: Readonly<Record<string, unknown>>,
  ): Promise<ProviderTurn> => {
    requireConnected({ ...data, submitted: false });
    const queuedAt = state.disconnects;
    // Runs when the turn is granted: refuses it if the provider disconnected since the request queued (its controller
    // did not exist yet, so the disconnect could not abort it), else starts tracking it in the same step.
    const begin = (handOnTurn: () => void): ProviderTurn => {
      if (!state.connected || state.disconnects !== queuedAt) {
        handOnTurn();
        throw fail(
          CODES.disconnected,
          "The Privy Canton provider disconnected.",
          { ...data, submitted: false },
        );
      }
      const { signal, release: untrack } = track();
      return {
        signal,
        end: () => {
          untrack();
          handOnTurn();
        },
      };
    };
    if (!turnHeld) {
      turnHeld = true;
      return Promise.resolve(turn()).then(begin);
    }
    if (waiting.length >= CIP103_MAX_QUEUED_REQUESTS) {
      throw fail(
        CODES.limitExceeded,
        `${String(CIP103_MAX_QUEUED_REQUESTS)} Canton requests are already waiting for approval; nothing was submitted.`,
        { ...data, submitted: false },
      );
    }
    return new Promise<() => void>((resolve, reject) => {
      waiting.push({
        grant: () => resolve(turn()),
        refuse: reject,
        data,
      });
    }).then(begin);
  };
  const emitEvent = <E extends keyof Cip103ProviderEvents>(
    event: E,
    payload: Cip103ProviderEvents[E],
  ) => {
    provider.emit(event, payload);
  };

  const on = (
    event: string,
    listener: (...args: never[]) => void,
  ): Cip103Provider => {
    let set = listeners.get(event);
    if (!set) {
      set = new Set();
      listeners.set(event, set);
    }
    set.add(listener);
    return provider;
  };
  const removeListener = (
    event: string,
    listener: (...args: never[]) => void,
  ): Cip103Provider => {
    listeners.get(event)?.delete(listener);
    return provider;
  };
  const provider: Cip103Provider = {
    // Each method's answer is built to its result type; the dispatch checks the request at run time.
    request: (async (args: unknown): Promise<unknown> => {
      try {
        return await dispatch(args);
      } catch (error) {
        if (error instanceof CantonProviderError) throw error;
        throw fail(
          CODES.internalError,
          "The Privy Canton provider failed.",
          undefined,
          error,
        );
      }
    }) as Cip103Provider["request"],
    on,
    removeListener,
    emit(event: string, ...args: unknown[]) {
      const set = listeners.get(event);
      if (!set || set.size === 0) return false;
      for (const listener of [...set]) {
        try {
          (listener as (...values: unknown[]) => void)(...args);
        } catch {
          // A listener's failure must not change the request's outcome.
        }
      }
      return true;
    },
  };

  const ctx: ProviderContext<TContext> = {
    publicKeyDer,
    fingerprint,
    partyId,
    audience,
    client,
    maxPreparedTtlMs,
    now,
    abortPhase,
    wireAccount,
    state,
    fail,
    requireConnected,
    track,
    enqueue,
    emit: emitEvent,
    provider,
    seam,
    allowMessage,
  };

  async function dispatch(args: unknown): Promise<unknown> {
    if (
      !isRecord(args) ||
      !hasOnlyKeys(args, ["method", "params"]) ||
      typeof args["method"] !== "string"
    ) {
      throw fail(CODES.invalidRequest, "Invalid request.");
    }
    const params = args["params"];
    switch (args["method"]) {
      case "status":
        return status();
      case "connect":
        if (!state.connected) {
          state.connected = true;
          emitEvent("statusChanged", status());
          emitEvent("accountsChanged", [account]);
        }
        return connection();
      case "isConnected":
        return connection();
      case "disconnect":
        disconnect();
        return null;
      case "getActiveNetwork":
        return { networkId };
      case "getPrimaryAccount":
        requireConnected();
        return account;
      case "listAccounts":
        requireConnected();
        return [account];
      case "prepareExecute":
        return prepareExecute(ctx, params);
      case "prepareExecuteAndWait":
        return prepareExecuteAndWait(ctx, params);
      case "signMessage":
        return signMessage(ctx, params);
      case "ledgerApi":
        return ledgerApi(ctx, params);
      case "accountsChanged":
      case "txChanged":
      case "messageSignature":
        throw fail(
          CODES.unsupportedMethod,
          `${args["method"]} is an event: subscribe to it with on("${args["method"]}", listener).`,
        );
      default:
        throw fail(
          CODES.unsupportedMethod,
          `The Privy Canton provider does not support ${args["method"]}.`,
        );
    }
  }

  function disconnect(): void {
    if (!state.connected) return;
    state.connected = false;
    state.disconnects += 1;
    for (const controller of inFlight) controller.abort();
    // Nothing waiting in line was prepared: each is refused as not submitted.
    for (const queued of waiting.splice(0)) {
      queued.refuse(
        fail(CODES.disconnected, "The Privy Canton provider disconnected.", {
          ...queued.data,
          submitted: false,
        }),
      );
    }
    emitEvent("statusChanged", status());
    emitEvent("accountsChanged", []);
  }

  registerCantonPrivyProvider(provider);
  return provider;
}
