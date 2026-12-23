/**
 * The browser's connection to the app's `canton-privy-rpc` route: the server's config (`GET`), the key's parties,
 * onboarding and the user CIP-0103 provider, from one URL.
 */

import {
  CantonPrivyError,
  type CantonPrivyErrorCategory,
} from "../core/errors.js";
import type { CantonPrivyPartyResult } from "../core/party.js";
import {
  PROTOCOL_VERSION,
  RPC_PROTOCOL,
  type CantonPrivyTransport,
} from "../core/wire.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES,
  isCip103ErrorCode,
  toCantonPrivyError,
} from "../core/rpc-errors.js";
import { isRecord } from "../internal/cip103.js";
import type { CantonPrivyPartyDiscovery } from "../core/party.js";
import type { Cip103Provider } from "../provider/core.js";
import { throwIfAbortedBeforeDispatch } from "../provider/seam.js";
import {
  createCantonPrivyFetchTransport,
  GET_HEADERS_FAILED,
  raceAbort,
} from "./transport.js";
import {
  createCantonPrivyProvider,
  type CantonPrivyUserWallet,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
} from "./user-wallet.js";

/** What the app's route answers to `GET`: the protocol, and the facts the browser must not guess. */
export interface CantonPrivyServerConfig {
  readonly protocol: typeof RPC_PROTOCOL;
  readonly version: typeof PROTOCOL_VERSION;
  /** The backend's binding audience. */
  readonly audience: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  /** Whether the server onboards parties (it has a party port): `listParties` and `onboard` need it. */
  readonly onboarding: boolean;
}

/** The options of {@link connectCantonPrivy}. */
export interface ConnectCantonPrivyOptions {
  /** The app's route: where `server.handle` is mounted, for example `/api/canton`. */
  readonly url: string;
  /**
   * The headers of every call (`GET` and `POST`), for example Privy's access token and identity token. Read at each
   * call, so a refreshed token is used at once.
   */
  readonly getHeaders?: () =>
    | Readonly<Record<string, string>>
    | Promise<Readonly<Record<string, string>>>;
  /** Defaults to `globalThis.fetch`. */
  readonly fetch?: typeof fetch;
  /**
   * Per-call deadline in milliseconds, for the config `GET` and every `POST` alike, from the call's start (`getHeaders`
   * included) to the answer read. A call that runs out before it is sent, or a read, is not submitted; an `execute` or
   * `allocateParty` already sent is outcome unknown. 1 to 2147483647; unbounded by default.
   */
  readonly timeoutMs?: number;
}

/** The options of {@link CantonPrivyConnection.config}. */
export interface CantonPrivyConfigOptions {
  /** Ends this caller's wait with `SIGNING_ABORTED`; the shared read keeps running for the others. */
  readonly signal?: AbortSignal;
}

/** The options of {@link CantonPrivyConnection.listParties}. */
export interface CantonPrivyListPartiesOptions {
  /**
   * The base of the suggested hint for a new party. Defaults to `wallet`. Public and permanent on the ledger: an app
   * label or a nickname the user picks, never personal data.
   */
  readonly hintBase?: string;
  /** Aborts the read. */
  readonly signal?: AbortSignal;
}

/** The options of {@link CantonPrivyConnection.onboard}. */
export interface CantonPrivyOnboardOptions {
  /**
   * The party ID's hint (the part before `::`). Defaults to an existing party of the key hosted here, else a short new
   * hint the server confirmed free. Public and permanent: never personal data.
   */
  readonly partyHint?: string;
  /** The base of a new hint when `partyHint` is left out. Defaults to `wallet`. */
  readonly hintBase?: string;
  /** The client's idempotency key. Defaults to a stable ID of the audience and party. */
  readonly requestId?: string;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours. Must be at least the
   * server's `ttlMs`, or a new party is refused (`INVALID_SIGNING_REQUEST`) before the user is asked.
   */
  readonly maxPreparedTtlMs?: number;
  /**
   * Aborts the call. Once the signed topology was sent the outcome is unknown: a new call recovers the party if it
   * exists.
   */
  readonly signal?: AbortSignal;
}

/** The options of {@link CantonPrivyConnection.connect}. */
export interface CantonPrivyConnectOptions {
  /** The party to sign as: what `onboard` answered, or the `partyId` of one of `listParties`' `parties`. */
  readonly partyId: string;
  /** An extra `signMessage` policy; every message the built-in checks accept is allowed by default. */
  readonly allowMessage?: (message: string) => boolean;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours. Must be at least the
   * server's `ttlMs`, or every transaction is refused before the user is asked.
   */
  readonly maxPreparedTtlMs?: number;
  /** Aborts the config read `connect` may need (the provider's own calls take their own signals). */
  readonly signal?: AbortSignal;
}

/** The app's route, as the browser uses it. Every method may be called any number of times. */
export interface CantonPrivyConnection {
  /** The route's URL. */
  readonly url: string;
  /** The `POST` transport every method uses (for `createCantonPrivySession`, or a custom provider). */
  readonly transport: CantonPrivyTransport;
  /**
   * The server's config, read with `GET` once and cached (a failed read is not cached). Concurrent callers share one
   * read, bounded by `timeoutMs` only; each caller's `signal` ends that caller's own wait (`SIGNING_ABORTED`, not
   * submitted) and never the shared read. Rejects with `TRANSPORT_FAILED` when the route cannot be reached or did not
   * answer within `timeoutMs` (then the same error as a timed-out read `POST`: `rpcCode` -32603, category `timeout`,
   * retryable, not submitted, `safeContext.transport: "timeout"`), `BACKEND_REFUSED` when it refuses (the HTTP status is
   * `safeContext.status` and in the message, a `canton-privy-rpc` error's code is `rpcCode`; category `identity` for 401,
   * `rate-limited` for 429, `unavailable` for 5xx), and
   * `TRANSPORT_INVALID_RESPONSE` (category `schema`) when it answers another protocol or version.
   */
  config(options?: CantonPrivyConfigOptions): Promise<CantonPrivyServerConfig>;
  /**
   * The key's parties on the server's participant, and a free hint for a new one: {@link listCantonPrivyParties} over
   * this connection. Read-only: no approval and no signature. With `complete: false` the participant's list was cut
   * short, so a party that is not listed may still exist: do not read an empty list as "no party yet". Parties of the
   * same key on other participants are not visible. `cantonPrivyPartyChoices` turns `parties` into rows to show.
   */
  listParties(
    wallet: CantonPrivyUserWallet,
    options?: CantonPrivyListPartiesOptions,
  ): Promise<CantonPrivyPartyDiscovery>;
  /**
   * Creates or recovers the wallet key's party. A party the participant already hosts is recovered with no approval
   * and no signature; a new one is allocated after the user approves its topology in the app's `confirm` dialog.
   * Idempotent: a retry after a lost answer recovers the same party. Store the returned `partyId`.
   */
  onboard(
    wallet: CantonPrivyUserWallet,
    options?: CantonPrivyOnboardOptions,
  ): Promise<CantonPrivyPartyResult>;
  /** The CIP-0103 provider of `partyId`, whose key is the wallet's. Every write goes through the app's `confirm`. */
  connect(
    wallet: CantonPrivyUserWallet,
    options: CantonPrivyConnectOptions,
  ): Promise<Cip103Provider>;
}

/**
 * Connects the browser to the app's route (`server.handle`). The route's `GET` gives the audience and network, so
 * the browser never hard-codes them:
 *
 * ```ts
 * const canton = connectCantonPrivy({ url: "/api/canton", getHeaders });
 * const wallet = userWallet({ user, signRawHash, confirm });
 * const { partyId } = await canton.onboard(wallet);
 * const provider = await canton.connect(wallet, { partyId });
 * ```
 */
export function connectCantonPrivy(
  options: ConnectCantonPrivyOptions,
): CantonPrivyConnection {
  if (!isRecord(options) || typeof options.url !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "connectCantonPrivy takes { url }: the app's canton-privy-rpc route.",
    );
  }
  const transport = createCantonPrivyFetchTransport({
    url: options.url,
    ...(options.getHeaders ? { getHeaders: options.getHeaders } : {}),
    ...(options.fetch ? { fetch: options.fetch } : {}),
    ...(options.timeoutMs !== undefined
      ? { timeoutMs: options.timeoutMs }
      : {}),
  });
  const url = options.url;
  let cached: Promise<CantonPrivyServerConfig> | null = null;

  const config = (
    configOptions: CantonPrivyConfigOptions = {},
  ): Promise<CantonPrivyServerConfig> => {
    const signal = configOptions.signal;
    try {
      // Nothing is read for a caller already aborted, as for a POST.
      throwIfAbortedBeforeDispatch(signal);
    } catch (error) {
      return Promise.reject(error);
    }
    if (!cached) {
      // The shared read carries only the deadline: one caller's abort must not reject the others.
      const pending = readConfig(options);
      cached = pending;
      pending.catch(() => {
        if (cached === pending) cached = null;
      });
    }
    return signal ? waitUnlessAborted(cached, signal) : cached;
  };

  return Object.freeze({
    url,
    transport,
    config,
    async listParties(
      wallet: CantonPrivyUserWallet,
      listOptions: CantonPrivyListPartiesOptions = {},
    ) {
      return listCantonPrivyParties({
        wallet,
        transport,
        ...(listOptions.hintBase !== undefined
          ? { hintBase: listOptions.hintBase }
          : {}),
        ...(listOptions.signal ? { signal: listOptions.signal } : {}),
      });
    },
    async onboard(
      wallet: CantonPrivyUserWallet,
      onboardOptions: CantonPrivyOnboardOptions = {},
    ) {
      const { audience } = await config(
        onboardOptions.signal ? { signal: onboardOptions.signal } : {},
      );
      return onboardCantonPrivyParty({
        wallet,
        audience,
        transport,
        ...(onboardOptions.partyHint !== undefined
          ? { partyHint: onboardOptions.partyHint }
          : {}),
        ...(onboardOptions.hintBase !== undefined
          ? { hintBase: onboardOptions.hintBase }
          : {}),
        ...(onboardOptions.requestId !== undefined
          ? { requestId: onboardOptions.requestId }
          : {}),
        ...(onboardOptions.maxPreparedTtlMs !== undefined
          ? { maxPreparedTtlMs: onboardOptions.maxPreparedTtlMs }
          : {}),
        ...(onboardOptions.signal ? { signal: onboardOptions.signal } : {}),
      });
    },
    async connect(
      wallet: CantonPrivyUserWallet,
      connectOptions: CantonPrivyConnectOptions,
    ) {
      const { audience, networkId } = await config(
        connectOptions.signal ? { signal: connectOptions.signal } : {},
      );
      return createCantonPrivyProvider({
        wallet,
        audience,
        networkId,
        partyId: connectOptions.partyId,
        transport,
        ...(connectOptions.allowMessage
          ? { allowMessage: connectOptions.allowMessage }
          : {}),
        ...(connectOptions.maxPreparedTtlMs !== undefined
          ? { maxPreparedTtlMs: connectOptions.maxPreparedTtlMs }
          : {}),
      });
    },
  });
}

/**
 * Settles with `shared`, or ends this caller's wait when its `signal` aborts, with the abort a transport throws before
 * dispatch (`SIGNING_ABORTED`, not submitted): a config read submits nothing. `shared` keeps running for the others.
 */
function waitUnlessAborted<T>(
  shared: Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      try {
        throwIfAbortedBeforeDispatch(signal);
      } catch (error) {
        reject(error);
      }
    };
    signal.addEventListener("abort", onAbort, { once: true });
    shared.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

/**
 * The error of a read that ran out of `timeoutMs`: exactly what a timed-out read `POST` (`listParties`, `findParty`)
 * becomes in `onboard` (the transport's -32603 with `data.transport: "timeout"`, marked `submitted: false` as a read
 * submits nothing, through `toCantonPrivyError`), so an app handles both the same way.
 */
function configTimeoutError(): unknown {
  return toCantonPrivyError(
    new CantonProviderError(
      CIP103_ERROR_CODES.internalError,
      "The Canton backend did not answer in time.",
      { transport: "timeout", submitted: false },
    ),
  );
}

/** Issues the route's `GET` and checks its answer, within `timeoutMs` (headers included). */
async function readConfig(
  options: ConnectCantonPrivyOptions,
): Promise<CantonPrivyServerConfig> {
  const fetchImplementation: typeof fetch | undefined =
    options.fetch ??
    (typeof globalThis.fetch === "function"
      ? (input, init) => globalThis.fetch(input, init)
      : undefined);
  if (!fetchImplementation) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A fetch implementation is required.",
    );
  }
  const timeoutMs = options.timeoutMs;
  // One controller per read, aborted only by the deadline. The deadline also covers `getHeaders`: the read is shared,
  // so no caller's signal can end a hung header source for the others.
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  if (timeoutMs !== undefined) {
    timer = setTimeout(() => controller.abort(), timeoutMs);
  }
  const failed = (message: string, caught: unknown) =>
    new CantonPrivyError("TRANSPORT_FAILED", "transport", message, {
      cause: caught,
      retryable: true,
      outcome: "not-submitted",
    });
  try {
    let headers: Record<string, string>;
    try {
      const acquired = options.getHeaders?.();
      headers = {
        ...((acquired === undefined
          ? undefined
          : await raceAbort(acquired, controller.signal)) ?? {}),
      };
    } catch (caught) {
      if (controller.signal.aborted) throw configTimeoutError();
      throw failed(GET_HEADERS_FAILED, caught);
    }
    // Checked again right before dispatch, as the POST transport does.
    if (controller.signal.aborted) throw configTimeoutError();
    let response: Response;
    try {
      response = await raceAbort(
        fetchImplementation(options.url, {
          method: "GET",
          headers,
          // Only when the deadline can abort it, so a fetch without signal support still works unbounded.
          ...(timeoutMs !== undefined ? { signal: controller.signal } : {}),
        }),
        controller.signal,
      );
    } catch (caught) {
      if (controller.signal.aborted) throw configTimeoutError();
      throw failed("The Canton backend could not be reached.", caught);
    }
    let body: unknown;
    try {
      // A body read that ignores the signal must not outlive the deadline either.
      body = await raceAbort(response.json(), controller.signal);
    } catch {
      body = undefined;
    }
    if (controller.signal.aborted) throw configTimeoutError();
    return checkConfig(response, body);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** What a refused config `GET` means, by its HTTP status: the first error an app sees names what to check. */
function configRefusal(status: number): {
  readonly message: string;
  readonly category?: CantonPrivyErrorCategory;
} {
  const http = `HTTP ${String(status)}`;
  switch (status) {
    case 401:
      return {
        message: `The Canton backend did not accept the caller (${http}): check that the user is logged in and that getHeaders sends Privy's access token and identity token.`,
        category: "identity",
      };
    case 404:
    case 405:
      return {
        message: `No canton-privy-rpc route answers GET at this URL (${http}): mount server.handle there for GET and POST.`,
      };
    default:
      return {
        message: `The Canton backend did not give its config (${http}).`,
        ...(status === 429
          ? { category: "rate-limited" as const }
          : status >= 500
            ? { category: "unavailable" as const }
            : {}),
      };
  }
}

/** Checks the route's answer to `GET`; `body` is undefined when it is not JSON. */
function checkConfig(
  response: Response,
  body: unknown,
): CantonPrivyServerConfig {
  if (!response.ok) {
    const { status } = response;
    const { message, category } = configRefusal(status);
    const error = isRecord(body) ? body["error"] : undefined;
    const rpcCode = isRecord(error) ? error["code"] : undefined;
    throw new CantonPrivyError("BACKEND_REFUSED", "backend", message, {
      retryable: status === 429 || status >= 500,
      outcome: "not-submitted",
      safeContext: { status },
      ...(category !== undefined ? { category } : {}),
      // Another service's JSON error (a gateway's `code: 404`) is not a backend code.
      ...(isCip103ErrorCode(rpcCode) ? { rpcCode } : {}),
    });
  }
  const invalid = (message: string) =>
    new CantonPrivyError("TRANSPORT_INVALID_RESPONSE", "transport", message, {
      outcome: "not-submitted",
    });
  if (
    !isRecord(body) ||
    body["protocol"] !== RPC_PROTOCOL ||
    body["version"] !== PROTOCOL_VERSION
  ) {
    throw invalid(
      body === undefined
        ? `The Canton backend does not answer ${RPC_PROTOCOL} version ${PROTOCOL_VERSION}: its answer is not JSON, so check that the URL is the server's route.`
        : `The Canton backend does not answer ${RPC_PROTOCOL} version ${PROTOCOL_VERSION}.`,
    );
  }
  const { audience, networkId, onboarding } = body;
  if (
    typeof audience !== "string" ||
    audience === "" ||
    typeof networkId !== "string" ||
    networkId === "" ||
    typeof onboarding !== "boolean"
  ) {
    throw invalid("The Canton backend's config is malformed.");
  }
  return Object.freeze({
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    audience,
    networkId,
    onboarding,
  });
}
