/** The browser's client of the app's backend route (`fetch`). */

import { CantonPrivyError } from "../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import {
  RPC_PROTOCOL,
  PROTOCOL_VERSION,
  type CantonPrivyTransport,
} from "../core/wire.js";
import { decodeCip103Response } from "../internal/cip103.js";
import {
  linkAbortSignal,
  throwIfAbortedBeforeDispatch,
  validateIdentifier,
} from "../provider/seam.js";

/** A call that failed in the app's own `getHeaders`: not the backend's or the network's fault. */
export const GET_HEADERS_FAILED = "getHeaders failed; nothing was sent.";

/** The longest delay `setTimeout` honours; a longer one fires after 1 ms. */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

/**
 * Settles with `pending`, or rejects as soon as `signal` aborts. `pending` is always observed (a later rejection is
 * not unhandled) and the abort listener is removed once either side settles.
 */
export function raceAbort<T>(
  pending: T | Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(new Error("aborted"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) onAbort();
    Promise.resolve(pending).then(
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

/** The options of {@link createCantonPrivyFetchTransport}. */
export interface CantonPrivyFetchTransportOptions {
  /** The app's route: where `server.handle` is mounted. */
  readonly url: string;
  /** The headers of every request, read at each call, so a refreshed token is used at once. */
  readonly getHeaders?: () =>
    | Readonly<Record<string, string>>
    | Promise<Readonly<Record<string, string>>>;
  /** Defaults to `globalThis.fetch`. */
  readonly fetch?: typeof fetch;
  /**
   * Per-call deadline in milliseconds, from the call's start (`getHeaders` included) to the answer read: 1 to
   * 2147483647. Unbounded by default.
   */
  readonly timeoutMs?: number;
  /** Aborts every call of this client. */
  readonly signal?: AbortSignal;
}

/**
 * A {@link CantonPrivyTransport} that POSTs every call (the CIP-0103 ops and the onboarding ops) to the backend's
 * one route. Errors are `CantonProviderError`s: the code in the response body when there is one, else -32005 for
 * HTTP 429 and -32603 otherwise. A refusal's app reason (`error.data.reason`) is the error's `reason`.
 *
 * - `timeoutMs` bounds each call, `getHeaders` included, until its answer is read. A call that runs out is aborted
 *   and rejects with -32603 and `data: { transport: "timeout" }`: it was sent, so a write's outcome is unknown. One that
 *   runs out while it still waits for `getHeaders` was not sent, so its `data` adds `submitted: false`.
 * - A `getHeaders` that fails rejects the call with `data: { transport: "network", submitted: false }`, its error as the
 *   (local) `cause`.
 * - `signal` aborts every call of this client (for example when the app rebuilds its wallet), on top of each call's own
 *   signal. An abort before a call is sent rejects it as not submitted, like a call's own signal.
 */
export function createCantonPrivyFetchTransport(
  options: CantonPrivyFetchTransportOptions,
): CantonPrivyTransport {
  const fetchImplementation = resolveFetch(options.fetch);
  const url = validateIdentifier(options.url, "url");
  const timeoutMs = options.timeoutMs;
  if (
    timeoutMs !== undefined &&
    (!Number.isSafeInteger(timeoutMs) ||
      timeoutMs < 1 ||
      timeoutMs > MAX_TIMER_DELAY_MS)
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "timeoutMs must be a positive whole number of milliseconds, at most 2147483647 (the timer limit, about 24.8 days).",
    );
  }
  const clientSignal = options.signal;
  return {
    async call(op, account, params, callOptions) {
      // One controller per call: the call's own signal and the client's signal abort it, and so does the deadline.
      const controller = new AbortController();
      const unlinkCall = linkAbortSignal(callOptions.signal, controller);
      const unlinkClient = linkAbortSignal(clientSignal, controller);
      let timer: ReturnType<typeof setTimeout> | undefined;
      let timedOut = false;
      const timeoutError = (data?: { readonly submitted: false }) =>
        new CantonProviderError(
          CODES.internalError,
          "The Canton backend did not answer in time.",
          { transport: "timeout", ...data },
        );
      /** Ends a call that is not sent yet: its own deadline or an abort, both not submitted. */
      const throwIfEndedBeforeDispatch = () => {
        if (timedOut) throw timeoutError({ submitted: false });
        throwIfAbortedBeforeDispatch(controller.signal);
      };
      if (timeoutMs !== undefined && !controller.signal.aborted) {
        timer = setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs);
      }
      try {
        let headers: Record<string, string>;
        try {
          // Nothing was sent yet: a client or call already aborted does not even ask for headers.
          throwIfEndedBeforeDispatch();
          const acquired = options.getHeaders?.();
          headers = {
            "content-type": "application/json",
            ...((acquired === undefined
              ? undefined
              : await raceAbort(acquired, controller.signal)) ?? {}),
          };
        } catch (cause) {
          // fetch was never called, so nothing was sent: a disconnect is 4900 and any other failure is not submitted.
          throwIfEndedBeforeDispatch();
          throw new CantonProviderError(
            CODES.internalError,
            GET_HEADERS_FAILED,
            { transport: "network", submitted: false },
            { cause },
          );
        }
        // Until fetch is called nothing was sent, so an abort here is not submitted.
        throwIfEndedBeforeDispatch();
        let response: Response;
        try {
          response = await raceAbort(
            fetchImplementation(url, {
              method: "POST",
              headers,
              body: JSON.stringify({
                protocol: RPC_PROTOCOL,
                version: PROTOCOL_VERSION,
                op,
                account: {
                  partyId: account.partyId,
                  publicKeyDer: account.publicKeyDer,
                },
                params,
              }),
              // Only when something can abort it, so a fetch without signal support still works unbounded.
              ...(callOptions.signal || clientSignal || timeoutMs !== undefined
                ? { signal: controller.signal }
                : {}),
            }),
            controller.signal,
          );
        } catch (cause) {
          if (timedOut) throw timeoutError();
          throw new CantonProviderError(
            CODES.internalError,
            "The Canton backend could not be reached.",
            { transport: "network" },
            { cause },
          );
        }
        let json: unknown;
        try {
          // A body read that ignores the signal must not outlive the deadline either.
          json = await raceAbort(response.json(), controller.signal);
        } catch {
          json = undefined;
        }
        if (timedOut) throw timeoutError();
        // Aborted (by the client) while the body was read: the call was sent, so its outcome is unknown.
        if (controller.signal.aborted) {
          throw new CantonProviderError(
            CODES.internalError,
            "The Canton backend could not be reached.",
            { transport: "network" },
          );
        }
        return decodeCip103Response({
          ok: response.ok,
          status: response.status,
          json,
        }) as never;
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        unlinkCall();
        unlinkClient();
      }
    },
  };
}

/**
 * The fetch to call. The global one is called as `globalThis.fetch(...)`, looked up at call time: a browser's fetch
 * is a Window method, and calling it with another receiver rejects with "Illegal invocation".
 */
function resolveFetch(value: typeof fetch | undefined): typeof fetch {
  if (typeof (value ?? globalThis.fetch) !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A fetch implementation is required.",
    );
  }
  return value ?? ((input, init) => globalThis.fetch(input, init));
}
