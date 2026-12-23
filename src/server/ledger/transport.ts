/**
 * The one transport port between the server core and a participant's Ledger JSON API, the built-in fetch transport, and
 * the port error every built-in port throws. Server only.
 */
import { CantonPrivyError } from "../../core/errors.js";
import { isRecord } from "../../internal/cip103.js";

/**
 * A Ledger JSON API client, structurally: one `request` method, the shape DA's `LedgerProvider`
 * (`@canton-network/core-provider-ledger`, what `@canton-network/wallet-sdk` builds) already has, so it is passed in as
 * it is. {@link createLedgerApiFetch} is the built-in one; any CIP-0103 client's ledger transport with this method works.
 *
 * The contract the core relies on:
 *
 * - `params.resource` is the Ledger JSON API path (`/v2/...`), with `{name}` placeholders filled from `params.path`;
 *   `params.query` is the query string (an array value repeats its key); `params.body` is a POST's JSON body.
 * - The second argument says what the call is: `"read"` (reads, `prepare`, `generate-topology` and the completions
 *   lookup) or `"mutation"` (`executeAndWait`, `allocate`). A transport may retry reads and prepares. It may retry an
 *   execute too: the core always sends a deduplication period, so the participant refuses a second copy
 *   (`DUPLICATE_COMMAND`), and the built-in port looks the first copy's completion up (`/v2/commands/completions`, by
 *   its `submissionId`) and answers its `updateId` when it ran, or outcome unknown (-32002) otherwise; it never
 *   resubmits. A transport that cannot tell whether a mutation reached the participant throws a
 *   {@link CantonLedgerPortError} with `outcomeUnknown: true`; `signal` aborts the request.
 * - On failure it throws (or rejects with) a {@link CantonLedgerPortError}, a Canton error body (`JsCantonError`, what
 *   DA's client rejects with), or any error with a numeric `status`; the built-in ports map each into a
 *   `CantonLedgerPortError`.
 *
 * Wider than the core needs (`requestMethod` and the query values are plain strings and unknowns), so DA's provider,
 * whose method is generic over its OpenAPI paths, assigns with no glue.
 */
export interface CantonLedgerApi {
  request(
    args: {
      readonly method: "ledgerApi";
      readonly params: {
        readonly requestMethod: string;
        readonly resource: string;
        readonly body?: unknown;
        readonly query?: unknown;
        readonly path?: unknown;
      };
    },
    options?: { signal?: AbortSignal; semantics?: "read" | "mutation" },
  ): Promise<unknown>;
}

/**
 * What a ledger port or transport throws: the participant's HTTP status, Canton's error (its ID and the fields that
 * decide whether the command may have run), and whether a mutation's outcome is unknown. Adapters map their own errors
 * into this; it never carries a token, a request or response body, or a message from the participant.
 */
export interface CantonLedgerPortError {
  /** The participant's HTTP status, when it answered. */
  readonly status?: number;
  /** The fields of the participant's error body, when it sent one. */
  readonly cantonError?: {
    /** The Canton error ID, for example `CONTRACT_NOT_FOUND`. */
    code: string;
    /** Canton's error category number. */
    errorCategory?: number;
    /** The gRPC status code number. */
    grpcCodeValue?: number;
    /** False when the submission may still execute. */
    definiteAnswer?: boolean;
    /** Canton's hint for when to retry. */
    retryInfo?: string;
  };
  /** Set when a write may have reached the participant: the backend answers -32002. */
  readonly outcomeUnknown?: true;
}

/** Whether `value` is a {@link CantonLedgerPortError}: every field it has is of the right type, and it has one at least. */
export function isCantonLedgerPortError(
  value: unknown,
): value is CantonLedgerPortError {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  const { status, cantonError, outcomeUnknown } = record;
  if (
    status !== undefined &&
    (typeof status !== "number" || !Number.isInteger(status))
  ) {
    return false;
  }
  if (cantonError !== undefined && readCantonError(cantonError) === null) {
    return false;
  }
  if (outcomeUnknown !== undefined && outcomeUnknown !== true) return false;
  return (
    value instanceof LedgerPortFailure ||
    status !== undefined ||
    cantonError !== undefined ||
    outcomeUnknown !== undefined
  );
}

/** The built-in ports' {@link CantonLedgerPortError}: an `Error` with a fixed message and the original failure as `cause`. */
class LedgerPortFailure extends Error implements CantonLedgerPortError {
  // Declared, not initialised: an absent field stays absent (not an own `undefined`).
  declare readonly status?: number;
  declare readonly cantonError?: NonNullable<
    CantonLedgerPortError["cantonError"]
  >;
  declare readonly outcomeUnknown?: true;

  constructor(fields: CantonLedgerPortError, message: string, cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "CantonLedgerPortError";
    const own = this as {
      status?: number;
      cantonError?: CantonLedgerPortError["cantonError"];
      outcomeUnknown?: true;
    };
    if (fields.status !== undefined) own.status = fields.status;
    if (fields.cantonError !== undefined) own.cantonError = fields.cantonError;
    if (fields.outcomeUnknown === true) own.outcomeUnknown = true;
  }
}

/** The built-in transport's failures before it called `fetch`. Internal: only the ledger port reads it. */
const failedBeforeFetch = new WeakSet<object>();

function neverFetched(message: string, cause?: unknown): LedgerPortFailure {
  const failure = new LedgerPortFailure({}, message, cause);
  failedBeforeFetch.add(failure);
  return failure;
}

/**
 * Whether the built-in transport failed with `error` before it called `fetch`. It speaks for that one attempt, never
 * for a whole mutation: an app may wrap the transport with retries, and an earlier attempt may have reached the
 * participant. So only a read made before the mutation may be judged by it.
 */
export function isFailureBeforeFetch(error: unknown): boolean {
  return (
    typeof error === "object" && error !== null && failedBeforeFetch.has(error)
  );
}

/** The built-in ledger port's failure before it asked the transport to execute (internal). `cause` says why. */
export class LedgerNotSentError extends Error {
  constructor(cause: unknown) {
    super("The ledger could not be called; nothing was sent.", { cause });
    this.name = "LedgerNotSentError";
  }
}

/** The fields of a Canton error body the core reads, copied (never its `cause` text or `context`, which name values). */
function readCantonError(
  value: unknown,
): NonNullable<CantonLedgerPortError["cantonError"]> | null {
  if (!isRecord(value)) return null;
  const code = value["code"];
  if (typeof code !== "string" || code.length === 0 || code.length > 128) {
    return null;
  }
  const errorCategory = value["errorCategory"];
  const grpcCodeValue = value["grpcCodeValue"];
  const definiteAnswer = value["definiteAnswer"];
  const retryInfo = value["retryInfo"];
  return {
    code,
    ...(typeof errorCategory === "number" && Number.isInteger(errorCategory)
      ? { errorCategory }
      : {}),
    ...(typeof grpcCodeValue === "number" && Number.isInteger(grpcCodeValue)
      ? { grpcCodeValue }
      : {}),
    ...(typeof definiteAnswer === "boolean" ? { definiteAnswer } : {}),
    ...(typeof retryInfo === "string" && retryInfo.length <= 128
      ? { retryInfo }
      : {}),
  };
}

const MAX_CAUSE_DEPTH = 3;

/**
 * Any failure a transport threw, as a {@link CantonLedgerPortError} (internal: the built-in ports call it on every
 * transport failure; the classifier builds on it). This SDK's own `CantonPrivyError` passes through as it is. Otherwise
 * it reads, on the error and its `cause` chain: a port error's fields; a numeric `status` (or `statusCode`); a Canton
 * error body (`cantonError`, node-style `context` or `response`, or a bare `JsCantonError`, what DA's client rejects
 * with). A mutation whose failure says nothing the participant answered (no status, no Canton error) is
 * `outcomeUnknown`: it may have reached the participant.
 */
export function toCantonLedgerPortError(
  error: unknown,
  semantics: "read" | "mutation",
): unknown {
  if (error instanceof CantonPrivyError) return error;
  if (error instanceof LedgerPortFailure) return error;
  let status: number | undefined;
  let cantonError: CantonLedgerPortError["cantonError"];
  let outcomeUnknown = false;
  const seen: unknown[] = [];
  for (
    let next: unknown = error;
    seen.length <= MAX_CAUSE_DEPTH && isRecord(next) && !seen.includes(next);
    next = next["cause"]
  ) {
    seen.push(next);
    const record = next;
    const candidate = record["status"] ?? record["statusCode"];
    if (
      status === undefined &&
      typeof candidate === "number" &&
      Number.isInteger(candidate)
    ) {
      status = candidate;
    }
    if (record["outcomeUnknown"] === true) outcomeUnknown = true;
    if (cantonError === undefined) {
      cantonError =
        readCantonError(record["cantonError"]) ??
        readCantonError(record["context"]) ??
        readCantonError(record["response"]) ??
        // A bare Canton error body (not an Error, whose own `code` is a library's, never Canton's).
        (next instanceof Error ? null : readCantonError(record)) ??
        undefined;
    }
  }
  if (
    semantics === "mutation" &&
    status === undefined &&
    cantonError === undefined
  ) {
    outcomeUnknown = true;
  }
  return new LedgerPortFailure(
    {
      ...(status !== undefined ? { status } : {}),
      ...(cantonError !== undefined ? { cantonError } : {}),
      ...(outcomeUnknown ? { outcomeUnknown: true } : {}),
    },
    portErrorMessage(status, cantonError, outcomeUnknown),
    error,
  );
}

function portErrorMessage(
  status: number | undefined,
  cantonError: CantonLedgerPortError["cantonError"],
  outcomeUnknown: boolean,
): string {
  const parts = [
    ...(status !== undefined ? [`HTTP ${String(status)}`] : []),
    ...(cantonError !== undefined &&
    /^[A-Z][A-Z0-9_]{2,79}$/u.test(cantonError.code)
      ? [cantonError.code]
      : []),
  ];
  const detail = parts.length > 0 ? ` (${parts.join(", ")})` : "";
  return outcomeUnknown
    ? `The ledger request failed${detail}; its outcome is unknown.`
    : `The ledger request failed${detail}.`;
}

/** {@link createLedgerApiFetch}'s options. */
export interface CantonLedgerApiFetchOptions {
  /** The participant's Ledger JSON API base URL, for example `https://participant.example/api/json-api`. */
  readonly url: string;
  /** The bearer token for each request (the participant user's access token). Never logged or put in an error. */
  readonly token: () => Promise<string>;
  /** Defaults to the global `fetch`. */
  readonly fetch?: typeof fetch;
}

/**
 * The built-in {@link CantonLedgerApi} over `fetch`: `{name}` placeholders in `resource` are filled from `params.path`
 * (URI-encoded), `params.query` becomes the query string (an array repeats its key), `params.body` is sent as JSON, and
 * every request carries `Authorization: Bearer <token()>` and the caller's `signal`.
 *
 * A non-2xx answer throws a {@link CantonLedgerPortError} with its `status` and, when the body is a Canton error, its
 * `cantonError`; a mutation that failed before any answer (a network failure, an abort) or answered unreadable JSON is
 * `outcomeUnknown`. Error messages never hold the token, a body, or the expanded resource.
 */
export function createLedgerApiFetch(
  options: CantonLedgerApiFetchOptions,
): CantonLedgerApi {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(options)) {
    throw invalid("createLedgerApiFetch takes { url, token, fetch? }.");
  }
  const base = typeof options.url === "string" ? options.url.trim() : "";
  let parsed: URL;
  try {
    parsed = new URL(base);
  } catch {
    throw invalid("url must be the participant's Ledger JSON API base URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw invalid("url must be an http(s) URL.");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw invalid("url must not carry a query or fragment.");
  }
  if (typeof options.token !== "function") {
    throw invalid("token must be a function returning the bearer token.");
  }
  if (options.fetch !== undefined && typeof options.fetch !== "function") {
    throw invalid("fetch must be a function.");
  }
  const baseUrl = base.replace(/\/+$/u, "");
  const { token } = options;
  const appFetch = options.fetch;

  return {
    async request(args, requestOptions) {
      const semantics = requestOptions?.semantics ?? "mutation";
      const params: Record<string, unknown> =
        isRecord(args) && isRecord(args.params) ? args.params : {};
      const method =
        typeof params["requestMethod"] === "string"
          ? params["requestMethod"].toUpperCase()
          : "";
      const resource = params["resource"];
      if (
        (isRecord(args) && args.method !== "ledgerApi") ||
        !/^(?:GET|POST|PUT|PATCH|DELETE)$/u.test(method) ||
        typeof resource !== "string" ||
        !resource.startsWith("/")
      ) {
        throw invalid(
          'A ledger request takes { method: "ledgerApi", params: { requestMethod, resource, body?, query?, path? } }.',
        );
      }
      const url = `${baseUrl}${expandResource(resource, params["path"])}${queryString(params["query"])}`;
      let bearer: string;
      try {
        bearer = await token();
      } catch (error) {
        // Nothing was sent: never an unknown outcome.
        throw neverFetched(
          "The ledger API token could not be obtained.",
          error,
        );
      }
      if (
        typeof bearer !== "string" ||
        bearer.length === 0 ||
        /[\r\n]/u.test(bearer)
      ) {
        throw neverFetched("The ledger API token is invalid.");
      }
      // Without an app fetch, the global fetch is looked up at each call (one installed later is used) and called as
      // `globalThis.fetch(...)`, with its own receiver.
      if (appFetch === undefined && typeof globalThis.fetch !== "function") {
        // Nothing was sent: never an unknown outcome.
        throw neverFetched(
          "There is no global fetch: pass fetch to createLedgerApiFetch.",
        );
      }
      const hasBody = method !== "GET" && method !== "DELETE";
      const init: RequestInit = {
        method,
        headers: {
          accept: "application/json",
          authorization: `Bearer ${bearer}`,
          ...(hasBody ? { "content-type": "application/json" } : {}),
        },
        ...(hasBody ? { body: JSON.stringify(params["body"] ?? {}) } : {}),
        ...(requestOptions?.signal !== undefined
          ? { signal: requestOptions.signal }
          : {}),
      };
      let response: Response;
      try {
        response = await (appFetch
          ? appFetch(url, init)
          : globalThis.fetch(url, init));
      } catch (error) {
        throw new LedgerPortFailure(
          semantics === "mutation" ? { outcomeUnknown: true } : {},
          semantics === "mutation"
            ? `The ledger request ${method} ${resource} failed before an answer; its outcome is unknown.`
            : `The ledger request ${method} ${resource} failed before an answer.`,
          error,
        );
      }
      let text: string;
      try {
        text = await response.text();
      } catch (error) {
        throw new LedgerPortFailure(
          {
            status: response.status,
            ...(semantics === "mutation" ? { outcomeUnknown: true } : {}),
          },
          `The ledger request ${method} ${resource} answered HTTP ${String(response.status)} and its body could not be read.`,
          error,
        );
      }
      let body: unknown;
      let readable = true;
      if (text.trim() === "") {
        body = undefined;
      } else {
        try {
          body = JSON.parse(text) as unknown;
        } catch {
          readable = false;
        }
      }
      if (!response.ok) {
        const cantonError = readable ? readCantonError(body) : null;
        // A 5xx to a mutation, unless Canton says its answer is definite, may have run.
        const unknown =
          semantics === "mutation" &&
          response.status >= 500 &&
          cantonError?.definiteAnswer !== true;
        throw new LedgerPortFailure(
          {
            status: response.status,
            ...(cantonError !== null ? { cantonError } : {}),
            ...(unknown ? { outcomeUnknown: true } : {}),
          },
          `The ledger request ${method} ${resource} failed with HTTP ${String(response.status)}${
            cantonError !== null &&
            /^[A-Z][A-Z0-9_]{2,79}$/u.test(cantonError.code)
              ? ` (${cantonError.code})`
              : ""
          }.`,
        );
      }
      if (!readable) {
        throw new LedgerPortFailure(
          {
            status: response.status,
            ...(semantics === "mutation" ? { outcomeUnknown: true } : {}),
          },
          `The ledger request ${method} ${resource} answered HTTP ${String(response.status)} with a body that is not JSON.`,
        );
      }
      return body;
    },
  };
}

/** `resource` with each `{name}` replaced by `path[name]`, URI-encoded; a placeholder without a value is refused. */
function expandResource(resource: string, path: unknown): string {
  const values = isRecord(path) ? path : {};
  return resource.replace(/\{([^{}/]+)\}/gu, (_match, name: string) => {
    const value = values[name];
    if (
      typeof value !== "string" &&
      typeof value !== "number" &&
      typeof value !== "boolean"
    ) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        `The ledger resource's {${name}} has no path value.`,
      );
    }
    return encodeURIComponent(String(value));
  });
}

/** `?a=1&b=x&b=y` for `{ a: 1, b: ["x", "y"] }`; undefined and null values are left out. */
function queryString(query: unknown): string {
  if (!isRecord(query)) return "";
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item === undefined || item === null) continue;
      if (
        typeof item === "string" ||
        typeof item === "number" ||
        typeof item === "boolean"
      ) {
        search.append(key, String(item));
      }
    }
  }
  const text = search.toString();
  return text === "" ? "" : `?${text}`;
}
