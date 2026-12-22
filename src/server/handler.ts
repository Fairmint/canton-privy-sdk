/**
 * The server's RPC: `handle` (one fetch-style route, with request authentication, per-caller rate limits and body
 * limits) and `call` (the same RPC in process), both behind `policy.writes`. Internal; `createCantonPrivyServer`
 * returns them.
 */
import {
  CantonPrivyError,
  isCantonPrivyErrorCategory,
} from "../core/errors.js";
import type {
  CantonPrivyOperation,
  CantonPrivyPolicyDecision,
} from "../core/policy-types.js";
import { CIP103_ERROR_CODES as CODES } from "../core/rpc-errors.js";
import {
  PROTOCOL_VERSION,
  RPC_PROTOCOL,
  type CantonPrivyRpcRequest,
} from "../core/wire.js";
import { authRefusalOf } from "../internal/auth-refusal.js";
import { isBoundedIdentifier, isRecord } from "../internal/cip103.js";
import type { BackendContext } from "./backend/context.js";
import { decision } from "./backend/decisions.js";
import { createHandle } from "./backend/dispatch.js";
import type {
  CantonPrivyRpcResponse,
  CantonPrivyServer,
} from "./backend/options.js";
import { createInMemoryCantonPrivyRateLimiter } from "./rate-limit.js";

/** The operations a caller may send: every op but `organizationAction`, which only the organization facade calls. */
const OPS: ReadonlySet<string> = new Set<CantonPrivyOperation>([
  "prepare",
  "execute",
  "ledgerApi",
  "findParty",
  "listParties",
  "prepareParty",
  "allocateParty",
]);
/**
 * Everything that prepares, signs toward or changes the ledger. `findParty` joins them when `policy.party.onAllocated`
 * is set, because a hit then writes the app's own record.
 */
const WRITE_OPS: ReadonlySet<string> = new Set<CantonPrivyOperation>([
  "prepare",
  "execute",
  "prepareParty",
  "allocateParty",
]);
/**
 * The writes that finish what an earlier write prepared and the user already signed. They have a budget of their own, so
 * a caller who spent theirs preparing can still submit what they approved.
 */
const FINISHING_OPS: ReadonlySet<string> = new Set<CantonPrivyOperation>([
  "execute",
  "allocateParty",
]);
/** Before the subject in a finishing write's limiter key. {@link SUBJECT_PATTERN} refuses U+001F, so no subject collides. */
const FINISHING_KEY_PREFIX = "execute\u001F";
const SUBJECT_PATTERN = /^[^\u0000-\u001F\u007F]{1,256}$/u;
const WINDOW_MS = 60_000;
const DEFAULT_READS_PER_MINUTE = 120;
const DEFAULT_WRITES_PER_MINUTE = 10;
// Room for a 1 MiB binding token, 2 MiB of disclosed contracts and the signed envelope.
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const MAX_BODY_BYTES = 16 * 1024 * 1024;

interface Context {
  op?: CantonPrivyOperation;
  partyId?: string;
  subject?: string;
}

/** A refusal the server answers itself: never submitted. HTTP headers go only to `handle`'s response. */
interface Refusal extends CantonPrivyRpcResponse {
  readonly headers?: Readonly<Record<string, string>>;
}

/** `handle` and `call` over one backend context. Validates `limits` (construction throws on a bad one). */
export function createServerRpc<TCaller>(
  ctx: BackendContext<TCaller>,
): Pick<CantonPrivyServer<TCaller>, "handle" | "call"> {
  const { options } = ctx;
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const limits = options.limits ?? {};
  if (!isRecord(limits)) throw invalid("limits must be an object.");
  const positive = (
    value: number | undefined,
    fallback: number,
    label: string,
  ) => {
    const resolved = value ?? fallback;
    if (!Number.isSafeInteger(resolved) || resolved < 1) {
      throw invalid(`limits.${label} must be a positive integer.`);
    }
    return resolved;
  };
  const readsPerMinute = positive(
    limits.readsPerMinute,
    DEFAULT_READS_PER_MINUTE,
    "readsPerMinute",
  );
  const writesPerMinute = positive(
    limits.writesPerMinute,
    DEFAULT_WRITES_PER_MINUTE,
    "writesPerMinute",
  );
  const maxBodyBytes = positive(
    limits.maxBodyBytes,
    DEFAULT_MAX_BODY_BYTES,
    "maxBodyBytes",
  );
  if (maxBodyBytes > MAX_BODY_BYTES) {
    throw invalid("limits.maxBodyBytes must be at most 16 MiB.");
  }
  const limiter =
    limits.limiter ??
    createInMemoryCantonPrivyRateLimiter(
      options.now !== undefined ? { now: options.now } : {},
    );
  if (!isRecord(limiter) || typeof limiter.consume !== "function") {
    throw invalid("limits.limiter must be a CantonPrivyRateLimiter.");
  }
  const backend = createHandle(ctx);
  const recordsParties = ctx.onboarding?.onAllocated !== undefined;
  const isWrite = (op: string) =>
    WRITE_OPS.has(op) || (op === "findParty" && recordsParties);

  /** A refusal the server answers itself: never submitted, never cached, reported to `onError`. */
  const refuse = (
    context: Context,
    status: number,
    code: number,
    message: string,
    extra: {
      readonly data?: Readonly<Record<string, unknown>>;
      readonly cause?: unknown;
      readonly headers?: Readonly<Record<string, string>>;
      readonly decisions?: readonly CantonPrivyPolicyDecision[];
    } = {},
  ): Refusal => {
    const category = extra.data?.["category"];
    ctx.emit({
      ...(context.op !== undefined ? { op: context.op } : {}),
      ...(context.partyId !== undefined ? { partyId: context.partyId } : {}),
      ...(context.subject !== undefined ? { subject: context.subject } : {}),
      code,
      message,
      status,
      ...(isCantonPrivyErrorCategory(category) ? { category } : {}),
      ...(extra.cause !== undefined ? { cause: extra.cause } : {}),
      ...(extra.decisions !== undefined
        ? { decisions: Object.freeze([...extra.decisions]) }
        : {}),
    });
    const refusal: Refusal = {
      status,
      body: {
        error: { code, message, data: { ...extra.data, submitted: false } },
      },
      ...(extra.headers !== undefined ? { headers: extra.headers } : {}),
    };
    refusals.add(refusal);
    return refusal;
  };

  /** The op and party a body names, for the trace; a refusal when the op is not one a caller may send. */
  const readOp = (body: unknown, context: Context): Refusal | undefined => {
    const op = isRecord(body) ? body["op"] : undefined;
    if (typeof op !== "string" || !OPS.has(op)) {
      return refuse(context, 404, CODES.methodNotFound, "Unknown operation.");
    }
    context.op = op as CantonPrivyOperation;
    const account = isRecord(body) ? body["account"] : undefined;
    if (isRecord(account) && isBoundedIdentifier(account["partyId"])) {
      context.partyId = account["partyId"];
    }
    return undefined;
  };

  /**
   * `policy.writes`, deny by default: a refusal unless it answered exactly true. An allow is the first decision of the
   * request's trace, which the backend continues.
   */
  const gateWrites = async (
    caller: TCaller,
    op: CantonPrivyOperation,
    context: Context,
  ): Promise<Refusal | readonly CantonPrivyPolicyDecision[]> => {
    let allowed: unknown;
    try {
      allowed = await options.policy.writes(caller, op);
    } catch (cause) {
      return refuse(
        context,
        500,
        CODES.internalError,
        "The write policy failed.",
        { cause, decisions: [decision("writes", { code: "THREW" })] },
      );
    }
    if (allowed === true) return [decision("writes")];
    return refuse(
      context,
      400,
      CODES.invalidInput,
      "Writes are not allowed for this caller.",
      {
        data: { category: "not-allowed" },
        decisions: [decision("writes", { code: "DENIED" })],
      },
    );
  };

  /**
   * `authenticate` could not ask Privy (`PRIVY_UNAVAILABLE`, `PRIVY_RATE_LIMITED`): 503, never 401, so a client does
   * not take a Privy outage for a signed-out user. Undefined for any other failure.
   */
  const privyOutage = (
    context: Context,
    cause: unknown,
  ): Refusal | undefined => {
    if (!(cause instanceof CantonPrivyError)) return undefined;
    // Privy's own `Retry-After` (a 429, or a 5xx that sent one), forwarded as the delay and the header.
    const retryAfterMs = cause.retryAfterMs;
    const retryAfter =
      retryAfterMs !== undefined
        ? {
            headers: {
              "retry-after": String(Math.ceil(retryAfterMs / 1_000)),
            },
          }
        : {};
    if (cause.code === "PRIVY_UNAVAILABLE") {
      return refuse(
        context,
        503,
        CODES.internalError,
        "Privy is unavailable; try again.",
        {
          cause,
          data: {
            category: "unavailable",
            backendCode: "PRIVY_UNAVAILABLE",
            ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
          },
          ...retryAfter,
        },
      );
    }
    if (cause.code === "PRIVY_RATE_LIMITED") {
      return refuse(
        context,
        503,
        CODES.limitExceeded,
        "Privy rate-limited the request; try again later.",
        {
          cause,
          data: {
            category: "rate-limited",
            backendCode: "PRIVY_RATE_LIMITED",
            ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
          },
          ...retryAfter,
        },
      );
    }
    return undefined;
  };

  /** The caller `handle` was given, else `authenticate`'s; and its subject, which the rate limit needs. */
  const identify = async (
    request: Request,
    given: { readonly caller?: TCaller } | undefined,
    context: Context,
  ): Promise<TCaller | Refusal> => {
    let caller: TCaller | null | undefined = given?.caller;
    if (caller === undefined) {
      if (options.authenticate === undefined) {
        return refuse(context, 401, CODES.unauthorized, "Unauthorized.", {
          cause: new Error(
            "No caller: pass authenticate, or handle(request, { caller }).",
          ),
        });
      }
      try {
        caller = await options.authenticate(request);
      } catch (cause) {
        return (
          privyOutage(context, cause) ??
          refuse(context, 401, CODES.unauthorized, "Unauthorized.", {
            cause,
          })
        );
      }
      if (caller === null || caller === undefined) {
        // `verifyPrivyRequest` says which check refused it: for onError alone, the answer stays the same.
        const reason = authRefusalOf(request);
        return refuse(
          context,
          401,
          CODES.unauthorized,
          "Unauthorized.",
          reason !== undefined ? { cause: new Error(reason) } : {},
        );
      }
    }
    const subject = ctx.subjectOf(caller);
    if (subject === undefined || !SUBJECT_PATTERN.test(subject)) {
      return refuse(context, 401, CODES.unauthorized, "Unauthorized.", {
        cause: new Error("The caller has no valid subject."),
      });
    }
    context.subject = subject;
    return caller;
  };

  async function handle(
    request: Request,
    given?: { readonly caller?: TCaller },
  ): Promise<Response> {
    // Checked for callers without types: a Node or Express request has plain headers, and no fetch body to read.
    if (typeof (request as Partial<Request>)?.headers?.get !== "function") {
      throw invalid(
        "handle takes a Fetch API Request and answers a Response; convert a Node or Express request first.",
      );
    }
    const context: Context = {};
    let dispatched = false;
    try {
      const method = request.method.toUpperCase();
      if (method === "GET") {
        const caller = await identify(request, given, context);
        if (isRefusal(caller)) return json(caller);
        return send(200, {
          protocol: RPC_PROTOCOL,
          version: PROTOCOL_VERSION,
          audience: options.audience,
          networkId: options.networkId,
          onboarding: ctx.onboarding !== undefined,
        });
      }
      if (method !== "POST") {
        return json(
          refuse(context, 405, CODES.invalidRequest, "Use GET or POST.", {
            headers: { allow: "GET, POST" },
          }),
        );
      }

      const tooLarge = () =>
        json(
          refuse(
            context,
            413,
            CODES.invalidRequest,
            "The request body is too large.",
          ),
        );
      const declared = request.headers.get("content-length");
      if (declared !== null && Number(declared) > maxBodyBytes) {
        return tooLarge();
      }
      const contentType = request.headers.get("content-type") ?? "";
      if (!/^application\/json\s*(?:;|$)/iu.test(contentType)) {
        return json(
          refuse(
            context,
            415,
            CODES.invalidRequest,
            "The request body must be application/json.",
          ),
        );
      }
      let text: string | null;
      try {
        text = await readText(request, maxBodyBytes);
      } catch (cause) {
        // The client went away, or something read the body first: nothing of the request was used.
        return json(
          refuse(
            context,
            400,
            CODES.invalidRequest,
            "The request body could not be read.",
            { cause },
          ),
        );
      }
      if (text === null) return tooLarge();
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        return json(
          refuse(
            context,
            400,
            CODES.parseError,
            "The request body is not JSON.",
          ),
        );
      }
      const unknownOp = readOp(body, context);
      if (unknownOp !== undefined) return json(unknownOp);
      const op = context.op as CantonPrivyOperation;

      const caller = await identify(request, given, context);
      if (isRefusal(caller)) return json(caller);

      // Charged before the writes gate, so a refused write still spends the caller's write budget.
      const write = isWrite(op);
      const subject = context.subject as string;
      let withinBudget: unknown;
      try {
        withinBudget = await limiter.consume({
          key: FINISHING_OPS.has(op)
            ? `${FINISHING_KEY_PREFIX}${subject}`
            : subject,
          kind: write ? "write" : "read",
          limit: write ? writesPerMinute : readsPerMinute,
          windowMs: WINDOW_MS,
        });
      } catch (cause) {
        // Fail closed: a budget that cannot be checked is not granted.
        return json(
          refuse(
            context,
            503,
            CODES.internalError,
            "The rate limit could not be checked.",
            { cause },
          ),
        );
      }
      if (withinBudget !== true) {
        return json(
          refuse(
            context,
            429,
            CODES.limitExceeded,
            "Too many requests; try again in a minute.",
            {
              data: { category: "rate-limited", retryAfterMs: WINDOW_MS },
              headers: { "retry-after": String(WINDOW_MS / 1_000) },
            },
          ),
        );
      }
      let decisions: readonly CantonPrivyPolicyDecision[] = [];
      if (write) {
        const gate = await gateWrites(caller, op, context);
        if (isRefusal(gate)) return json(gate);
        decisions = gate;
      }

      dispatched = true;
      return json(
        await backend(body, caller, { signal: request.signal, decisions }),
      );
    } catch (cause) {
      // The backend answers its own errors, so this is the server's own failure. After hand-off the outcome is not
      // the server's to call, so `submitted` is left out there.
      ctx.emit({
        ...context,
        code: CODES.internalError,
        message: "Internal error.",
        status: 500,
        cause,
      });
      return send(500, {
        error: {
          code: CODES.internalError,
          message: "Internal error.",
          ...(dispatched ? {} : { data: { submitted: false } }),
        },
      });
    }
  }

  async function call(
    body: CantonPrivyRpcRequest,
    caller: TCaller,
    callOptions?: { readonly signal?: AbortSignal },
  ): Promise<CantonPrivyRpcResponse> {
    const context: Context = {};
    const unknownOp = readOp(body, context);
    if (unknownOp !== undefined) return withoutHeaders(unknownOp);
    const op = context.op as CantonPrivyOperation;
    const subject = ctx.subjectOf(caller);
    if (subject !== undefined) context.subject = subject;
    let decisions: readonly CantonPrivyPolicyDecision[] = [];
    if (isWrite(op)) {
      const gate = await gateWrites(caller, op, context);
      if (isRefusal(gate)) return withoutHeaders(gate);
      decisions = gate;
    }
    return backend(body, caller, {
      decisions,
      ...(callOptions?.signal !== undefined
        ? { signal: callOptions.signal }
        : {}),
    });
  }

  return { handle, call };
}

/** Every refusal object, so `identify`'s answer can be told from any caller value. */
const refusals = new WeakSet<object>();

function isRefusal<TCaller>(value: TCaller | Refusal): value is Refusal {
  return typeof value === "object" && value !== null && refusals.has(value);
}

function withoutHeaders(refusal: Refusal): CantonPrivyRpcResponse {
  return { status: refusal.status, body: refusal.body };
}

function json(response: Refusal | CantonPrivyRpcResponse): Response {
  return send(
    response.status,
    response.body,
    "headers" in response ? response.headers : undefined,
  );
}

function send(
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers,
    },
  });
}

/** The body as UTF-8 text, or null once it is longer than `maxBytes` (the read stops there). */
async function readText(
  request: Request,
  maxBytes: number,
): Promise<string | null> {
  const stream = request.body;
  if (stream === null) return "";
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}
