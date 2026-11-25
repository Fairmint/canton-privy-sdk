/**
 * `createCantonPrivyServer`: the CIP-0103 backend and party onboarding behind one fetch-style handler, with request
 * authentication, deny-by-default writes, per-identity rate limits and body limits. Server only; re-exported by
 * `@fairmint/canton-privy-sdk/server`.
 */
import {
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  CantonPrivyError,
  type CantonPrivyCip103Account,
} from "../index.js";
import { isBoundedIdentifier, isRecord } from "../internal/cip103.js";
import {
  assertPrivyIdentityLinkedCantonKey,
  cantonPrivyCip103HttpStatus,
  createCantonPrivyCip103Backend,
  createNodeSdkCip103Ledger,
  type CantonPrivyCip103ErrorEvent,
  type CantonPrivyCip103Ledger,
  type CantonPrivyCip103Op,
  type CantonPrivyNodeSdkLedgerClient,
  type CantonPrivyPartyAllocateInput,
  type CantonPrivyPartyAllocatedEvent,
  type CantonPrivyPartyLedger,
  type CantonPrivyReplayStore,
} from "../server.js";
import { createNodeSdkPartyLedger } from "./party-ledger.js";
import {
  createInMemoryCantonPrivyRateLimiter,
  type CantonPrivyRateLimiter,
} from "./rate-limit.js";

/** The caller `verifyRequest` authenticated. */
export interface CantonPrivyServerCaller<TApp = unknown> {
  /** A stable per-person ID (for example the Privy DID): the rate-limit key and the `onError` subject. Never a token. */
  readonly subject: string;
  /** The verified Privy identity (its linked accounts), for the default key check (`assertPrivyIdentityLinkedCantonKey`). */
  readonly identity: unknown;
  /** The app's own data, handed to every hook. */
  readonly app?: TApp;
}

/** What the server's `onError` receives: the backend's event, plus the caller's subject and the HTTP status answered. */
export interface CantonPrivyServerErrorEvent extends CantonPrivyCip103ErrorEvent {
  readonly subject?: string;
  readonly status: number;
}

/**
 * What `createCantonPrivyServer`'s `onboarding.allocate` hook receives: the backend's
 * {@link CantonPrivyPartyAllocateInput}, with the caller `verifyRequest` returned.
 */
export interface CantonPrivyServerAllocateInput<TApp = unknown> extends Omit<
  CantonPrivyPartyAllocateInput<CantonPrivyServerCaller<TApp>>,
  "auth"
> {
  readonly caller: CantonPrivyServerCaller<TApp>;
}

/** A fetch-style handler: mount `handle` on one route for GET and POST. */
export interface CantonPrivyServer {
  handle(request: Request): Promise<Response>;
}

type BackendOptions<TAuth> = Parameters<
  typeof createCantonPrivyCip103Backend<TAuth>
>[0];

const OPS: ReadonlySet<string> = new Set<CantonPrivyCip103Op>([
  "prepare",
  "execute",
  "ledgerApi",
  "findParty",
  "listParties",
  "prepareParty",
  "allocateParty",
]);
/**
 * Everything that prepares, signs toward or changes the ledger. `findParty` joins them when `onboarding.onAllocated` is
 * set, because a hit then writes the app's own record.
 */
const WRITE_OPS: ReadonlySet<string> = new Set<CantonPrivyCip103Op>([
  "prepare",
  "execute",
  "prepareParty",
  "allocateParty",
]);
const NETWORK_ID_PATTERN = /^canton:[A-Za-z0-9_-]{1,32}$/u;
const SUBJECT_PATTERN = /^[^\u0000-\u001F\u007F]{1,256}$/u;
const WINDOW_MS = 60_000;
const DEFAULT_READS_PER_MINUTE = 120;
const DEFAULT_WRITES_PER_MINUTE = 10;
// Room for a 1 MiB binding token, 2 MiB of disclosed contracts and the signed envelope.
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const MAX_BODY_BYTES = 16 * 1024 * 1024;

/**
 * The app's server in a few lines: the CIP-0103 backend every user-signed provider reaches and the party onboarding
 * ops (`listParties`, `findParty`, `prepareParty`, `allocateParty`), behind one fetch-style `handle(request)` for one
 * route.
 *
 * - `GET` answers the configuration a browser needs (`protocol`, `version`, `audience`, `networkId`, `onboarding`)
 *   to an authenticated caller. `POST` takes one wire call. Any other method is 405.
 * - Every POST is checked in this order: body size (413), JSON content type (415), JSON (400), a known operation (404,
 *   before authentication), `verifyRequest` (401), the caller's rate limit (429), the `writes` gate, then the backend.
 *   A refused write therefore still spends the caller's write budget. The limits apply to authenticated POSTs only:
 *   unauthenticated floods (and GETs) need rate limiting at the edge.
 * - Deny by default: `prepare`, `execute`, `prepareParty` and `allocateParty` run only when `writes(caller, { op })`
 *   returns exactly true; without `writes`, the server serves reads and lookups only. With `onboarding.onAllocated`
 *   set, `findParty` is a write too (a hit records the party in the app), so recovery then also needs `writes`. The
 *   command policy is the token-wallet allowlist, which `authorize` can only narrow.
 * - Every refusal the server itself answers carries `data.submitted: false`. The SDK never logs: `onError` gets the
 *   op, party, subject, code, message, category, Canton error ID, status and cause, never the request, its headers,
 *   its body, a binding token, a signature or the secret.
 *
 * The defaults are per instance: the replay store and the rate limiter live in this process's memory. On several
 * instances, pass a shared `replayStore` (or rely on the ledger's deduplication, which the node-sdk port forwards) and a
 * shared `limits.limiter`. The in-memory limiter also forgets the least recently used callers past 10,000, so a shared
 * limiter is the real control.
 */
export async function createCantonPrivyServer<TApp = unknown>(options: {
  /** `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient`; exactly one of `ledgerClient` (with `userId`) or `ledger`. */
  readonly ledgerClient?: CantonPrivyNodeSdkLedgerClient;
  /**
   * The participant user prepare and execute run as; required with `ledgerClient`. The default onboarding port also
   * allocates each new party with it, so the participant grants it `CanActAs` on that party. Without `synchronizerId`, the
   * client also needs a configured party (node-sdk's `getPartyId()`) to look the synchronizer up; construction checks.
   */
  readonly userId?: string;
  /** A custom {@link CantonPrivyCip103Ledger} port, instead of `ledgerClient`. */
  readonly ledger?: CantonPrivyCip103Ledger;
  /** The binding audience; the browser's providers pass the same value. */
  readonly audience: string;
  /** `canton:<name>`, for example `canton:devnet`: the browser provider's `networkId`, which `GET` answers as `networkId`. */
  readonly network: string;
  /** At least 32 bytes of secret key material, shared by every instance. */
  readonly secret: string | Uint8Array;
  /**
   * Authenticates the request (for example the Privy access token in its `authorization` header) and returns the
   * caller, or null to refuse it (401). The body is already read when it is called: read headers only. What it throws
   * reaches `onError` unchanged as `cause`, so make sure it never throws an error that quotes the token.
   */
  readonly verifyRequest: (
    request: Request,
  ) => Promise<CantonPrivyServerCaller<TApp> | null>;
  /**
   * Deny by default: `prepare`, `execute`, `prepareParty` and `allocateParty` run only when this returns exactly true.
   * `() => true` allows every authenticated caller to write (each write still passes the command policy).
   */
  readonly writes?: (
    caller: CantonPrivyServerCaller<TApp>,
    context: { readonly op: CantonPrivyCip103Op },
  ) => boolean | Promise<boolean>;
  /** Defaults to the linked-key check: the claimed key must be a Privy canton embedded wallet linked to `caller.identity`. */
  readonly resolveAccount?: BackendOptions<
    CantonPrivyServerCaller<TApp>
  >["resolveAccount"];
  readonly authorize?: BackendOptions<
    CantonPrivyServerCaller<TApp>
  >["authorize"];
  readonly authorizeCommand?: BackendOptions<
    CantonPrivyServerCaller<TApp>
  >["authorizeCommand"];
  /**
   * Options of the default token-wallet policy: `burn` narrows burn requests, for example
   * `{ maxExecuteBeforeMs: 8 * 24 * 60 * 60_000, requireUtcInstant: true }`. Combining it with `authorizeCommand`, or
   * a value that is not an object with only `burn`, rejects construction with `INVALID_SIGNING_REQUEST`.
   */
  readonly tokenWallet?: BackendOptions<
    CantonPrivyServerCaller<TApp>
  >["tokenWallet"];
  readonly limits?: {
    /** Reads (`ledgerApi`, `listParties`, and `findParty` without `onAllocated`) per caller per minute. Defaults to 120. */
    readonly readsPerMinute?: number;
    /** Writes per caller per minute. Defaults to 10. */
    readonly writesPerMinute?: number;
    /** The largest body accepted. Defaults to 4 MiB (a 1 MiB binding token, 2 MiB of disclosed contracts and the signed envelope); at most 16 MiB. */
    readonly maxBodyBytes?: number;
    /** Defaults to {@link createInMemoryCantonPrivyRateLimiter} (one instance). */
    readonly limiter?: CantonPrivyRateLimiter;
  };
  /**
   * Party onboarding (`listParties`, `findParty`, `prepareParty`, `allocateParty`). On by default, with the node-sdk
   * party port when `ledgerClient` is given (a custom `ledger` needs `onboarding.ledger`). `false` turns it off
   * (-32601).
   *
   * `listParties` is a read: every authenticated caller may list its own key's parties, with no `writes` gate.
   * Creating a party (`prepareParty`, `allocateParty`) is a write: it needs `writes` to return true, then any such
   * caller may create its own key's party (the backend checks the party is the key's; `authorizeParty` can narrow).
   * Recovery (`findParty`) needs no `writes` unless `onAllocated` is set: it then records the party in the app, so it
   * is gated and budgeted as a write.
   */
  readonly onboarding?:
    | false
    | {
        readonly ledger?: CantonPrivyPartyLedger;
        readonly authorizeParty?: NonNullable<
          BackendOptions<CantonPrivyServerCaller<TApp>>["onboarding"]
        >["authorizeParty"];
        /**
         * The app's critical section around the ledger allocation (lock, recheck, `await input.allocate()`, persist).
         * Throw `CantonPrivyPartyRefusedError` before `allocate()` to refuse the party (-32000 "Party not allowed.",
         * `submitted: false`, and its `reason` as `data.reason`); once `allocate()` was called, a failure is "outcome unknown" (-32002).
         */
        readonly allocate?: (
          input: CantonPrivyServerAllocateInput<TApp>,
        ) => Promise<void> | void;
        readonly onAllocated?: (
          event: CantonPrivyPartyAllocatedEvent<CantonPrivyServerCaller<TApp>>,
        ) => void | Promise<void>;
      };
  /** For the app's server logs. A throwing or async hook is ignored. */
  readonly onError?: (event: CantonPrivyServerErrorEvent) => void;
  readonly synchronizerId?: string | (() => Promise<string>);
  readonly replayStore?: CantonPrivyReplayStore;
  readonly ttlMs?: number;
  readonly maxPageSize?: number;
  readonly now?: () => number;
}): Promise<CantonPrivyServer> {
  type Caller = CantonPrivyServerCaller<TApp>;
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);

  if ((options.ledger === undefined) === (options.ledgerClient === undefined)) {
    throw invalid("Pass exactly one of ledgerClient (with userId) or ledger.");
  }
  if (options.ledgerClient !== undefined && options.userId === undefined) {
    throw invalid("userId is required with ledgerClient.");
  }
  const network = options.network;
  if (typeof network !== "string" || !NETWORK_ID_PATTERN.test(network)) {
    throw invalid("network must be canton:<name>, for example canton:devnet.");
  }
  if (typeof options.verifyRequest !== "function") {
    throw invalid("verifyRequest must be a function.");
  }
  if (options.writes !== undefined && typeof options.writes !== "function") {
    throw invalid("writes must be a function.");
  }
  if (options.onError !== undefined && typeof options.onError !== "function") {
    throw invalid("onError must be a function.");
  }
  const limits = options.limits ?? {};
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

  if (
    options.synchronizerId === undefined &&
    options.ledgerClient !== undefined &&
    !hasConfiguredParty(options.ledgerClient)
  ) {
    // The node-sdk port asks the participant for the connected synchronizers on behalf of the client's configured
    // party; without one, every prepare and onboarding would fail with -32603. Say so now.
    throw invalid(
      "Pass synchronizerId, or configure the ledgerClient with a party (node-sdk's getPartyId) so the synchronizer can be looked up.",
    );
  }
  const ledger =
    options.ledger ??
    createNodeSdkCip103Ledger({
      ledgerClient: options.ledgerClient as CantonPrivyNodeSdkLedgerClient,
      userId: options.userId as string,
    });
  let onboarding: BackendOptions<Caller>["onboarding"];
  let recordsParties = false;
  if (options.onboarding !== false) {
    const settings = options.onboarding ?? {};
    if (!isRecord(settings)) {
      throw invalid("onboarding must be false or an object.");
    }
    const partyLedger =
      settings.ledger ??
      (options.ledgerClient !== undefined
        ? // The same participant user that prepares and executes gets CanActAs on each party it allocates.
          createNodeSdkPartyLedger({
            ledgerClient: options.ledgerClient,
            userId: options.userId as string,
          })
        : undefined);
    if (partyLedger === undefined) {
      throw invalid(
        "Party onboarding needs onboarding.ledger with a custom ledger; pass onboarding: false to turn it off.",
      );
    }
    if (
      settings.allocate !== undefined &&
      typeof settings.allocate !== "function"
    ) {
      throw invalid("onboarding.allocate must be a function.");
    }
    recordsParties = settings.onAllocated !== undefined;
    const allocateHook = settings.allocate;
    onboarding = {
      ledger: partyLedger,
      // The backend already holds the party to the caller's own key (its namespace is the key's fingerprint, and
      // resolveAccount tied the key to the caller), so by default any authenticated caller may create its own party.
      authorizeParty: settings.authorizeParty ?? (() => true),
      ...(allocateHook !== undefined
        ? {
            allocate: ({ auth, ...rest }) =>
              allocateHook(Object.freeze({ ...rest, caller: auth })),
          }
        : {}),
      ...(settings.onAllocated !== undefined
        ? { onAllocated: settings.onAllocated }
        : {}),
    };
  }

  const emit = (event: CantonPrivyServerErrorEvent) => {
    const { onError } = options;
    if (!onError) return;
    try {
      const returned: unknown = onError(Object.freeze(event));
      // An async hook's rejection must not become an unhandled rejection, and the answer does not wait for it.
      if (isRecord(returned) && typeof returned["then"] === "function") {
        Promise.resolve(returned).catch(() => undefined);
      }
    } catch {
      // The app's logging must not change the answer.
    }
  };

  const backend = await createCantonPrivyCip103Backend<Caller>({
    audience: options.audience,
    secret: options.secret,
    ledger,
    resolveAccount:
      options.resolveAccount ??
      (async (caller, claimed): Promise<CantonPrivyCip103Account> => {
        assertPrivyIdentityLinkedCantonKey({
          verifiedIdentity: caller.identity,
          publicKeyBase64: claimed.publicKeyBase64,
        });
        return claimed;
      }),
    ...(options.authorize !== undefined
      ? { authorize: options.authorize }
      : {}),
    ...(options.authorizeCommand !== undefined
      ? { authorizeCommand: options.authorizeCommand }
      : {}),
    ...(options.tokenWallet !== undefined
      ? { tokenWallet: options.tokenWallet }
      : {}),
    ...(options.synchronizerId !== undefined
      ? { synchronizerId: options.synchronizerId }
      : {}),
    ...(options.replayStore !== undefined
      ? { replayStore: options.replayStore }
      : {}),
    ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    ...(options.maxPageSize !== undefined
      ? { maxPageSize: options.maxPageSize }
      : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(onboarding !== undefined ? { onboarding } : {}),
    subjectOf: (caller) => caller.subject,
    onError: (event) =>
      emit({ ...event, status: cantonPrivyCip103HttpStatus(event.code) }),
  });

  interface Context {
    op?: CantonPrivyCip103Op;
    partyId?: string;
    subject?: string;
  }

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
    } = {},
  ): Response => {
    const category = extra.data?.["category"];
    emit({
      ...(context.op !== undefined ? { op: context.op } : {}),
      ...(context.partyId !== undefined ? { partyId: context.partyId } : {}),
      ...(context.subject !== undefined ? { subject: context.subject } : {}),
      code,
      message,
      ...(category === "not-allowed" || category === "rate-limited"
        ? { category }
        : {}),
      status,
      ...(extra.cause !== undefined ? { cause: extra.cause } : {}),
    });
    return json(
      status,
      { error: { code, message, data: { ...extra.data, submitted: false } } },
      extra.headers,
    );
  };

  const authenticate = async (
    request: Request,
    context: Context,
  ): Promise<Caller | Response> => {
    let caller: unknown;
    try {
      caller = await options.verifyRequest(request);
    } catch (cause) {
      return refuse(context, 401, CODES.unauthorized, "Unauthorized.", {
        cause,
      });
    }
    if (caller === null || caller === undefined) {
      return refuse(context, 401, CODES.unauthorized, "Unauthorized.");
    }
    if (
      !isRecord(caller) ||
      typeof caller["subject"] !== "string" ||
      !SUBJECT_PATTERN.test(caller["subject"])
    ) {
      return refuse(context, 401, CODES.unauthorized, "Unauthorized.", {
        cause: new Error("verifyRequest returned no valid subject."),
      });
    }
    context.subject = caller["subject"];
    return Object.freeze({
      subject: caller["subject"],
      identity: caller["identity"],
      ...("app" in caller ? { app: caller["app"] as TApp } : {}),
    });
  };

  async function handle(request: Request): Promise<Response> {
    const context: Context = {};
    let dispatched = false;
    try {
      const method = request.method.toUpperCase();
      if (method === "GET") {
        const caller = await authenticate(request, context);
        if (caller instanceof Response) return caller;
        return json(200, {
          protocol: CANTON_PRIVY_CIP103_PROTOCOL,
          version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
          audience: options.audience,
          networkId: network,
          onboarding: onboarding !== undefined,
        });
      }
      if (method !== "POST") {
        return refuse(context, 405, CODES.invalidRequest, "Use GET or POST.", {
          headers: { allow: "GET, POST" },
        });
      }

      const tooLarge = () =>
        refuse(
          context,
          413,
          CODES.invalidRequest,
          "The request body is too large.",
        );
      const declared = request.headers.get("content-length");
      if (declared !== null && Number(declared) > maxBodyBytes) {
        return tooLarge();
      }
      const contentType = request.headers.get("content-type") ?? "";
      if (!/^application\/json\s*(?:;|$)/iu.test(contentType)) {
        return refuse(
          context,
          415,
          CODES.invalidRequest,
          "The request body must be application/json.",
        );
      }
      const text = await readText(request, maxBodyBytes);
      if (text === null) return tooLarge();
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        return refuse(
          context,
          400,
          CODES.parseError,
          "The request body is not JSON.",
        );
      }

      const op = isRecord(body) ? body["op"] : undefined;
      if (typeof op !== "string" || !OPS.has(op)) {
        return refuse(context, 404, CODES.methodNotFound, "Unknown operation.");
      }
      context.op = op as CantonPrivyCip103Op;
      const account = isRecord(body) ? body["account"] : undefined;
      if (isRecord(account) && isBoundedIdentifier(account["partyId"])) {
        context.partyId = account["partyId"];
      }

      const caller = await authenticate(request, context);
      if (caller instanceof Response) return caller;

      // Charged before the writes gate, so a refused write still spends the caller's write budget.
      const write = WRITE_OPS.has(op) || (op === "findParty" && recordsParties);
      let withinBudget: unknown;
      try {
        withinBudget = await limiter.consume({
          key: caller.subject,
          kind: write ? "write" : "read",
          limit: write ? writesPerMinute : readsPerMinute,
          windowMs: WINDOW_MS,
        });
      } catch (cause) {
        // Fail closed: a budget that cannot be checked is not granted.
        return refuse(
          context,
          503,
          CODES.internalError,
          "The rate limit could not be checked.",
          { cause },
        );
      }
      if (withinBudget !== true) {
        return refuse(
          context,
          429,
          CODES.limitExceeded,
          "Too many requests; try again in a minute.",
          {
            data: { category: "rate-limited" },
            headers: { "retry-after": String(WINDOW_MS / 1_000) },
          },
        );
      }

      if (write) {
        let allowed: unknown;
        try {
          allowed = await options.writes?.(caller, { op: context.op });
        } catch (cause) {
          return refuse(
            context,
            500,
            CODES.internalError,
            "The write policy failed.",
            { cause },
          );
        }
        if (allowed !== true) {
          return refuse(
            context,
            400,
            CODES.invalidInput,
            "Writes are not allowed for this caller.",
            { data: { category: "not-allowed" } },
          );
        }
      }

      dispatched = true;
      const response = await backend.handle(body, caller, {
        signal: request.signal,
      });
      return json(response.status, response.body);
    } catch (cause) {
      // The backend answers its own errors, so this is the server's own failure. After hand-off the outcome is not
      // the server's to call, so `submitted` is left out there.
      emit({
        ...context,
        code: CODES.internalError,
        message: "Internal error.",
        status: 500,
        cause,
      });
      return json(500, {
        error: {
          code: CODES.internalError,
          message: "Internal error.",
          ...(dispatched ? {} : { data: { submitted: false } }),
        },
      });
    }
  }

  return { handle };
}

function json(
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

/** Whether node-sdk's client has a party configured (its `getPartyId()` answers one rather than throwing). */
function hasConfiguredParty(
  ledgerClient: CantonPrivyNodeSdkLedgerClient,
): boolean {
  if (typeof ledgerClient.getPartyId !== "function") return false;
  try {
    const party: unknown = ledgerClient.getPartyId();
    return typeof party === "string" && party.length > 0;
  } catch {
    return false;
  }
}
