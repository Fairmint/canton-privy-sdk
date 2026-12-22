/** CIP-0103 provider errors: the numeric codes and `CantonProviderError`, which only `provider.request` throws. */

import { readCip103Reason } from "../internal/reason.js";
import {
  CANTON_PRIVY_ERROR_CODES,
  CantonPrivyError,
  type CantonPrivyErrorCategory,
  type CantonPrivyErrorCode,
  type CantonPrivyErrorOutcome,
  type CantonPrivySafeContext,
  isCantonPrivyErrorCategory,
} from "./errors.js";

/** CIP-0103 error codes (EIP-1193 and EIP-1474), as `ProviderRpcError.code`. */
export const CIP103_ERROR_CODES = {
  userRejected: 4001,
  unauthorized: 4100,
  unsupportedMethod: 4200,
  disconnected: 4900,
  chainDisconnected: 4901,
  parseError: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  internalError: -32603,
  invalidInput: -32000,
  resourceNotFound: -32001,
  resourceUnavailable: -32002,
  transactionRejected: -32003,
  methodNotSupported: -32004,
  limitExceeded: -32005,
} as const;

const CODES = CIP103_ERROR_CODES;

const CIP103_CODES: ReadonlySet<number> = new Set(Object.values(CODES));

/** Whether `value` is one of the CIP-0103 error codes. */
export function isCip103ErrorCode(value: unknown): value is number {
  return typeof value === "number" && CIP103_CODES.has(value);
}

/** Codes that say the request was not taken on, so nothing was submitted. */
const NOT_SUBMITTED_CODES: ReadonlySet<number> = new Set([
  CODES.userRejected,
  CODES.unauthorized,
  CODES.unsupportedMethod,
  CODES.disconnected,
  CODES.chainDisconnected,
  CODES.parseError,
  CODES.invalidRequest,
  CODES.methodNotFound,
  CODES.invalidParams,
  CODES.invalidInput,
  CODES.resourceNotFound,
  CODES.methodNotSupported,
  CODES.limitExceeded,
]);

/** What a CIP-0103 failure did to the operation: `data.submitted: false` and the code say, else it is unknown. */
function rpcOutcome(
  code: number,
  data: Readonly<Record<string, unknown>> | undefined,
): CantonPrivyErrorOutcome {
  if (code === CODES.transactionRejected) return "rejected";
  if (code === CODES.resourceUnavailable) return "unknown";
  if (data?.["submitted"] === false || NOT_SUBMITTED_CODES.has(code)) {
    return "not-submitted";
  }
  return "unknown";
}

/**
 * The client-side transport failure in `data.transport`: `timeout` when the call ran out of `timeoutMs`, `network` when
 * it could not be sent or its answer was lost. The transport sets it on its -32603; the provider keeps it when it
 * reports a failure before submission as -32000. A backend reply's `data.transport` is dropped when it is decoded.
 */
function transportFailure(
  code: number,
  data: Readonly<Record<string, unknown>> | undefined,
): "timeout" | "network" | undefined {
  if (code !== CODES.internalError && code !== CODES.invalidInput) {
    return undefined;
  }
  const transport = data?.["transport"];
  return transport === "timeout" || transport === "network"
    ? transport
    : undefined;
}

/** The category the backend named in `data.category`, else a transport failure's, else the code's. */
function rpcCategory(
  code: number,
  data: Readonly<Record<string, unknown>> | undefined,
): CantonPrivyErrorCategory {
  const named = data?.["category"];
  if (isCantonPrivyErrorCategory(named)) return named;
  const transport = transportFailure(code, data);
  if (transport === "timeout") return "timeout";
  if (transport === "network") return "unavailable";
  switch (code) {
    case CODES.userRejected:
      return "user-rejected";
    case CODES.unauthorized:
      return "not-allowed";
    case CODES.disconnected:
    case CODES.chainDisconnected:
      return "aborted";
    case CODES.parseError:
    case CODES.invalidRequest:
    case CODES.methodNotFound:
    case CODES.invalidParams:
    case CODES.invalidInput:
    case CODES.unsupportedMethod:
    case CODES.methodNotSupported:
      return "invalid-input";
    case CODES.limitExceeded:
      return "rate-limited";
    case CODES.transactionRejected:
      return "ledger-rejected";
    default:
      return "unknown";
  }
}

const CANTON_ERROR_ID = /^[A-Z][A-Z0-9_]{2,79}$/u;
const MAX_RETRY_AFTER_MS = 24 * 60 * 60_000;

function readRetryAfterMs(value: unknown): number | undefined {
  return typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_RETRY_AFTER_MS
    ? value
    : undefined;
}

/**
 * A CIP-0103 provider error (`ProviderRpcError`): what a rejected `provider.request` carries. No other SDK function
 * throws it (they throw {@link CantonPrivyError}, with the backend's code as `rpcCode`).
 *
 * - `outcome`: `not-submitted` (nothing reached the ledger), `unknown` (-32002: never resubmit automatically) or
 *   `rejected` (-32003: the ledger refused it).
 * - `category`: the backend's `data.category` when it sent one, else `timeout` or `unavailable` for the browser
 *   transport's own failure (`data.transport` `timeout` or `network`, on its -32603 or the provider's pre-submit
 *   -32000), else the code's.
 * - `cantonErrorId`: the Canton error ID the ledger answered (`data.cantonErrorId`), when there is one.
 * - `reason`: the app's own reason for a refusal, when the backend sent one in `data.reason` (for example the server's
 *   `CantonPrivyPartyRefusedError` with a `reason`): a non-empty single-line string of at most 300 characters, else
 *   left out. It is the app's value (a code or a sentence), shown or mapped by the app; the SDK never writes one.
 * - `retryAfterMs`: how long to wait before retrying (`data.retryAfterMs`, for example on a rate limit).
 * - `cause`: what threw behind the failure in this process (the app's `confirm`, Privy, `getHeaders`), for the app's own
 *   logs. Not enumerable, never sent on the wire and never in a provider event.
 */
export class CantonProviderError extends Error {
  /** The CIP-0103 (or JSON-RPC) numeric code: see {@link CIP103_ERROR_CODES}. */
  readonly code: number;
  /** Whether anything may have been submitted: on `unknown`, look the outcome up and never resubmit automatically. */
  readonly outcome: CantonPrivyErrorOutcome;
  /** What kind of failure it was, across codes. */
  readonly category: CantonPrivyErrorCategory;
  /** The error's CIP-0103 `data`, when it has any. */
  declare readonly data?: Readonly<Record<string, unknown>>;
  /** The Canton error ID the ledger answered, when it named one. */
  declare readonly cantonErrorId?: string;
  /** The app's own reason for a refusal, when its backend sent one (bounded, safe to show). */
  declare readonly reason?: string;
  /** How long to wait before retrying, in milliseconds, when the refusing service said. */
  declare readonly retryAfterMs?: number;
  /** What threw, when something did. Not enumerable and never sent: for local logs only. */
  declare readonly cause?: unknown;

  constructor(
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
    options: {
      readonly cause?: unknown;
      /** Says the outcome is unknown where the code and `data` alone read as not submitted. */
      readonly outcome?: "unknown";
    } = {},
  ) {
    super(message);
    this.name = "CantonProviderError";
    this.code = code;
    this.outcome = options.outcome ?? rpcOutcome(code, data);
    this.category = rpcCategory(code, data);
    if (options.cause !== undefined) {
      Object.defineProperty(this, "cause", {
        configurable: true,
        enumerable: false,
        value: options.cause,
      });
    }
    if (data === undefined) return;
    const frozen = Object.freeze({ ...data });
    const cantonErrorId = frozen["cantonErrorId"];
    const optional = {
      data: frozen,
      cantonErrorId:
        typeof cantonErrorId === "string" && CANTON_ERROR_ID.test(cantonErrorId)
          ? cantonErrorId
          : undefined,
      reason: readCip103Reason(frozen["reason"]),
      retryAfterMs: readRetryAfterMs(frozen["retryAfterMs"]),
    };
    for (const [key, value] of Object.entries(optional)) {
      if (value === undefined) continue;
      Object.defineProperty(this, key, {
        configurable: true,
        enumerable: true,
        value,
      });
    }
  }
}

/**
 * Whether `error` is the user declining a signature, a normal outcome rather than a failure: a
 * {@link CantonProviderError} (or any error object) with code 4001 (the provider's decline: the app's `appConfirm`
 * resolving false, or the user cancelling Privy's MFA step), or a {@link CantonPrivyError} `USER_REJECTED`. Any other
 * code, a string code `"4001"`, or a message that only reads like a decline is false; so is a server wallet's policy
 * denial (`MANAGED_POLICY_DENIED`, -32000 from a provider), which is not the user.
 */
export function isCantonPrivyUserRejection(error: unknown): boolean {
  if (error instanceof CantonPrivyError) return error.code === "USER_REJECTED";
  if (typeof error !== "object" || error === null) return false;
  return Reflect.get(error, "code") === CODES.userRejected;
}

/** The SDK code a wrapped backend failure gets. */
function codeForRpc(error: CantonProviderError): CantonPrivyErrorCode {
  if (error.code === CODES.userRejected) return "USER_REJECTED";
  if (error.code === CODES.resourceUnavailable) return "LEDGER_OUTCOME_UNKNOWN";
  if (error.code === CODES.transactionRejected) return "LEDGER_REJECTED";
  if (error.code === CODES.disconnected) {
    // The dapp-sdk adapter's failure to connect names the SDK code behind it.
    const named = error.data?.["backendCode"];
    return (
      CANTON_PRIVY_ERROR_CODES.find((code) => code === named) ??
      "SIGNING_ABORTED"
    );
  }
  if (transportFailure(error.code, error.data) !== undefined) {
    return "TRANSPORT_FAILED";
  }
  const backendCode = error.data?.["backendCode"];
  if (backendCode === "MANAGED_POLICY_DENIED") return "MANAGED_POLICY_DENIED";
  const signingCode = signingFailureCode(error);
  if (signingCode !== undefined) return signingCode;
  switch (error.category) {
    case "not-allowed":
      return "POLICY_DENIED";
    case "rate-limited":
      return "RATE_LIMITED";
    case "integrity":
      return "HASH_MISMATCH";
    default:
      return error.code === CODES.invalidParams
        ? "INVALID_SIGNING_REQUEST"
        : "BACKEND_REFUSED";
  }
}

/** The wire `data` fields a wrapped error keeps in `safeContext`: primitives only, bounded. */
function safeData(
  data: Readonly<Record<string, unknown>> | undefined,
): CantonPrivySafeContext {
  const context: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(data ?? {})) {
    if (
      typeof value === "boolean" ||
      (typeof value === "number" && Number.isFinite(value)) ||
      (typeof value === "string" && value.length <= 300)
    ) {
      context[key] = value;
    }
  }
  return context;
}

/**
 * The named failures of approving and signing, before anything reached the backend, which carry their own `retryable`
 * in `data` (see the provider's `signingError`).
 */
const PRIVY_BACKEND_CODES: readonly CantonPrivyErrorCode[] = [
  "PRIVY_MFA_REQUIRED",
  "PRIVY_MFA_FAILED",
  "PRIVY_POLICY_DENIED",
  "PRIVY_RATE_LIMITED",
  "PRIVY_SIGNING_FAILED",
  "PRIVY_SIGNATURE_INVALID",
  "SIGNING_REQUEST_EXPIRED",
  "SIGNING_TIMEOUT",
];

/** Failures of the service behind a server wallet's signature. A backend sends the first one too, without `retryable`. */
const SIGNING_SERVICE_CODES: readonly CantonPrivyErrorCode[] = [
  "PRIVY_UNAVAILABLE",
  "PRIVY_INVALID_RESPONSE",
  "AUTHORIZATION_KEY_UNAVAILABLE",
];

/** The named signing failure `error` carries, when it is one. */
function signingFailureCode(
  error: CantonProviderError,
): CantonPrivyErrorCode | undefined {
  const named = error.data?.["backendCode"];
  return (
    PRIVY_BACKEND_CODES.find((code) => code === named) ??
    (typeof error.data?.["retryable"] === "boolean"
      ? SIGNING_SERVICE_CODES.find((code) => code === named)
      : undefined)
  );
}

/**
 * Whether a wrapped backend failure may be retried: a signing failure says so itself (`data.retryable`, true only
 * when exactly true), and so does a failure to connect (4900); a transport failure only when nothing was submitted (a read, or a call never sent), since a sent
 * write's outcome is unknown; anything else is retryable when its category is a rate limit, a timeout or an outage.
 * -32002 never is, whatever its `data` says: the ledger may have executed the operation.
 */
function rpcRetryable(error: CantonProviderError): boolean {
  if (error.code === CODES.resourceUnavailable) return false;
  if (transportFailure(error.code, error.data) !== undefined) {
    return error.outcome === "not-submitted";
  }
  if (
    error.code === CODES.disconnected ||
    signingFailureCode(error) !== undefined
  ) {
    return (
      error.data?.["retryable"] === true || error.category === "rate-limited"
    );
  }
  return (
    error.category === "rate-limited" ||
    error.category === "timeout" ||
    error.category === "unavailable"
  );
}

/**
 * A backend (CIP-0103) failure as the {@link CantonPrivyError} every SDK function but `provider.request` throws: its
 * code is the SDK's reading of the failure, `rpcCode` the backend's code, `outcome`, `category`, `cantonErrorId`,
 * `reason` and `retryAfterMs` the backend's, and `safeContext` the primitive fields of its `data` (`submitted`,
 * `partyId`, `superseded`, ...). Anything else passes through unchanged.
 */
export function toCantonPrivyError(error: unknown): unknown {
  if (!(error instanceof CantonProviderError)) return error;
  return new CantonPrivyError(codeForRpc(error), "backend", error.message, {
    rpcCode: error.code,
    outcome: error.outcome,
    category: error.category,
    safeContext: safeData(error.data),
    ...(error.cantonErrorId !== undefined
      ? { cantonErrorId: error.cantonErrorId }
      : {}),
    ...(error.reason !== undefined ? { reason: error.reason } : {}),
    ...(error.retryAfterMs !== undefined
      ? { retryAfterMs: error.retryAfterMs }
      : {}),
    retryable: rpcRetryable(error),
    cause: error,
  });
}

/** Runs `operation`, rethrowing a backend failure as a {@link CantonPrivyError} ({@link toCantonPrivyError}). */
export async function withCantonPrivyErrors<T>(
  operation: () => Promise<T>,
): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    throw toCantonPrivyError(error);
  }
}
