/**
 * Reads a ledger port's failure into a bounded, safe category for `error.data`, without its message (which may name
 * contracts or parties). Server only in practice; pure. Not a package entry point.
 */
import type { CantonPrivyCip103ErrorCategory } from "../index.js";
import { isRecord } from "./cip103.js";

export interface LedgerFailureCause {
  readonly category: CantonPrivyCip103ErrorCategory;
  /** Canton's error ID (for example `CONTRACT_NOT_FOUND`), when the participant answered one. */
  readonly cantonErrorId?: string;
  /** The participant's HTTP status, when there was one. */
  readonly status?: number;
}

/** A Canton error ID: upper-case letters, digits and underscores, so it carries nothing personal. */
const CANTON_ERROR_ID_PATTERN = /^[A-Z][A-Z0-9_]{2,79}$/u;

/** gRPC status codes Canton puts in `grpcCodeValue`. */
const GRPC = {
  invalidArgument: 3,
  deadlineExceeded: 4,
  notFound: 5,
  alreadyExists: 6,
  permissionDenied: 7,
  resourceExhausted: 8,
  failedPrecondition: 9,
  aborted: 10,
  outOfRange: 11,
  unavailable: 14,
  unauthenticated: 16,
} as const;

/** Canton error IDs that mean the command was malformed, not refused by the ledger's state. */
const INVALID_COMMAND_IDS: ReadonlySet<string> = new Set([
  "INVALID_ARGUMENT",
  "INVALID_FIELD",
  "MISSING_FIELD",
  "INVALID_DEDUPLICATION_PERIOD_FIELD",
  "COMMAND_PREPROCESSING_FAILED",
  "LEDGER_API_INTERNAL_ERROR_INVALID_ARGUMENT",
]);

/** Canton error IDs that mean this command was already submitted. */
const DUPLICATE_IDS: ReadonlySet<string> = new Set([
  "DUPLICATE_COMMAND",
  "SUBMISSION_ALREADY_IN_FLIGHT",
  "DUPLICATE_COMMAND_FOR_SUBMISSION",
]);

/**
 * The category of a ledger port failure: `@fairmint/canton-node-sdk`'s `ApiError` (`status` and the Canton error body as
 * `context`), its `ValidationError` (`schema`), a timeout or network error, a bare `{ status }`, or anything else
 * (`unknown`).
 */
export function classifyLedgerFailure(error: unknown): LedgerFailureCause {
  const source = isRecord(error) ? error : {};
  const name =
    error instanceof Error
      ? error.name
      : typeof source["name"] === "string"
        ? source["name"]
        : "";
  const status =
    readNumber(source["status"]) ?? readNumber(source["statusCode"]);
  // The participant's error body is a record `context` or `response`, or a bare non-Error object a port throws. An
  // Error's own `code` is node-sdk's (`API_ERROR`, `NETWORK_ERROR`) or this SDK's, never a Canton error ID.
  const body: Record<string, unknown> = isRecord(source["context"])
    ? source["context"]
    : isRecord(source["response"])
      ? source["response"]
      : error instanceof Error
        ? {}
        : source;
  const rawId = typeof body["code"] === "string" ? body["code"] : undefined;
  const cantonErrorId =
    rawId !== undefined && CANTON_ERROR_ID_PATTERN.test(rawId)
      ? rawId
      : undefined;
  const grpc = readNumber(body["grpcCodeValue"]);
  const cause = (
    category: CantonPrivyCip103ErrorCategory,
  ): LedgerFailureCause => ({
    category,
    ...(cantonErrorId !== undefined ? { cantonErrorId } : {}),
    ...(status !== undefined ? { status } : {}),
  });

  if (
    (cantonErrorId !== undefined && DUPLICATE_IDS.has(cantonErrorId)) ||
    grpc === GRPC.alreadyExists ||
    status === 409
  ) {
    return cause("duplicate");
  }
  if (status === 429 || grpc === GRPC.resourceExhausted) {
    return cause("rate-limited");
  }
  if (
    name === "TimeoutError" ||
    name === "AbortError" ||
    status === 408 ||
    status === 504 ||
    grpc === GRPC.deadlineExceeded
  ) {
    return cause("timeout");
  }
  if (name === "ValidationError" || name === "ZodError") {
    return cause("schema");
  }
  if (
    status === 502 ||
    status === 503 ||
    grpc === GRPC.unavailable ||
    name === "NetworkError"
  ) {
    return cause("unavailable");
  }
  if (
    (cantonErrorId !== undefined && INVALID_COMMAND_IDS.has(cantonErrorId)) ||
    grpc === GRPC.invalidArgument
  ) {
    return cause("invalid-command");
  }
  if (
    (status !== undefined && status >= 400 && status < 500 && status !== 425) ||
    grpc === GRPC.notFound ||
    grpc === GRPC.failedPrecondition ||
    grpc === GRPC.permissionDenied ||
    grpc === GRPC.unauthenticated ||
    grpc === GRPC.outOfRange ||
    grpc === GRPC.aborted
  ) {
    return cause("ledger-rejected");
  }
  return cause("unknown");
}

function readNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value)
    ? value
    : undefined;
}
