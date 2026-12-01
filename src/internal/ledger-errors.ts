/**
 * Reads a ledger port's failure into a bounded, safe category for `error.data`, without its message (which may name
 * contracts or parties). Server only in practice; pure. Not a package entry point.
 */
import type { CantonPrivyErrorCategory } from "../core/errors.js";
import { isRecord } from "./cip103.js";

export interface LedgerFailureCause {
  readonly category: CantonPrivyErrorCategory;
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

/**
 * Canton error IDs of an overloaded participant or sequencer: HTTP 409 and ALREADY_EXISTS are used for these too, so
 * they say nothing about a duplicate. Retry later; never "already submitted".
 */
const OVERLOAD_IDS: ReadonlySet<string> = new Set([
  "SEQUENCER_BACKPRESSURE",
  "SEQUENCER_OVERLOADED",
  "PARTICIPANT_BACKPRESSURE",
  "PARTICIPANT_OVERLOADED",
  "APPLICATION_BACKPRESSURE",
]);

/** Canton error IDs that mean this command was already submitted. */
const DUPLICATE_IDS: ReadonlySet<string> = new Set([
  "DUPLICATE_COMMAND",
  "SUBMISSION_ALREADY_IN_FLIGHT",
  "DUPLICATE_COMMAND_FOR_SUBMISSION",
]);

/**
 * The category of a ledger port failure: a `CantonLedgerPortError` (`status`, `cantonError`, `outcomeUnknown`), an error
 * carrying `status` and a Canton error body (as `context` or `response`), a bare Canton error body, a validation error
 * (`schema`), a timeout or network error (by its `name`, on the error or a `cause` a wrapper kept), or anything else
 * (`unknown`).
 */
export function classifyLedgerFailure(error: unknown): LedgerFailureCause {
  // The error and what wrappers kept on `cause` (at most three levels down, each seen once).
  const chain: unknown[] = [];
  for (
    let next: unknown = error;
    chain.length <= MAX_CAUSE_DEPTH && isRecord(next) && !chain.includes(next);
    next = next["cause"]
  ) {
    chain.push(next);
  }
  // A wrapper (a built-in port's `CantonLedgerPortError`) keeps the client's TimeoutError or NetworkError as `cause`.
  const name =
    chain.map(nameOf).find((linkName) => RECOGNISED_NAMES.has(linkName)) ?? "";
  const unknownOutcome = chain.some(
    (link) =>
      (link as Record<string, unknown>)["outcomeUnknown"] === true ||
      nameOf(link) === "UnknownMutationOutcomeError",
  );
  let status: number | undefined;
  let rawId: string | undefined;
  let grpc: number | undefined;
  let indefinite = false;
  for (const link of chain) {
    const record = link as Record<string, unknown>;
    status ??= readNumber(record["status"]) ?? readNumber(record["statusCode"]);
    // The participant's error body is a port error's `cantonError`, a record `context` or `response`, or a bare
    // non-Error object a port throws. An Error's own `code` is a client library's or this SDK's, never a Canton error ID.
    const body: Record<string, unknown> = isRecord(record["cantonError"])
      ? record["cantonError"]
      : isRecord(record["context"])
        ? record["context"]
        : isRecord(record["response"])
          ? record["response"]
          : link instanceof Error
            ? {}
            : record;
    if (rawId === undefined && typeof body["code"] === "string") {
      rawId = body["code"];
    }
    grpc ??= readNumber(body["grpcCodeValue"]);
    // The participant says the command may still have been processed.
    for (const holder of [record, body]) {
      if (
        holder["definiteAnswer"] === false ||
        holder["definite_answer"] === false
      ) {
        indefinite = true;
      }
    }
  }
  const cantonErrorId =
    rawId !== undefined && CANTON_ERROR_ID_PATTERN.test(rawId)
      ? rawId
      : undefined;
  const cause = (category: CantonPrivyErrorCategory): LedgerFailureCause => ({
    category,
    ...(cantonErrorId !== undefined ? { cantonErrorId } : {}),
    ...(status !== undefined ? { status } : {}),
  });

  // A duplicate is what Canton's error ID says it is. HTTP 409 and gRPC ALREADY_EXISTS alone prove nothing: Canton
  // answers 409 for SEQUENCER_BACKPRESSURE too.
  if (cantonErrorId !== undefined && DUPLICATE_IDS.has(cantonErrorId)) {
    return cause("duplicate");
  }
  // A mutation whose outcome the transport could not learn: unknown whatever the nested error looks like (a duplicate
  // above still says the ledger has the command).
  if (unknownOutcome) return cause("unknown");
  if (cantonErrorId !== undefined && OVERLOAD_IDS.has(cantonErrorId)) {
    return cause("unavailable");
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
  // A participant that did not give a definite answer is never a definite refusal: the command may have been processed.
  if (indefinite) return cause("unknown");
  // A conflict (409, ALREADY_EXISTS) that is neither a named duplicate nor an overload: the outcome is not known.
  if (status === 409 || grpc === GRPC.alreadyExists) return cause("unknown");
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

const MAX_CAUSE_DEPTH = 3;

/** Error names the classifier reads, on the error or anywhere in its `cause` chain. */
const RECOGNISED_NAMES: ReadonlySet<string> = new Set([
  "TimeoutError",
  "AbortError",
  "NetworkError",
  "ValidationError",
  "ZodError",
]);

function nameOf(value: unknown): string {
  if (value instanceof Error) return value.name;
  return isRecord(value) && typeof value["name"] === "string"
    ? value["name"]
    : "";
}

function readNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value)
    ? value
    : undefined;
}
