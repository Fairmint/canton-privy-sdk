/**
 * Reads a ledger port's failure into a bounded, safe category for `error.data`, without its message (which may name
 * contracts or parties). Server only in practice; pure. Not a package entry point.
 *
 * The decision is {@link classifyCantonLedgerPortError}, which reads a `CantonLedgerPortError` and nothing else: the
 * one function a shared classifier (canton-protocol's) replaces, by changing its import here.
 * {@link classifyLedgerFailure} is what the backend calls with whatever a port threw: it maps the failure into a port
 * error first (the transport's own mapping), then asks that function.
 */
import type { CantonPrivyErrorCategory } from "../core/errors.js";
import {
  type CantonLedgerPortError,
  isCantonLedgerPortError,
  toCantonLedgerPortError,
} from "../server/ledger/transport.js";

export interface LedgerFailureCause {
  readonly category: CantonPrivyErrorCategory;
  /** Canton's error ID (for example `CONTRACT_NOT_FOUND`), when the participant answered one. */
  readonly cantonErrorId?: string;
  /** The participant's HTTP status, when there was one. */
  readonly status?: number;
}

/** A Canton error ID: upper-case letters, digits and underscores, so it carries nothing personal. */
const CANTON_ERROR_ID_PATTERN = /^[A-Z][A-Z0-9_]{2,79}$/u;

/**
 * Canton's `ErrorCategory` ids (`JsCantonError.errorCategory`, `com.digitalasset.base.error.ErrorCategory.asInt`): what
 * kind of failure it is, whatever the error's ID or the HTTP status the JSON API mapped it to.
 */
export const CANTON_ERROR_CATEGORY = {
  /** UNAVAILABLE: retryable; the participant or a service it needs is down. */
  transientServerFailure: 1,
  /** ABORTED: retryable; contention or backpressure (`SEQUENCER_BACKPRESSURE`), and final verdicts ({@link FINAL_VERDICT_IDS}). */
  contentionOnSharedResources: 2,
  /** DEADLINE_EXCEEDED: the request's state is unknown; it may have been processed. */
  deadlineExceededRequestStateUnknown: 3,
  /** INTERNAL: a bug or an unexpected state on the participant. */
  systemInternalAssumptionViolated: 4,
  /** UNKNOWN: a security alert; details are redacted. */
  maliciousOrFaultyBehaviour: 5,
  /** UNAUTHENTICATED. */
  authInterceptorInvalidAuthenticationCredentials: 6,
  /** PERMISSION_DENIED. */
  insufficientPermission: 7,
  /** INVALID_ARGUMENT: the request is malformed, whatever the ledger's state. */
  invalidIndependentOfSystemState: 8,
  /** FAILED_PRECONDITION: refused by the ledger's current state (a Daml error, an unvetted package). */
  invalidGivenCurrentSystemStateOther: 9,
  /** ALREADY_EXISTS: a duplicate command, an existing party. */
  invalidGivenCurrentSystemStateResourceExists: 10,
  /** NOT_FOUND: a contract, party or package that is not there. */
  invalidGivenCurrentSystemStateResourceMissing: 11,
  /** OUT_OF_RANGE: an offset beyond the ledger end. */
  invalidGivenCurrentSystemStateSeekAfterEnd: 12,
  /** A warning about a background process; not a request's failure. */
  backgroundProcessDegradationWarning: 13,
  /** UNIMPLEMENTED: the participant does not support the operation. */
  internalUnsupportedOperation: 14,
} as const;

const CATEGORY = CANTON_ERROR_CATEGORY;

/** gRPC status codes Canton puts in `grpcCodeValue`, read only when the error has no (known) `errorCategory`. */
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
  unimplemented: 12,
  unavailable: 14,
  unauthenticated: 16,
} as const;

/**
 * Canton error IDs that mean this command was already submitted: the participant deduplicated it. Read from the ID,
 * since `ALREADY_EXISTS` (category 10, HTTP 409) is also an existing party or an overload.
 */
const DUPLICATE_IDS: ReadonlySet<string> = new Set([
  "DUPLICATE_COMMAND",
  "SUBMISSION_ALREADY_IN_FLIGHT",
  "DUPLICATE_COMMAND_FOR_SUBMISSION",
]);

/**
 * Canton error IDs of a submission's final verdict: nothing executed, and nothing will. The request was sequenced and
 * refused by every participant alike (its contracts were locked or archived, a time bound passed, or no verdict came by
 * the decision time), or it can no longer be sequenced. Read from the ID, since Canton marks most of them
 * `definiteAnswer: false` and files them with backpressure (category 2). A named list, not the `LOCAL_VERDICT_` prefix:
 * a participant answers its verdicts on malformed requests for itself, while the others may have committed.
 */
export const FINAL_VERDICT_IDS: ReadonlySet<string> = new Set([
  "LOCAL_VERDICT_LOCKED_CONTRACTS",
  "LOCAL_VERDICT_INACTIVE_CONTRACTS",
  "LOCAL_VERDICT_LEDGER_TIME_OUT_OF_BOUND",
  "LOCAL_VERDICT_PREPARATION_TIME_OUT_OF_BOUND",
  "LOCAL_VERDICT_MAX_RECORD_TIME_EXCEEDED",
  "LOCAL_VERDICT_TIMEOUT",
  "MEDIATOR_SAYS_TX_TIMED_OUT",
  "NOT_SEQUENCED_TIMEOUT",
]);

/** Without an `errorCategory`: IDs of an overloaded participant or sequencer (HTTP 409 and ALREADY_EXISTS too). */
const OVERLOAD_IDS: ReadonlySet<string> = new Set([
  "SEQUENCER_BACKPRESSURE",
  "SEQUENCER_OVERLOADED",
  "PARTICIPANT_BACKPRESSURE",
  "PARTICIPANT_OVERLOADED",
  "APPLICATION_BACKPRESSURE",
]);

/** Without an `errorCategory`: IDs that mean the command was malformed, not refused by the ledger's state. */
const INVALID_COMMAND_IDS: ReadonlySet<string> = new Set([
  "INVALID_ARGUMENT",
  "INVALID_FIELD",
  "MISSING_FIELD",
  "INVALID_DEDUPLICATION_PERIOD_FIELD",
  "COMMAND_PREPROCESSING_FAILED",
  "LEDGER_API_INTERNAL_ERROR_INVALID_ARGUMENT",
]);

/**
 * The answer to an unpaged list with more entries than the participant's `http-list-max-elements-limit` (HTTP 413).
 * Canton files it with contention (category 2, retryable), but the same read fails again until the list is shorter.
 */
export const LIST_LIMIT_ID = "JSON_API_MAXIMUM_LIST_ELEMENTS_NUMBER_REACHED";

/** The category of each `errorCategory` the classifier knows; another id falls back to `grpcCodeValue` and status. */
const BY_ERROR_CATEGORY: ReadonlyMap<number, CantonPrivyErrorCategory> =
  new Map<number, CantonPrivyErrorCategory>([
    [CATEGORY.transientServerFailure, "unavailable"],
    [CATEGORY.contentionOnSharedResources, "unavailable"],
    [CATEGORY.deadlineExceededRequestStateUnknown, "timeout"],
    [CATEGORY.systemInternalAssumptionViolated, "unknown"],
    [CATEGORY.maliciousOrFaultyBehaviour, "unknown"],
    [
      CATEGORY.authInterceptorInvalidAuthenticationCredentials,
      "ledger-rejected",
    ],
    [CATEGORY.insufficientPermission, "ledger-rejected"],
    [CATEGORY.invalidIndependentOfSystemState, "invalid-command"],
    [CATEGORY.invalidGivenCurrentSystemStateOther, "ledger-rejected"],
    // Not a named duplicate (read first): an existing party or resource, or an overload; not known to be a refusal.
    [CATEGORY.invalidGivenCurrentSystemStateResourceExists, "unknown"],
    [CATEGORY.invalidGivenCurrentSystemStateResourceMissing, "ledger-rejected"],
    [CATEGORY.invalidGivenCurrentSystemStateSeekAfterEnd, "ledger-rejected"],
    [CATEGORY.backgroundProcessDegradationWarning, "unknown"],
    [CATEGORY.internalUnsupportedOperation, "ledger-rejected"],
  ]);

/**
 * The category of a {@link CantonLedgerPortError}, read from its fields alone, in this order:
 *
 * 1. A duplicate (`DUPLICATE_COMMAND`, `SUBMISSION_ALREADY_IN_FLIGHT`, `DUPLICATE_COMMAND_FOR_SUBMISSION`): the
 *    participant already has this command. The caller looks the outcome up; it never resubmits.
 * 2. `outcomeUnknown`: the command may have run, so `unknown`, never a refusal.
 * 3. A final verdict ({@link FINAL_VERDICT_IDS}): `ledger-rejected`, whatever `definiteAnswer` says.
 * 4. Canton's `definiteAnswer: false`: `unknown`, as in 2.
 * 5. A list over the participant's limit ({@link LIST_LIMIT_ID}): `ledger-rejected`, since a retry cannot help.
 * 6. A rate limit: HTTP 429 or gRPC RESOURCE_EXHAUSTED.
 * 7. Canton's numeric `errorCategory` ({@link CANTON_ERROR_CATEGORY}), when it is one the classifier knows.
 * 8. Without one: the error ID (overload, malformed command), then `grpcCodeValue`, then the HTTP status.
 *
 * A port error with neither a status nor a Canton error (nothing answered: a network failure or timeout on a read, a
 * token that could not be obtained) is `unknown`. Pure; no I/O.
 */
export function classifyCantonLedgerPortError(
  error: CantonLedgerPortError,
): LedgerFailureCause {
  const { status, cantonError, outcomeUnknown } = error;
  const rawId = cantonError?.code;
  const cantonErrorId =
    rawId !== undefined && CANTON_ERROR_ID_PATTERN.test(rawId)
      ? rawId
      : undefined;
  const grpc = cantonError?.grpcCodeValue;
  const cause = (category: CantonPrivyErrorCategory): LedgerFailureCause => ({
    category,
    ...(cantonErrorId !== undefined ? { cantonErrorId } : {}),
    ...(status !== undefined ? { status } : {}),
  });

  if (cantonErrorId !== undefined && DUPLICATE_IDS.has(cantonErrorId)) {
    return cause("duplicate");
  }
  if (outcomeUnknown === true) return cause("unknown");
  if (cantonErrorId !== undefined && FINAL_VERDICT_IDS.has(cantonErrorId)) {
    return cause("ledger-rejected");
  }
  if (cantonError?.definiteAnswer === false) return cause("unknown");
  if (cantonErrorId === LIST_LIMIT_ID) return cause("ledger-rejected");
  if (status === 429 || grpc === GRPC.resourceExhausted) {
    return cause("rate-limited");
  }
  const byCategory =
    cantonError?.errorCategory !== undefined
      ? BY_ERROR_CATEGORY.get(cantonError.errorCategory)
      : undefined;
  if (byCategory !== undefined) return cause(byCategory);

  // No known category: an older participant, or an adapter that kept only the ID, gRPC code or status.
  if (cantonErrorId !== undefined && OVERLOAD_IDS.has(cantonErrorId)) {
    return cause("unavailable");
  }
  if (status === 408 || status === 504 || grpc === GRPC.deadlineExceeded) {
    return cause("timeout");
  }
  if (status === 502 || status === 503 || grpc === GRPC.unavailable) {
    return cause("unavailable");
  }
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
    grpc === GRPC.aborted ||
    grpc === GRPC.unimplemented
  ) {
    return cause("ledger-rejected");
  }
  return cause("unknown");
}

/**
 * The category of anything a ledger port threw: mapped into a `CantonLedgerPortError` as the built-in ports map a
 * transport's failure (its `status`, Canton error body and `outcomeUnknown`, on the error or its `cause` chain), then
 * {@link classifyCantonLedgerPortError}. This SDK's own errors and anything that maps to no field are `unknown`.
 */
export function classifyLedgerFailure(error: unknown): LedgerFailureCause {
  const portError = toCantonLedgerPortError(error, "read");
  return isCantonLedgerPortError(portError)
    ? classifyCantonLedgerPortError(portError)
    : { category: "unknown" };
}
