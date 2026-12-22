/** The backend's error answers: HTTP status, refusals, and the ledger's and verification's failures. */

import { CantonPrivyError } from "../../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
  isCip103ErrorCode,
} from "../../core/rpc-errors.js";
import type { CantonPrivySignedPartyTopology } from "../../core/policy-types.js";
import { boundedText, isRecord } from "../../internal/cip103.js";
import { classifyLedgerFailure } from "../../internal/ledger-errors.js";
import { readCip103Reason } from "../../internal/reason.js";
import { LedgerNotSentError } from "../ledger/transport.js";
import type { BackendContext } from "./context.js";

/** The HTTP status for a CIP-0103 error code. */
export function cantonPrivyRpcHttpStatus(code: number): number {
  switch (code) {
    case CODES.parseError:
    case CODES.invalidRequest:
    case CODES.invalidParams:
    case CODES.invalidInput:
      return 400;
    case CODES.methodNotFound:
      return 404;
    case CODES.unauthorized:
      return 401;
    case CODES.limitExceeded:
      return 429;
    default:
      return 500;
  }
}

/** How the server answers a hook that could not ask Privy: 503, a code and `data` without `submitted`. */
interface PrivyOutage {
  readonly code: number;
  readonly message: string;
  readonly data: Readonly<Record<string, unknown>>;
}

/**
 * The outage behind what `authenticate` or a policy hook threw: a `CantonPrivyError` with code `PRIVY_UNAVAILABLE` or
 * `PRIVY_RATE_LIMITED`. It says nothing about the caller, so it is never a refusal of them (a 401 would sign the user
 * out during a Privy outage). Undefined for anything else.
 */
export function privyOutageOf(cause: unknown): PrivyOutage | undefined {
  if (!(cause instanceof CantonPrivyError)) return undefined;
  const { retryAfterMs } = cause;
  const delay = retryAfterMs !== undefined ? { retryAfterMs } : {};
  if (cause.code === "PRIVY_UNAVAILABLE") {
    return {
      code: CODES.internalError,
      message: "Privy is unavailable; try again.",
      data: {
        category: "unavailable",
        backendCode: "PRIVY_UNAVAILABLE",
        ...delay,
      },
    };
  }
  if (cause.code === "PRIVY_RATE_LIMITED") {
    return {
      code: CODES.limitExceeded,
      message: "Privy rate-limited the request; try again later.",
      data: {
        category: "rate-limited",
        backendCode: "PRIVY_RATE_LIMITED",
        ...delay,
      },
    };
  }
  return undefined;
}

/** The errors that answer a Privy outage, whose HTTP status (503) their code alone does not say. */
const outageFailures = new WeakSet<CantonProviderError>();

/**
 * The answer when a policy hook threw because Privy could not be asked, or undefined for any other throw. `message`
 * replaces "try again" where the same request cannot be sent again.
 */
export function privyOutageFailure<TAuth>(
  ctx: BackendContext<TAuth>,
  cause: unknown,
  message?: string,
): CantonProviderError | undefined {
  const outage = privyOutageOf(cause);
  if (outage === undefined) return undefined;
  const failure = ctx.fail(
    outage.code,
    message ?? outage.message,
    { ...outage.data, submitted: false },
    cause,
  );
  outageFailures.add(failure);
  return failure;
}

/** Whether `failure` answers a Privy outage ({@link privyOutageFailure}). */
export function isPrivyOutageFailure(failure: CantonProviderError): boolean {
  return outageFailures.has(failure);
}

/** The HTTP status `failure` is answered with. */
export function failureHttpStatus(failure: CantonProviderError): number {
  return isPrivyOutageFailure(failure)
    ? 503
    : cantonPrivyRpcHttpStatus(failure.code);
}

/**
 * Thrown by `policy.party.allow`, or by `policy.party.allocate` before it calls `allocate()`, to refuse
 * the party: the answer is -32000 "Party not allowed." with `submitted: false` and `data.category: "not-allowed"`.
 * Thrown after `allocate()` was called, it is "outcome unknown" like any other failure.
 *
 * `message` stays on the server (it reaches `onError` as the cause). `reason`, when given, is sent to the browser as
 * `error.data.reason`, where the client's `CantonProviderError` surfaces it as `reason`: the app's own code or
 * sentence saying why (for example why the user's stored party cannot be replaced). It must be safe to show the
 * caller: never a secret, another user's data or an internal error. A reason that is empty, multi-line or longer than
 * `MAX_REASON_LENGTH` (300) characters is left out.
 */
export class CantonPrivyPartyRefusedError extends Error {
  /** The reason sent to the caller, or undefined when it was missing or not safe to send. */
  readonly reason: string | undefined;

  constructor(
    message = "Party not allowed.",
    options: { readonly reason?: string } = {},
  ) {
    super(message);
    this.name = "CantonPrivyPartyRefusedError";
    this.reason = readCip103Reason(options.reason);
  }
}

/**
 * What `allocate()` rejects with in `policy.party.allocate` once the party was handed to the ledger and the ledger's
 * answer is not known: this participant may have accepted it. `cause` is the ledger's failure. Let it reach the server
 * (rethrow it), which answers "outcome unknown".
 */
export class CantonPrivyPartyOutcomeUnknownError extends Error {
  /** As in a `pending` result: with `partyHosting`, send it to the other operators, who may be waited for. */
  readonly signedTopology: CantonPrivySignedPartyTopology;

  constructor(signedTopology: CantonPrivySignedPartyTopology, cause: unknown) {
    super("The party allocation outcome is unknown.", { cause });
    this.name = "CantonPrivyPartyOutcomeUnknownError";
    this.signedTopology = signedTopology;
  }
}

/** The -32000 data of a party refusal: its category, and the app's reason when it gave a valid one. */
export function partyRefusalData(
  error: CantonPrivyPartyRefusedError,
): Readonly<Record<string, unknown>> {
  return {
    category: "not-allowed",
    ...(error.reason !== undefined ? { reason: error.reason } : {}),
  };
}

/**
 * A failure that submitted nothing: any failure of `prepare`, `prepareParty` or `findParty`, and an `execute` or
 * `allocateParty` failure found before the ledger was handed the operation. Marked `submitted: false`, so every client,
 * not only this SDK's provider, reads it as not submitted. -32002 stays as it is: it means an earlier request may
 * have submitted the operation (a replayed operation, or one whose token expired).
 */
export function notSubmitted<TAuth>(
  ctx: BackendContext<TAuth>,
  error: unknown,
): CantonProviderError {
  const { causes, fail } = ctx;
  const failure =
    error instanceof CantonProviderError
      ? error
      : fail(CODES.internalError, "Internal error.", undefined, error);
  // An outage answer already says so, and keeps its HTTP status.
  if (
    failure.code === CODES.resourceUnavailable ||
    isPrivyOutageFailure(failure)
  ) {
    return failure;
  }
  return fail(
    failure.code,
    failure.message,
    { ...failure.data, submitted: false },
    causes.get(failure),
  );
}

export function outcomeUnknown<TAuth>(
  ctx: BackendContext<TAuth>,
  commandId: string | undefined,
  message = "The transaction outcome is unknown; do not automatically resubmit.",
  data?: Readonly<Record<string, unknown>>,
  cause?: unknown,
): CantonProviderError {
  const { fail } = ctx;
  const fields = {
    ...(commandId === undefined ? {} : { commandId }),
    ...data,
  };
  return fail(
    CODES.resourceUnavailable,
    message,
    Object.keys(fields).length > 0 ? fields : undefined,
    cause,
  );
}

/**
 * An execute the ledger port failed. `{ code: -32003 }` is a rejection. Otherwise the error is classified: a definite
 * refusal (an invalid command, a contract not found, a Daml error, a final verdict on the sequenced transaction) is
 * -32003 too; a duplicate (`DUPLICATE_COMMAND`: a
 * replay, or a retry of an operation that already ran, whose success the built-in port did not find in the
 * completions) and anything else is -32002, since the operation may have executed. The built-in port's
 * {@link LedgerNotSentError} is -32603 with `submitted: false`, but only with a replay store that declares
 * `shared: true`: with any other, another instance or an earlier process may have executed the operation.
 */
export function executeFailure<TAuth>(
  ctx: BackendContext<TAuth>,
  error: unknown,
  commandId: string,
): CantonProviderError {
  const { fail } = ctx;
  if (error instanceof LedgerNotSentError) {
    const notSent = { commandId, category: "unavailable" };
    // The claim is spent, so the same submission can only answer -32002 from now on.
    return ctx.replayStore.shared === true
      ? fail(
          CODES.internalError,
          "The ledger could not be called; nothing was submitted. Prepare the operation again.",
          { ...notSent, submitted: false },
          error,
        )
      : outcomeUnknown(ctx, undefined, undefined, notSent, error);
  }
  const cause = classifyLedgerFailure(error);
  const data = { commandId, ...causeData(cause) };
  if (isRecord(error) && error["code"] === CODES.transactionRejected) {
    return fail(
      CODES.transactionRejected,
      boundedText(error["message"]) ?? "The ledger rejected the transaction.",
      { ...data, category: "ledger-rejected" },
      error,
    );
  }
  if (
    cause.category === "ledger-rejected" ||
    cause.category === "invalid-command"
  ) {
    return fail(
      CODES.transactionRejected,
      cause.cantonErrorId !== undefined
        ? `The ledger rejected the transaction (${cause.cantonErrorId}).`
        : "The ledger rejected the transaction.",
      data,
      error,
    );
  }
  if (cause.category === "duplicate") {
    return outcomeUnknown(
      ctx,
      undefined,
      "The ledger already has this operation; it was submitted before. Do not resubmit.",
      data,
      error,
    );
  }
  return outcomeUnknown(ctx, undefined, undefined, data, error);
}

/**
 * Whether an `execute` answer is the one {@link executeFailure} gives for a {@link LedgerNotSentError}: nothing was
 * submitted and the claim is spent, so the operation is over. No other refusal of an execute is `unavailable` without a
 * `backendCode` (a Privy outage names itself, and leaves the operation unclaimed).
 */
export function isNotSentAnswer(error: CantonProviderError): boolean {
  return (
    error.code === CODES.internalError &&
    error.data?.["submitted"] === false &&
    error.data["category"] === "unavailable" &&
    error.data["backendCode"] === undefined
  );
}

export function causeData(cause: ReturnType<typeof classifyLedgerFailure>) {
  return {
    category: cause.category,
    ...(cause.cantonErrorId !== undefined
      ? { cantonErrorId: cause.cantonErrorId }
      : {}),
    ...(cause.status !== undefined ? { status: cause.status } : {}),
  };
}

/**
 * A submission that failed its checks or its claim. `error` is always kept as the cause, for `onError`: the answer alone
 * does not tell a replayed operation from a replay store that is down (whose own error is the cause's cause). The
 * issuer's errors name operation IDs, never a token, a signature or the secret.
 */
export function verificationFailure<TAuth>(
  ctx: BackendContext<TAuth>,
  error: unknown,
): CantonProviderError {
  const { fail, unauthorized } = ctx;
  const unverified = () =>
    fail(
      CODES.internalError,
      "The submission could not be verified.",
      undefined,
      error,
    );
  if (!(error instanceof CantonPrivyError)) return unverified();
  switch (error.code) {
    // Already claimed, or the replay store could not answer the claim: it may have executed earlier.
    case "STATE_CONFLICT":
      return outcomeUnknown(
        ctx,
        undefined,
        "This operation may already have been submitted; its outcome is unknown.",
        undefined,
        error,
      );
    // Expiry is checked before the replay store, so an expired token cannot show that the operation was never
    // executed: a retry of an executed operation looks the same. Outcome unknown, never "not submitted".
    case "SIGNING_REQUEST_EXPIRED":
      return outcomeUnknown(
        ctx,
        undefined,
        "The prepared operation expired and may already have been submitted; its outcome is unknown.",
        undefined,
        error,
      );
    case "PRIVY_SIGNATURE_INVALID":
      return fail(
        CODES.invalidParams,
        "The signature does not cover the prepared operation.",
        undefined,
        error,
      );
    case "INVALID_SIGNING_REQUEST":
    case "TRANSPORT_INVALID_RESPONSE":
      return unauthorized(
        "The binding token is not valid for this account.",
        error,
      );
    case "SIGNER_PARTY_MISMATCH":
      return unauthorized(
        "The prepared operation belongs to another account.",
        error,
      );
    default:
      return unverified();
  }
}

/**
 * A prepare or read the ledger port failed: `{ code }` with a CIP-0103 code is kept; otherwise the error is
 * classified, and the response says why in `data` (never the port's message, which may name contracts or parties).
 * For a prepare, an invalid command is -32602 and a ledger refusal -32003 (nothing was submitted); a rate limit is
 * -32005; anything else -32603. `signal` is the caller's request, when the port was given it: a failure after it aborted
 * is category `aborted`.
 */
export function ledgerFailure<TAuth>(
  ctx: BackendContext<TAuth>,
  error: unknown,
  message: string,
  extra?: Readonly<Record<string, unknown>>,
  read = false,
  signal?: AbortSignal,
): CantonProviderError {
  const { fail } = ctx;
  const classified = classifyLedgerFailure(error);
  // The caller went away: a failure that says nothing else is that, not the ledger's.
  const cause =
    signal?.aborted === true && classified.category === "unknown"
      ? { ...classified, category: "aborted" as const }
      : classified;
  const data = { ...causeData(cause), ...extra };
  if (isRecord(error) && isCip103ErrorCode(error["code"])) {
    return fail(
      error["code"],
      boundedText(error["message"]) ?? message,
      data,
      error,
    );
  }
  switch (cause.category) {
    case "rate-limited":
      return fail(
        CODES.limitExceeded,
        "The ledger rate-limited the request.",
        data,
        error,
      );
    case "invalid-command":
      return read
        ? fail(CODES.internalError, message, data, error)
        : fail(
            CODES.invalidParams,
            `${message} The ledger found the command invalid.`,
            data,
            error,
          );
    case "ledger-rejected":
      return read
        ? fail(CODES.internalError, message, data, error)
        : fail(
            CODES.transactionRejected,
            cause.cantonErrorId !== undefined
              ? `${message} The ledger refused it (${cause.cantonErrorId}).`
              : `${message} The ledger refused it.`,
            data,
            error,
          );
    case "timeout":
      return fail(
        CODES.internalError,
        `${message} The ledger did not answer in time.`,
        data,
        error,
      );
    case "unavailable":
      return fail(
        CODES.internalError,
        `${message} The ledger is unavailable.`,
        data,
        error,
      );
    case "schema":
      return fail(
        CODES.internalError,
        `${message} The ledger client refused the request or its answer.`,
        data,
        error,
      );
    default:
      return fail(CODES.internalError, message, data, error);
  }
}
