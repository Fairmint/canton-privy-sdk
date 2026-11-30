/** The backend's error answers: HTTP status, refusals, and the ledger's and verification's failures. */

import { CantonPrivyError } from "../../core/errors.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  isCantonPrivyCip103ErrorCode,
} from "../../core/rpc-errors.js";
import { boundedText, isRecord } from "../../internal/cip103.js";
import { classifyLedgerFailure } from "../../internal/ledger-errors.js";
import { readCip103Reason } from "../../internal/reason.js";
import type { BackendContext } from "./context.js";

/** The HTTP status for a CIP-0103 error code. */
export function cantonPrivyCip103HttpStatus(code: number): number {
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

/**
 * Thrown by the onboarding's `authorizeParty` hook, or by its `allocate` hook before it calls `allocate()`, to refuse
 * the party: the answer is -32000 "Party not allowed." with `submitted: false` and `data.category: "not-allowed"`.
 * Thrown after `allocate()` was called, it is "outcome unknown" like any other failure.
 *
 * `message` stays on the server (it reaches `onError` as the cause). `reason`, when given, is sent to the browser as
 * `error.data.reason`, where the client's `CantonPrivyCip103Error` surfaces it as `reason`: the app's own code or
 * sentence saying why (for example why the user's stored party cannot be replaced). It must be safe to show the
 * caller: never a secret, another user's data or an internal error. A reason that is empty, multi-line or longer than
 * `CANTON_PRIVY_CIP103_MAX_REASON_LENGTH` (300) characters is left out.
 */
export class CantonPrivyPartyRefusedError extends Error {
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
): CantonPrivyCip103Error {
  const { causes, fail } = ctx;
  const failure =
    error instanceof CantonPrivyCip103Error
      ? error
      : fail(CODES.internalError, "Internal error.", undefined, error);
  if (failure.code === CODES.resourceUnavailable) return failure;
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
): CantonPrivyCip103Error {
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
 * refusal (the participant answered 4xx: an invalid command, a contract not found, a Daml error) is -32003 too; a
 * duplicate (`DUPLICATE_COMMAND`: a replay, or a retry of an operation that already ran) and anything else is -32002,
 * since the operation may have executed.
 */
export function executeFailure<TAuth>(
  ctx: BackendContext<TAuth>,
  error: unknown,
  commandId: string,
): CantonPrivyCip103Error {
  const { fail } = ctx;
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

export function causeData(cause: ReturnType<typeof classifyLedgerFailure>) {
  return {
    category: cause.category,
    ...(cause.cantonErrorId !== undefined
      ? { cantonErrorId: cause.cantonErrorId }
      : {}),
    ...(cause.status !== undefined ? { status: cause.status } : {}),
  };
}

export function verificationFailure<TAuth>(
  ctx: BackendContext<TAuth>,
  error: unknown,
): CantonPrivyCip103Error {
  const { fail, badParams, unauthorized } = ctx;
  if (!(error instanceof CantonPrivyError)) {
    return fail(CODES.internalError, "The submission could not be verified.");
  }
  switch (error.code) {
    // Already claimed, or the replay store could not answer the claim: it may have executed earlier.
    case "STATE_CONFLICT":
      return outcomeUnknown(
        ctx,
        undefined,
        "This operation may already have been submitted; its outcome is unknown.",
      );
    // Expiry is checked before the replay store, so an expired token cannot show that the operation was never
    // executed: a retry of an executed operation looks the same. Outcome unknown, never "not submitted".
    case "SIGNING_REQUEST_EXPIRED":
      return outcomeUnknown(
        ctx,
        undefined,
        "The prepared operation expired and may already have been submitted; its outcome is unknown.",
      );
    case "PRIVY_SIGNATURE_INVALID":
      return badParams("The signature does not cover the prepared operation.");
    case "INVALID_SIGNING_REQUEST":
    case "TRANSPORT_INVALID_RESPONSE":
      return unauthorized("The binding token is not valid for this account.");
    case "SIGNER_PARTY_MISMATCH":
      return unauthorized("The prepared operation belongs to another account.");
    default:
      return fail(CODES.internalError, "The submission could not be verified.");
  }
}

/**
 * A prepare or read the ledger port failed: `{ code }` with a CIP-0103 code is kept; otherwise the error is
 * classified, and the response says why in `data` (never the port's message, which may name contracts or parties).
 * For a prepare, an invalid command is -32602 and a ledger refusal -32003 (nothing was submitted); a rate limit is
 * -32005; anything else -32603.
 */
export function ledgerFailure<TAuth>(
  ctx: BackendContext<TAuth>,
  error: unknown,
  message: string,
  extra?: Readonly<Record<string, unknown>>,
  read = false,
): CantonPrivyCip103Error {
  const { fail } = ctx;
  const cause = classifyLedgerFailure(error);
  const data = { ...causeData(cause), ...extra };
  if (isRecord(error) && isCantonPrivyCip103ErrorCode(error["code"])) {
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
