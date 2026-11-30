/** The provider's error answers: CIP-0103 codes for failures before and after the backend executes. */

import { CantonPrivyError } from "../core/errors.js";
import {
  CantonPrivyCip103Error,
  type CantonPrivyCip103ErrorCategory,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import type { ProviderContext } from "./core.js";

/**
 * Codes that tell the dApp the wallet did not take the request on, so nothing was submitted (`@fairmint/canton-node-sdk`
 * reports them as outcome `failed`). Any failure before the signature reaches the backend is reported as one of these,
 * or as 4001 (declined) or 4900 (disconnected).
 */
const NOT_SUBMITTED_CODES: ReadonlySet<number> = new Set([
  CODES.parseError,
  CODES.invalidRequest,
  CODES.methodNotFound,
  CODES.invalidParams,
  CODES.invalidInput,
  CODES.unsupportedMethod,
  CODES.methodNotSupported,
]);

/**
 * A failure before the signature reached the backend: nothing was submitted. 4001 (declined, or the managed policy
 * denied it), 4900 (disconnected) and the request/params codes pass through; anything else (a backend, policy, Privy
 * or network failure, a rate limit) becomes -32000 with its message, so the dApp knows it may prepare again.
 */
export function beforeSubmitError<TContext>(
  ctx: ProviderContext<TContext>,
  error: unknown,
  commandId: string,
  signal: AbortSignal,
): CantonPrivyCip103Error {
  const { fail } = ctx;
  const unsubmitted = { commandId, submitted: false };
  if (signal.aborted) {
    return fail(
      CODES.disconnected,
      "The Privy Canton provider disconnected; nothing was submitted.",
      unsubmitted,
    );
  }
  if (error instanceof CantonPrivyCip103Error) {
    if (
      error.code === CODES.userRejected ||
      NOT_SUBMITTED_CODES.has(error.code)
    ) {
      return fail(error.code, error.message, {
        ...error.data,
        ...unsubmitted,
      });
    }
    return fail(CODES.invalidInput, error.message, {
      ...error.data,
      ...unsubmitted,
      backendCode: error.code,
    });
  }
  if (error instanceof CantonPrivyError) {
    switch (error.code) {
      case "USER_REJECTED":
        return fail(CODES.userRejected, error.message, unsubmitted);
      case "MANAGED_POLICY_DENIED":
        return fail(CODES.userRejected, error.message, {
          ...unsubmitted,
          backendCode: error.code,
        });
      case "SIGNING_ABORTED":
        return fail(CODES.disconnected, error.message, unsubmitted);
      case "INVALID_SIGNING_REQUEST":
        return fail(CODES.invalidParams, error.message, unsubmitted);
      case "QUORUM_APPROVALS_INSUFFICIENT":
        return fail(CODES.invalidInput, error.message, {
          ...unsubmitted,
          backendCode: error.code,
        });
      default:
        return fail(CODES.invalidInput, error.message, unsubmitted);
    }
  }
  return fail(
    CODES.invalidInput,
    "The Canton transaction was not submitted.",
    unsubmitted,
  );
}

/**
 * A failure after the signature was handed to the backend. A ledger rejection is -32003. A failure the backend found
 * before asking the ledger to execute (`submitted: false`: a bad signature or token, another account's operation) is
 * -32000. Anything else is -32002, including an abort or disconnect while the backend executes, and an expired or
 * already claimed operation: the outcome is unknown and the dApp must not resubmit.
 */
export function afterSubmitError<TContext>(
  ctx: ProviderContext<TContext>,
  error: unknown,
  commandId: string,
): CantonPrivyCip103Error {
  const { fail } = ctx;
  if (error instanceof CantonPrivyCip103Error) {
    const facts = ledgerFacts(error.data);
    if (error.code === CODES.transactionRejected) {
      return fail(CODES.transactionRejected, error.message, {
        commandId,
        ...facts,
      });
    }
    if (
      error.data?.["submitted"] === false &&
      error.code !== CODES.resourceUnavailable
    ) {
      return fail(CODES.invalidInput, error.message, {
        commandId,
        submitted: false,
        backendCode: error.code,
        ...facts,
      });
    }
    return fail(
      CODES.resourceUnavailable,
      // The backend's own explanation of a duplicate ("submitted before; do not resubmit") is the useful one.
      facts.category === "duplicate"
        ? error.message
        : "Transaction outcome is unknown; do not automatically resubmit.",
      { commandId, ...facts },
    );
  }
  return fail(
    CODES.resourceUnavailable,
    "Transaction outcome is unknown; do not automatically resubmit.",
    { commandId },
  );
}

export function signingError<TContext>(
  ctx: ProviderContext<TContext>,
  error: unknown,
  signal: AbortSignal,
): CantonPrivyCip103Error {
  const { fail } = ctx;
  if (signal.aborted) {
    return fail(CODES.disconnected, "The Privy Canton provider disconnected.");
  }
  if (error instanceof CantonPrivyError) {
    switch (error.code) {
      case "USER_REJECTED":
        return fail(CODES.userRejected, error.message);
      case "MANAGED_POLICY_DENIED":
        return fail(CODES.userRejected, error.message, {
          backendCode: error.code,
        });
      case "MANAGED_POLICY_INVALID":
        return fail(CODES.invalidInput, error.message);
      case "SIGNING_ABORTED":
        return fail(CODES.disconnected, error.message);
      case "INVALID_SIGNING_REQUEST":
        return fail(CODES.invalidParams, error.message);
      case "QUORUM_APPROVALS_INSUFFICIENT":
        return fail(CODES.invalidInput, error.message, {
          backendCode: error.code,
        });
      default:
        return fail(CODES.internalError, error.message);
    }
  }
  return fail(CODES.internalError, "The message was not signed.");
}

const LEDGER_ERROR_CATEGORIES: ReadonlySet<string> = new Set([
  "not-allowed",
  "invalid-command",
  "ledger-rejected",
  "duplicate",
  "rate-limited",
  "timeout",
  "unavailable",
  "schema",
  "unknown",
]);

/**
 * The backend's explanation of a ledger failure (`category`, `cantonErrorId`, `status`), copied only when each field has
 * the expected type and value, so the provider never forwards anything else the backend put in `data`.
 */
function ledgerFacts(
  data: Readonly<Record<string, unknown>> | undefined,
): Readonly<{
  category?: CantonPrivyCip103ErrorCategory;
  cantonErrorId?: string;
  status?: number;
}> {
  if (data === undefined) return {};
  const { category, cantonErrorId, status } = data;
  return {
    ...(typeof category === "string" && LEDGER_ERROR_CATEGORIES.has(category)
      ? { category: category as CantonPrivyCip103ErrorCategory }
      : {}),
    ...(typeof cantonErrorId === "string" &&
    /^[A-Z][A-Z0-9_]{2,79}$/u.test(cantonErrorId)
      ? { cantonErrorId }
      : {}),
    ...(typeof status === "number" &&
    Number.isInteger(status) &&
    status >= 100 &&
    status <= 599
      ? { status }
      : {}),
  };
}
