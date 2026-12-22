/** The provider's error answers: CIP-0103 codes for failures before and after the backend executes. */

import {
  CantonPrivyError,
  type CantonPrivyErrorCategory,
  isCantonPrivyErrorCategory,
} from "../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import { readBackendCode } from "../internal/backend-codes.js";
import type { ProviderContext } from "./core.js";

/**
 * Codes that tell the dApp the wallet did not take the request on, so nothing was submitted (a CIP-0103 client reports
 * them as outcome `failed`). Any failure before the signature reaches the backend is reported as one of these,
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
 * A failure before the signature reached the backend: nothing was submitted. 4001 (declined), 4900 (disconnected) and the request/params codes pass through; anything else (a backend, policy, Privy
 * or network failure, a rate limit) becomes -32000 with its message, so the dApp knows it may prepare again. A server
 * wallet's policy denial is -32000 with `category: "not-allowed"` and `backendCode: "MANAGED_POLICY_DENIED"` (the app's
 * policy) or `"PRIVY_POLICY_DENIED"` (Privy's policy for the wallet, HTTP 400 on its raw sign). Privy's MFA and rate-limit
 * failures are -32000 with `backendCode` `"PRIVY_MFA_REQUIRED"`, `"PRIVY_MFA_FAILED"` or `"PRIVY_RATE_LIMITED"` (the
 * last with `category: "rate-limited"` and `retryAfterMs` when Privy gave one). The other signing failures
 * (`PRIVY_SIGNING_FAILED`, `PRIVY_SIGNATURE_INVALID`, `SIGNING_REQUEST_EXPIRED`, `SIGNING_TIMEOUT`) keep their code as
 * `backendCode`, with their `category`. A backend's refusal keeps the backend's own `backendCode` when it is one the
 * backend sends ({@link readBackendCode}), else its numeric code. A browser transport failure (a prepare
 * that timed out or could not reach the backend) keeps its `data.transport`, so the SDK reads it as `TRANSPORT_FAILED`,
 * not submitted and retryable. Every error's `cause` is what was caught.
 */
export function beforeSubmitError<TContext>(
  ctx: ProviderContext<TContext>,
  error: unknown,
  commandId: string,
  signal: AbortSignal,
): CantonProviderError {
  const fail = failWith(ctx, error);
  const unsubmitted = { commandId, submitted: false };
  if (signal.aborted) {
    return fail(
      CODES.disconnected,
      "The Privy Canton provider disconnected; nothing was submitted.",
      unsubmitted,
    );
  }
  if (error instanceof CantonProviderError) {
    const { backendCode: _named, ...data } = error.data ?? {};
    const backendCode = readBackendCode(error.data);
    if (
      error.code === CODES.userRejected ||
      NOT_SUBMITTED_CODES.has(error.code)
    ) {
      return fail(error.code, error.message, {
        ...data,
        ...unsubmitted,
        ...(backendCode !== undefined && { backendCode }),
      });
    }
    return fail(CODES.invalidInput, error.message, {
      ...data,
      ...unsubmitted,
      // Read from the backend's code when it sent none: the -32000 would say `invalid-input`.
      category: error.category,
      backendCode: backendCode ?? error.code,
    });
  }
  if (error instanceof CantonPrivyError) {
    switch (error.code) {
      case "USER_REJECTED":
        return fail(CODES.userRejected, error.message, unsubmitted);
      case "MANAGED_POLICY_DENIED":
      case "PRIVY_POLICY_DENIED":
        return fail(CODES.invalidInput, error.message, {
          ...unsubmitted,
          category: "not-allowed",
          backendCode: error.code,
        });
      case "PRIVY_MFA_REQUIRED":
      case "PRIVY_MFA_FAILED":
      case "PRIVY_RATE_LIMITED":
      case "PRIVY_SIGNING_FAILED":
      case "PRIVY_SIGNATURE_INVALID":
      case "SIGNING_REQUEST_EXPIRED":
      case "SIGNING_TIMEOUT":
        return fail(CODES.invalidInput, error.message, {
          ...unsubmitted,
          ...signingFailureData(error),
        });
      case "SIGNING_ABORTED":
        return fail(CODES.disconnected, error.message, unsubmitted);
      case "INVALID_SIGNING_REQUEST":
        return fail(CODES.invalidParams, error.message, unsubmitted);
      default:
        // Privy or the authorization key's own service failing, among others.
        return fail(CODES.invalidInput, error.message, {
          ...unsubmitted,
          ...signingFailureData(error),
        });
    }
  }
  return fail(CODES.invalidInput, "The Canton transaction was not submitted.", {
    ...unsubmitted,
    category: "unknown",
  });
}

/**
 * A failure after the signature was handed to the backend. A ledger rejection is -32003. A failure the backend found
 * before asking the ledger to execute (`submitted: false`: a bad signature or token, another account's operation) is
 * -32000, keeping the local transport's `data.transport` when the execute was never sent and a rate limit's
 * `retryAfterMs`, the backend's own `backendCode` when it is one the backend sends ({@link readBackendCode}; else its
 * numeric code) and a command policy's `reason`. Anything else is -32002, including an abort or disconnect while the backend executes, and an expired or
 * already claimed operation: the outcome is unknown and the dApp must not resubmit. A command policy's refusal that the
 * backend answered as outcome unknown (`category: "not-allowed"`) keeps its message, `backendCode` and `reason`.
 */
export function afterSubmitError<TContext>(
  ctx: ProviderContext<TContext>,
  error: unknown,
  commandId: string,
): CantonProviderError {
  const fail = failWith(ctx, error);
  if (error instanceof CantonProviderError) {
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
      // Only the local transport sets `transport` (a backend reply's is dropped when decoded): an execute that was
      // never sent keeps it, so the SDK reads it as TRANSPORT_FAILED, not submitted and retryable.
      const transport = error.data["transport"];
      return fail(CODES.invalidInput, error.message, {
        commandId,
        submitted: false,
        // The backend's own name for the refusal, as when it refuses at prepare.
        backendCode: readBackendCode(error.data) ?? error.code,
        category: error.category,
        ...facts,
        ...(error.reason !== undefined && { reason: error.reason }),
        ...(error.retryAfterMs !== undefined && {
          retryAfterMs: error.retryAfterMs,
        }),
        ...(transport !== undefined && { transport }),
      });
    }
    // A command policy's refusal the backend could not call unsubmitted (its replay store covers one process only)
    // keeps its code and reason, so the app can still say why.
    const refused = facts.category === "not-allowed";
    const policyCode = readBackendCode(error.data);
    return fail(
      CODES.resourceUnavailable,
      // The backend's own explanation of a duplicate ("submitted before; do not resubmit") is the useful one.
      facts.category === "duplicate" || refused
        ? error.message
        : "Transaction outcome is unknown; do not automatically resubmit.",
      {
        commandId,
        ...facts,
        ...(refused &&
          (policyCode === "POLICY_DENIED" ||
            policyCode === "DISCLOSED_CONTRACT_REFUSED") && {
            backendCode: policyCode,
          }),
        ...(refused && error.reason !== undefined && { reason: error.reason }),
      },
    );
  }
  return fail(
    CODES.resourceUnavailable,
    "Transaction outcome is unknown; do not automatically resubmit.",
    { commandId },
  );
}

/**
 * A message that was not signed. The codes are {@link beforeSubmitError}'s, except that a signing failure Privy did not
 * name is -32603 (`submitted: false`, with its SDK code as `backendCode`).
 */
export function signingError<TContext>(
  ctx: ProviderContext<TContext>,
  error: unknown,
  signal: AbortSignal,
): CantonProviderError {
  const fail = failWith(ctx, error);
  if (signal.aborted) {
    return fail(CODES.disconnected, "The Privy Canton provider disconnected.");
  }
  if (error instanceof CantonPrivyError) {
    switch (error.code) {
      case "USER_REJECTED":
        return fail(CODES.userRejected, error.message);
      case "MANAGED_POLICY_DENIED":
      case "PRIVY_POLICY_DENIED":
        return fail(CODES.invalidInput, error.message, {
          category: "not-allowed",
          backendCode: error.code,
        });
      case "MANAGED_POLICY_INVALID":
        return fail(CODES.invalidInput, error.message);
      case "PRIVY_MFA_REQUIRED":
      case "PRIVY_MFA_FAILED":
      case "PRIVY_RATE_LIMITED":
        return fail(
          CODES.invalidInput,
          error.message,
          signingFailureData(error),
        );
      case "PRIVY_SIGNING_FAILED":
      case "PRIVY_SIGNATURE_INVALID":
      case "SIGNING_REQUEST_EXPIRED":
      case "SIGNING_TIMEOUT":
        return fail(CODES.internalError, error.message, {
          submitted: false,
          ...signingFailureData(error),
        });
      case "SIGNING_ABORTED":
        return fail(CODES.disconnected, error.message);
      case "INVALID_SIGNING_REQUEST":
        return fail(CODES.invalidParams, error.message);
      default:
        return fail(CODES.internalError, error.message, {
          submitted: false,
          ...signingFailureData(error),
        });
    }
  }
  return fail(CODES.internalError, "The message was not signed.", {
    submitted: false,
  });
}

/** `ctx.fail` whose errors carry `error`, what was caught, as their local `cause`. */
function failWith<TContext>(
  ctx: ProviderContext<TContext>,
  error: unknown,
): (
  code: number,
  message: string,
  data?: Readonly<Record<string, unknown>>,
) => CantonProviderError {
  return (code, message, data) => ctx.fail(code, message, data, error);
}

/**
 * A named signing failure (see `privySignFailureError`, and the expiry, timeout and signature checks) as error data: the
 * SDK code as `backendCode`, whether it may be retried as `retryable` (a timed-out or wrong MFA code may, the maximum
 * attempts may not), its `category` (left out for MFA, whose code says more), and for a rate limit Privy's bounded
 * `retryAfterMs`, so a dApp can tell "complete MFA" and "retry later" from a generic failure, and `toCantonPrivyError`
 * restores the same error. Never Privy's message or payload.
 */
function signingFailureData(error: CantonPrivyError): Readonly<{
  backendCode: string;
  retryable: boolean;
  category?: CantonPrivyErrorCategory;
  retryAfterMs?: number;
}> {
  const named = { backendCode: error.code, retryable: error.retryable };
  if (error.code === "PRIVY_MFA_REQUIRED" || error.code === "PRIVY_MFA_FAILED")
    return named;
  return {
    ...named,
    category: error.category,
    ...(error.retryAfterMs === undefined
      ? {}
      : { retryAfterMs: error.retryAfterMs }),
  };
}

/**
 * The backend's explanation of a ledger failure (`category`, `cantonErrorId`, `status`), copied only when each field has
 * the expected type and value, so the provider never forwards anything else the backend put in `data`.
 */
function ledgerFacts(
  data: Readonly<Record<string, unknown>> | undefined,
): Readonly<{
  category?: CantonPrivyErrorCategory;
  cantonErrorId?: string;
  status?: number;
}> {
  if (data === undefined) return {};
  const { category, cantonErrorId, status } = data;
  return {
    ...(isCantonPrivyErrorCategory(category) ? { category } : {}),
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
