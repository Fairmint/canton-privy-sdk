import { CantonPrivyError } from "../core/errors.js";
import { boundedRetryAfterMs } from "../core/privy-limits.js";

/**
 * Why Privy's `signRawHash` rejected: the user declining, reported as 4001, and where they declined (Privy's MFA step,
 * or the app's own prompt around `signRawHash`), or a failure, reported as not submitted.
 */
export type PrivySignRejection =
  { readonly declinedIn: "privy-mfa" | "app-sign-wrapper" } | "failure";

/**
 * Classifies a rejection of Privy's `useSignRawHash().signRawHash` (`@privy-io/react-auth` >=3.51.4 <4) by its code.
 * Matching words in the message would report a failure that only reads like a decline (a policy that "rejected" the
 * request) as the user declining.
 *
 * Privy shows no approval UI for a `canton` wallet's raw-hash signature; its only UI on this path is MFA, so these are
 * the only declines it reports:
 *
 * - `code === "mfa_canceled"`: the user cancelled MFA enrollment (`@privy-io/js-sdk-core`'s
 *   `errorIndicatesMfaCanceled`).
 * - `type === "client_error"` and `message === "MFA canceled"` exactly: the user closed MFA verification. react-auth
 *   does not export this error's class; Privy recognizes it with this same test.
 *
 * A numeric `code === 4001` (EIP-1193 and CIP-0103 "user rejected") is a decline in `app-sign-wrapper`: Privy never
 * throws it here, but an app may wrap `signRawHash` behind its own prompt. A string `"4001"` does not count.
 *
 * Everything else, unknown errors included, is a failure. Fields are read with `Reflect.get` inside a try: a throwing
 * getter or a hostile Proxy is a failure, never a decline.
 */
export function classifyPrivySignRejection(error: unknown): PrivySignRejection {
  if (
    (typeof error !== "object" && typeof error !== "function") ||
    error === null
  ) {
    return "failure";
  }
  try {
    const code: unknown = Reflect.get(error, "code");
    if (code === "mfa_canceled") return { declinedIn: "privy-mfa" };
    if (code === 4001) return { declinedIn: "app-sign-wrapper" };
    const type: unknown = Reflect.get(error, "type");
    if (type !== "client_error") return "failure";
    const message: unknown = Reflect.get(error, "message");
    return message === "MFA canceled" ? { declinedIn: "privy-mfa" } : "failure";
  } catch {
    return "failure";
  }
}

/**
 * Whether what `confirm` threw is the SDK's own approval queue saying what happened (a full queue, retryable, or a
 * request it cannot show), to be passed on as it is rather than as the app's failure.
 */
export function isConfirmQueueError(error: unknown): error is CantonPrivyError {
  return (
    error instanceof CantonPrivyError &&
    (error.code === "PRIVY_SIGNING_FAILED" ||
      error.code === "INVALID_SIGNING_REQUEST")
  );
}

/**
 * Privy's failures around `signRawHash` that the SDK names, by the codes and types Privy sets (never a message):
 *
 * - `@privy-io/react-auth`'s MFA errors (`type` `missing_or_invalid_mfa`, `mfa_timeout`,
 *   `mfa_verification_max_attempts_reached`) are `PRIVY_MFA_FAILED`; all but the maximum attempts may be retried.
 * - `@privy-io/js-sdk-core`'s `PrivyApiError` with `code` `mfa_required` or `missing_mfa_enrollment` is
 *   `PRIVY_MFA_REQUIRED`; `missing_or_invalid_mfa` or `expired_or_invalid_mfa_token` is `PRIVY_MFA_FAILED`;
 *   `policy_violation` is `PRIVY_POLICY_DENIED`; `too_many_requests` or status 429 is `PRIVY_RATE_LIMITED`, with its
 *   `retryAfterSeconds` (bounded to an hour) as `retryAfterMs`.
 * - Anything else is `PRIVY_SIGNING_FAILED`, retryable.
 *
 * Every one is `outcome: "not-submitted"`: Privy did not sign, so nothing reached the ledger. Classify a decline first
 * ({@link classifyPrivySignRejection}).
 */
export interface PrivySignFailure {
  readonly code:
    | "PRIVY_MFA_REQUIRED"
    | "PRIVY_MFA_FAILED"
    | "PRIVY_POLICY_DENIED"
    | "PRIVY_RATE_LIMITED"
    | "PRIVY_SIGNING_FAILED";
  readonly retryable: boolean;
  readonly retryAfterMs?: number;
}

const MFA_FAILED_TYPES: Readonly<Record<string, boolean>> = {
  missing_or_invalid_mfa: true,
  mfa_timeout: true,
  mfa_verification_max_attempts_reached: false,
};

const API_CODES: Readonly<
  Record<string, Exclude<PrivySignFailure["code"], "PRIVY_SIGNING_FAILED">>
> = {
  mfa_required: "PRIVY_MFA_REQUIRED",
  missing_mfa_enrollment: "PRIVY_MFA_REQUIRED",
  missing_or_invalid_mfa: "PRIVY_MFA_FAILED",
  expired_or_invalid_mfa_token: "PRIVY_MFA_FAILED",
  policy_violation: "PRIVY_POLICY_DENIED",
  too_many_requests: "PRIVY_RATE_LIMITED",
};

/** Classifies a `signRawHash` failure (see {@link PrivySignFailure}). */
export function classifyPrivySignFailure(error: unknown): PrivySignFailure {
  const generic: PrivySignFailure = {
    code: "PRIVY_SIGNING_FAILED",
    retryable: true,
  };
  if (
    (typeof error !== "object" && typeof error !== "function") ||
    error === null
  ) {
    return generic;
  }
  try {
    const type: unknown = Reflect.get(error, "type");
    if (typeof type === "string" && Object.hasOwn(MFA_FAILED_TYPES, type)) {
      return {
        code: "PRIVY_MFA_FAILED",
        retryable: MFA_FAILED_TYPES[type] === true,
      };
    }
    const code: unknown = Reflect.get(error, "code");
    const status: unknown = Reflect.get(error, "status");
    const mapped =
      typeof code === "string" && Object.hasOwn(API_CODES, code)
        ? API_CODES[code]
        : status === 429
          ? "PRIVY_RATE_LIMITED"
          : undefined;
    if (mapped === undefined) return generic;
    if (mapped !== "PRIVY_RATE_LIMITED") {
      return { code: mapped, retryable: false };
    }
    const retryAfterMs = boundedRetryAfterMs(
      Reflect.get(error, "retryAfterSeconds"),
    );
    return {
      code: mapped,
      retryable: true,
      ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
    };
  } catch {
    return generic;
  }
}

/** The {@link CantonPrivyError} of a `signRawHash` failure ({@link classifyPrivySignFailure}), with `cause`. */
export function privySignFailureError(error: unknown): CantonPrivyError {
  const failure = classifyPrivySignFailure(error);
  const message: Readonly<Record<PrivySignFailure["code"], string>> = {
    PRIVY_MFA_REQUIRED:
      "Privy needs the user to complete MFA before it signs; nothing was signed.",
    PRIVY_MFA_FAILED:
      "The user's Privy MFA verification failed or timed out; nothing was signed.",
    PRIVY_POLICY_DENIED: "Privy's policy refused the signature.",
    PRIVY_RATE_LIMITED: "Privy rate-limited the signature; retry later.",
    PRIVY_SIGNING_FAILED: "Privy could not sign the Canton request.",
  };
  return new CantonPrivyError(
    failure.code,
    "browser-sign",
    message[failure.code],
    {
      retryable: failure.retryable,
      outcome: "not-submitted",
      cause: error,
      ...(failure.retryAfterMs === undefined
        ? {}
        : { retryAfterMs: failure.retryAfterMs }),
    },
  );
}
