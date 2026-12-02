/**
 * What `@privy-io/react-auth`'s `useSignRawHash().signRawHash` rejects with, built from Privy's own classes (the
 * pinned devDependencies) wherever Privy exports them.
 */
import { PrivyApiError, PrivyClientError } from "@privy-io/js-sdk-core";
import { PrivyErrorCode } from "@privy-io/api-base";

/**
 * The user cancelling MFA verification. `@privy-io/react-auth`'s `useMfa().cancel()` rejects with its own client
 * error (`type: "client_error"`, message exactly "MFA canceled"), a class it does not export; this is that shape.
 */
export function reactAuthMfaCanceled(): Error {
  return Object.assign(new Error("MFA canceled"), {
    type: "client_error" as const,
  });
}

/** The user cancelling MFA enrollment: `@privy-io/js-sdk-core`'s `PrivyClientError` with code `mfa_canceled`. */
export function mfaEnrollmentCanceled(): PrivyClientError {
  return new PrivyClientError({
    error: "MFA enrollment canceled",
    code: "mfa_canceled",
  });
}

/** Every shape that is the user declining around `signRawHash`, by name, with where the user declined. */
export const PRIVY_DECLINES: readonly (readonly [
  string,
  () => unknown,
  "privy-mfa" | "app-sign-wrapper",
])[] = [
  ["react-auth MFA verification cancel", reactAuthMfaCanceled, "privy-mfa"],
  [
    "js-sdk-core MFA enrollment cancel (mfa_canceled)",
    mfaEnrollmentCanceled,
    "privy-mfa",
  ],
  [
    "an app's own EIP-1193 4001 around signRawHash",
    () => Object.assign(new Error("denied"), { code: 4001 }),
    "app-sign-wrapper",
  ],
];

/** The SDK code each failure surfaces as (`privySignFailureError`). */
export type PrivyFailureCode =
  | "PRIVY_MFA_REQUIRED"
  | "PRIVY_MFA_FAILED"
  | "PRIVY_POLICY_DENIED"
  | "PRIVY_RATE_LIMITED"
  | "PRIVY_SIGNING_FAILED";

/** Shapes that are failures, not the user: never 4001. Each with the SDK code it surfaces as. */
export const PRIVY_FAILURES: readonly (readonly [
  string,
  () => unknown,
  PrivyFailureCode,
])[] = [
  [
    "PrivyApiError mfa_required",
    () =>
      new PrivyApiError({
        error: "MFA required",
        code: PrivyErrorCode.MFA_REQUIRED,
        status: 403,
      }),
    "PRIVY_MFA_REQUIRED",
  ],
  [
    "PrivyApiError policy_violation whose message reads 'rejected'",
    () =>
      new PrivyApiError({
        error: "Request rejected by policy",
        code: PrivyErrorCode.POLICY_VIOLATION,
        status: 400,
      }),
    "PRIVY_POLICY_DENIED",
  ],
  [
    "PrivyApiError too_many_requests",
    () =>
      new PrivyApiError({
        error: "Too many requests",
        code: PrivyErrorCode.TOO_MANY_REQUESTS,
        status: 429,
        retryAfterSeconds: 20,
      }),
    "PRIVY_RATE_LIMITED",
  ],
  [
    "PrivyApiError allowlist_rejected",
    () =>
      new PrivyApiError({
        error: "User rejected by allowlist",
        code: PrivyErrorCode.ALLOWLIST_REJECTED,
        status: 403,
      }),
    "PRIVY_SIGNING_FAILED",
  ],
  [
    "react-auth MFA timeout",
    () => Object.assign(new Error("MFA timed out"), { type: "mfa_timeout" }),
    "PRIVY_MFA_FAILED",
  ],
  [
    "react-auth failed MFA verification",
    () =>
      Object.assign(new Error("Invalid MFA code"), {
        type: "missing_or_invalid_mfa",
      }),
    "PRIVY_MFA_FAILED",
  ],
  [
    "react-auth MFA max attempts",
    () =>
      Object.assign(new Error("Too many attempts"), {
        type: "mfa_verification_max_attempts_reached",
      }),
    "PRIVY_MFA_FAILED",
  ],
  [
    "Wallet not found",
    () => new Error("Wallet not found"),
    "PRIVY_SIGNING_FAILED",
  ],
  ["Failed to sign", () => new Error("Failed to sign"), "PRIVY_SIGNING_FAILED"],
  [
    "unauthenticated",
    () => new Error("User must be authenticated before signing"),
    "PRIVY_SIGNING_FAILED",
  ],
  [
    "no wallet proxy",
    () => new Error("Wallet proxy not initialized"),
    "PRIVY_SIGNING_FAILED",
  ],
  [
    "a message that only reads like a decline",
    () => new Error("User rejected the request"),
    "PRIVY_SIGNING_FAILED",
  ],
  [
    "a name that only reads like a decline",
    () => Object.assign(new Error("x"), { name: "UserCancelledError" }),
    "PRIVY_SIGNING_FAILED",
  ],
  [
    "a client error with another message",
    () => ({ type: "client_error", message: "MFA canceled." }),
    "PRIVY_SIGNING_FAILED",
  ],
  ["a string 4001", () => ({ code: "4001" }), "PRIVY_SIGNING_FAILED"],
];
