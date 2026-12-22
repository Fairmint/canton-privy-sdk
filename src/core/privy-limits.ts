/** Limits of Privy's API that the SDK enforces before asking Privy. */

/**
 * The longest expiry the SDK requests for a Privy intent: 72 hours from now. A longer one is refused as
 * `INVALID_SIGNING_REQUEST` before any request. Privy accepts a `request_expiry` of 72 hours and refuses 7 days with
 * HTTP 400; its exact cap in between is unknown.
 */
export const PRIVY_INTENT_MAX_TTL_MS = 72 * 60 * 60_000;

/**
 * The clock skew the adapter allows on an intent's expiry beyond {@link PRIVY_INTENT_MAX_TTL_MS}: 30 seconds, as for a
 * signing request's issue time. The expiry may be set on another clock (the backend's, or the app's injected `now`), and
 * Privy's cap lies above 72 hours.
 */
export const PRIVY_INTENT_EXPIRY_SKEW_MS = 30_000;

/**
 * The longest wait the SDK reports from a Privy `Retry-After` (HTTP header or `retryAfterSeconds`): one hour. A longer
 * value is cut to it, so a broken answer never parks a caller for days.
 */
export const PRIVY_RETRY_AFTER_MAX_MS = 60 * 60_000;

/**
 * A `Retry-After` value in milliseconds, at most {@link PRIVY_RETRY_AFTER_MAX_MS}: whole seconds or an HTTP date
 * (counted from `nowMs`, never below 0). Anything else is undefined.
 */
export function boundedRetryAfterMs(
  value: unknown,
  nowMs: number = Date.now(),
): number | undefined {
  let ms: number | undefined;
  if (typeof value === "number") {
    ms = Number.isFinite(value) && value >= 0 ? value * 1000 : undefined;
  } else if (typeof value === "string") {
    const text = value.trim();
    if (/^\d{1,10}$/u.test(text)) {
      ms = Number(text) * 1000;
    } else if (
      /^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/u.test(
        text,
      )
    ) {
      const at = Date.parse(text);
      ms = Number.isFinite(at) ? Math.max(0, at - nowMs) : undefined;
    }
  }
  return ms === undefined
    ? undefined
    : Math.min(Math.ceil(ms), PRIVY_RETRY_AFTER_MAX_MS);
}

/**
 * How far an intent authorization signature's `timestamp` may be from Privy's clock: Privy refuses one more than 5
 * minutes off. The SDK refuses a relayed signature outside this window before asking Privy, and gives a member this
 * long to sign an approval request (`signBeforeMs`).
 */
export const PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS = 5 * 60_000;
