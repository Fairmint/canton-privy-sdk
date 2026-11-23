/**
 * The app's refusal reason on the wire (`error.data.reason`). Shared by the root (the client reads it) and the server
 * (which sends it). Browser-safe.
 */

/** The longest refusal reason the wire carries; a longer one is left out, never cut. */
export const CANTON_PRIVY_CIP103_MAX_REASON_LENGTH = 300;

/** A refusal reason as the wire may carry it: a non-empty single-line string of bounded length, else undefined. */
export function readCip103Reason(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const reason = value.trim();
  return reason.length > 0 &&
    reason.length <= CANTON_PRIVY_CIP103_MAX_REASON_LENGTH &&
    !/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(reason) // controls, NEL and Unicode line breaks
    ? reason
    : undefined;
}
