/** The names a backend gives a refusal in `data.backendCode`. */

/**
 * Every `data.backendCode` this SDK's backend sends (wire values, so the list only grows). A client passes on no other
 * string from a backend: it could name a failure of the browser's own, such as a declined MFA step.
 */
const BACKEND_CODES = [
  "POLICY_DENIED",
  "DISCLOSED_CONTRACT_REFUSED",
  "HASHING_SCHEME_CHANGED",
  "EXTERNAL_CALL_REFUSED",
  "PRIVY_UNAVAILABLE",
  "PRIVY_RATE_LIMITED",
] as const;

/** One of the names in a backend's `data.backendCode`. */
export type BackendCode = (typeof BACKEND_CODES)[number];

/** The refusal's name in `data.backendCode`, or undefined when it has none or one no backend of this SDK sends. */
export function readBackendCode(
  data: Readonly<Record<string, unknown>> | undefined,
): BackendCode | undefined {
  const named = data?.["backendCode"];
  return BACKEND_CODES.find((code) => code === named);
}
