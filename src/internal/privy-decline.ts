/**
 * Why Privy's `signRawHash` rejected: the user declining, reported as 4001, where they declined (`privy-mfa`: Privy's
 * MFA step; `app-sign-wrapper`: the app's own prompt around `signRawHash`), or anything else (a failure, reported as not
 * submitted).
 */
export type PrivySignRejection =
  { readonly declinedIn: "privy-mfa" | "app-sign-wrapper" } | "failure";

/**
 * Classifies a rejection of Privy's `useSignRawHash().signRawHash` (`@privy-io/react-auth` >=3.51.4 <4) by its code,
 * never by its message.
 *
 * Privy shows no approval UI for a `canton` wallet's raw-hash signature. Its only UI on this path is MFA: when the
 * wallet has MFA, Privy asks the user to verify (or to enroll), and the user may cancel. Those two cancels are the only
 * declines Privy reports here, and both are coded:
 *
 * - `code === "mfa_canceled"`: the user cancelled MFA enrollment. `@privy-io/js-sdk-core`'s `PrivyClientError`, the
 *   same test as its exported `errorIndicatesMfaCanceled`.
 * - `type === "client_error"` and `message === "MFA canceled"` exactly: the user closed MFA verification.
 *   `@privy-io/react-auth`'s own client error, a class it does not export; Privy recognizes it with this same test.
 *
 * A numeric `code === 4001` (EIP-1193 and CIP-0103 "user rejected") is a decline too, for an app that wraps
 * `signRawHash` behind a prompt of its own; it is reported as declined in `app-sign-wrapper`, not in Privy's MFA step.
 * Privy itself never throws 4001 here, and a string `"4001"` does not count.
 *
 * Everything else is a failure: Privy's API errors (`PrivyApiError`, such as `mfa_required`, `policy_violation` or
 * `allowlist_rejected`), MFA timeouts and failed verifications, "Wallet not found", and anything unknown. The SDK used
 * to match `/reject|cancel|declin/` on the message, which reported a failure whose message only reads like a decline
 * (a policy that "rejected" the request) as the user declining. An unknown error now fails closed as not submitted;
 * the dApp may retry, and a retry asks `appConfirm` again.
 *
 * Reads fields with `Reflect.get` inside a try: a throwing getter or a hostile Proxy is a failure, never a decline.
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
