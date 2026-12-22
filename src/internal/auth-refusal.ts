/**
 * Why a request was refused as unauthenticated, from `verifyPrivyRequest` (which answers null) to the server's
 * `onError` (which would otherwise report every 401 alike). Kept beside the request and never put in the answer. Not a
 * package entry point.
 */

/** Fixed sentences only: never a token, a claim or Privy's own error text. */
const reasons = new WeakMap<Request, string>();

/** Records why `request` is refused, replacing an earlier reason; undefined clears it. Anything but an object is ignored. */
export function recordAuthRefusal(
  request: Request,
  reason: string | undefined,
): void {
  if (reason === undefined) reasons.delete(request);
  else if (typeof request === "object" && request !== null) {
    reasons.set(request, reason);
  }
}

/** Why `request` was refused, when its `authenticate` recorded a reason. */
export function authRefusalOf(request: Request): string | undefined {
  return reasons.get(request);
}
