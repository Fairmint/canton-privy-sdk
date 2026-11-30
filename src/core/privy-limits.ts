/** Limits of Privy's API that the SDK enforces before asking Privy. */

/**
 * The longest expiry the SDK requests for a Privy intent: 72 hours from now. Privy honoured a `request_expiry` of
 * exactly 24 and 72 hours on DevNet and refused 7 and 30 days with HTTP 400 (30 November 2026); its real cap lies
 * somewhere from 72 hours up to (not including) 7 days and was not probed further. So every intent the SDK opens (an
 * organization's transaction, party or signers proposal) expires within 72 hours, and a longer one is refused as
 * `INVALID_SIGNING_REQUEST` before any request.
 */
export const PRIVY_INTENT_MAX_TTL_MS = 72 * 60 * 60_000;

/**
 * The clock skew the adapter allows on an intent's expiry beyond {@link PRIVY_INTENT_MAX_TTL_MS}: 30 seconds, the same
 * allowance the SDK gives a signing request's issue time. A proposal's expiry is set on another clock (the backend's,
 * for a party proposal, or the app's injected `now`), so a proposal at the full 72 hours set on a clock a little ahead
 * of the adapter's would otherwise be refused after every other check passed. Privy's cap lies above 72 hours, so a few
 * seconds over is within it.
 */
export const PRIVY_INTENT_EXPIRY_SKEW_MS = 30_000;
