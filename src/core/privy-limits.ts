/** Limits of Privy's API that the SDK enforces before asking Privy. */

/**
 * The longest expiry the SDK requests for a Privy intent: 72 hours from now. Privy honoured a `request_expiry` of
 * exactly 24 and 72 hours on DevNet and refused 7 and 30 days with HTTP 400 (30 November 2026); its real cap lies
 * somewhere from 72 hours up to (not including) 7 days and was not probed further. So every intent the SDK opens (an
 * organization's transaction, party or signers proposal) expires within 72 hours, and a longer one is refused as
 * `INVALID_SIGNING_REQUEST` before any request.
 */
export const PRIVY_INTENT_MAX_TTL_MS = 72 * 60 * 60_000;
