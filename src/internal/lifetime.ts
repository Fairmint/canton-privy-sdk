/** How long a prepared operation stays signable when the backend's `ttlMs` (or a provider's `maxPreparedTtlMs`) is not given: 5 minutes. */
export const DEFAULT_PREPARED_TTL_MS = 5 * 60_000;

/**
 * The longest prepared-operation lifetime: 24 hours, the window CIP-0107 gives end-user CC transactions (for
 * asynchronous approval). A longer `ttlMs` or `maxPreparedTtlMs` is refused at construction.
 */
export const MAX_PREPARED_TTL_MS = 24 * 60 * 60_000;

/**
 * Splice (`ExternalPartyAmuletRules.daml`) refuses a Token Standard transfer or allocation whose `requestedAt` is more
 * than 24 hours old when the ledger processes it.
 */
export const SPLICE_REQUESTED_AT_MAX_AGE_MS = 24 * 60 * 60_000;
/**
 * An operation's approval window ends this long before {@link SPLICE_REQUESTED_AT_MAX_AGE_MS}, leaving time to submit
 * and for clock skew.
 */
export const SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS = 5 * 60_000;
