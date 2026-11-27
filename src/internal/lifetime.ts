/**
 * Prepared-operation lifetime bounds. Browser-safe: no Node built-ins and no server code.
 */

/** How long a prepared operation stays signable when the backend's `ttlMs` (or a provider's `maxPreparedTtlMs`) is not given: 5 minutes. */
export const CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS = 5 * 60_000;

/**
 * The longest prepared-operation lifetime: 24 hours, the window CIP-0107 gives end-user CC transactions (for
 * asynchronous approval). A longer `ttlMs` or `maxPreparedTtlMs` is refused at construction.
 */
export const CANTON_PRIVY_MAX_PREPARED_TTL_MS = 24 * 60 * 60_000;
