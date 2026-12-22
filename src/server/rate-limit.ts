/** Per-identity request budgets for {@link createCantonPrivyServer}. Server only; re-exported by `/server`. */
import { CantonPrivyError } from "../core/errors.js";

/**
 * A request budget. `consume` records one request for `key` and `kind` and answers true while the key has made fewer
 * than `limit` requests of that kind in the last `windowMs`, false once it is over. The server fails closed: a limiter
 * that throws refuses the request.
 *
 * `key` is opaque, at most 264 characters: the caller's subject, or for `execute` and `allocateParty` the subject after
 * `execute` and a U+001F separator, so the two are counted apart. Use it whole: do not trim, split or normalize it.
 */
export interface CantonPrivyRateLimiter {
  /** Records one request; true while the key is within `limit`, false once it is over. */
  consume(input: {
    readonly key: string;
    readonly kind: "read" | "write";
    readonly limit: number;
    readonly windowMs: number;
  }): boolean | Promise<boolean>;
}

const DEFAULT_MAX_TRACKED_KEYS = 10_000;

/** The options of {@link createInMemoryCantonPrivyRateLimiter}. */
export interface InMemoryCantonPrivyRateLimiterOptions {
  /** How many keys are kept before the least recently used is forgotten. Defaults to 10,000. */
  readonly maxTrackedKeys?: number;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/**
 * A sliding-window limiter in this process's memory. It keeps the most recently used `maxTrackedKeys` keys (10,000 by
 * default) and forgets the least recently used one beyond that. It covers one instance only: when the server runs on
 * several, pass a shared limiter (for example over Redis) as `limits.limiter`.
 */
export function createInMemoryCantonPrivyRateLimiter(
  options: InMemoryCantonPrivyRateLimiterOptions = {},
): CantonPrivyRateLimiter {
  const maxTrackedKeys = options.maxTrackedKeys ?? DEFAULT_MAX_TRACKED_KEYS;
  if (!Number.isSafeInteger(maxTrackedKeys) || maxTrackedKeys < 1) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "maxTrackedKeys must be a positive integer.",
    );
  }
  const now = options.now ?? Date.now;
  /** Request times per key and kind, oldest first; Map order is least recently used first. */
  const windows = new Map<string, number[]>();
  return {
    consume({ key, kind, limit, windowMs }) {
      if (
        !Number.isSafeInteger(limit) ||
        limit < 1 ||
        !Number.isSafeInteger(windowMs) ||
        windowMs < 1
      ) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "limit and windowMs must be positive integers.",
        );
      }
      const at = now();
      const id = `${kind}\u0000${key}`;
      const times = (windows.get(id) ?? []).filter(
        (time) => time > at - windowMs,
      );
      // Re-inserted, so this key becomes the most recently used.
      windows.delete(id);
      if (times.length >= limit) {
        windows.set(id, times);
        return false;
      }
      times.push(at);
      windows.set(id, times);
      while (windows.size > maxTrackedKeys) {
        const oldest = windows.keys().next().value;
        if (oldest === undefined) break;
        windows.delete(oldest);
      }
      return true;
    },
  };
}
