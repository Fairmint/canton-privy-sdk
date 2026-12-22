/**
 * A durable `CantonPrivyReplayStore` on Redis: `SET key 1 NX`, with no expiry. Redis runs each command atomically, so
 * of any number of racing claims exactly one sets the key and answers `OK`. Keep claims for good (no `EX`/`PX`, and a
 * `maxmemory-policy` that never evicts these keys, such as `noeviction` or a `volatile-*` policy): a claim must not
 * lapse while the payload could still be accepted.
 *
 * Works with any client whose `set(key, value, "NX")` answers `"OK"` or null and `exists(key)` a count: ioredis, or
 * ioredis-mock in tests. A command that fails rejects the claim, which the backend answers -32002 (outcome unknown).
 */
import type { CantonPrivyReplayStore } from "@fairmint/canton-privy-sdk/server";

/** The part of a Redis client the store uses. */
export interface RedisSetNx {
  set(key: string, value: string, mode: "NX"): Promise<"OK" | null>;
  exists(key: string): Promise<number>;
}

export const DEFAULT_REPLAY_KEY_PREFIX = "canton-privy:replay:";

/**
 * `shared: true` tells the backend that a first claim proves the operation was never submitted. Set it only when every
 * condition of docs/replay-stores.md ("When to set `shared: true`") holds; left out, the store does not claim it.
 */
export function createRedisReplayStore(
  redis: RedisSetNx,
  options: { readonly keyPrefix?: string; readonly shared?: true } = {},
): CantonPrivyReplayStore {
  const prefix = options.keyPrefix ?? DEFAULT_REPLAY_KEY_PREFIX;
  return {
    ...(options.shared === true ? { shared: true as const } : {}),
    async claim({ operationId }) {
      return (await redis.set(`${prefix}${operationId}`, "1", "NX")) === "OK";
    },
    async isClaimed({ operationId }) {
      return (await redis.exists(`${prefix}${operationId}`)) === 1;
    },
  };
}
