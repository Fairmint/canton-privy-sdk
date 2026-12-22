/** The SDK's replay-store contract, run against the Postgres recipe on pg-mem and the Redis recipe on ioredis-mock. */
import { cantonPrivyReplayStoreContract } from "@fairmint/canton-privy-sdk/server";
import RedisMock from "ioredis-mock";
import { newDb } from "pg-mem";
import { describe, expect, it } from "vitest";

import {
  createPostgresReplayStore,
  replayClaimsTableSql,
  type PostgresQueryable,
} from "./postgres.js";
import { createRedisReplayStore } from "./redis.js";

describe("Postgres replay store (pg-mem)", () => {
  const db = newDb();
  db.public.none(replayClaimsTableSql());
  const { Pool } = db.adapters.createPg();
  // Every instance gets its own pool over the one database, as a deployment's instances do.
  cantonPrivyReplayStoreContract(
    () => createPostgresReplayStore(new Pool() as PostgresQueryable),
    { describe, it, expect },
  );

  it("declares `shared` only when asked to", () => {
    const client = new Pool() as PostgresQueryable;
    expect(createPostgresReplayStore(client)).not.toHaveProperty("shared");
    expect(createPostgresReplayStore(client, { shared: true }).shared).toBe(
      true,
    );
  });
});

describe("Redis replay store (ioredis-mock)", () => {
  // ioredis-mock instances share one in-memory keyspace per host and port, as clients of one server do.
  cantonPrivyReplayStoreContract(
    () => createRedisReplayStore(new RedisMock()),
    { describe, it, expect },
  );

  it("declares `shared` only when asked to", () => {
    const client = new RedisMock();
    expect(createRedisReplayStore(client)).not.toHaveProperty("shared");
    expect(createRedisReplayStore(client, { shared: true }).shared).toBe(true);
  });
});
