/**
 * A durable `CantonPrivyReplayStore` on Postgres: one row per claimed operation, never deleted. The primary key makes
 * the claim atomic across every instance: of any number of racing `INSERT`s of one operation ID exactly one succeeds
 * (and answers `true`); every other fails with a unique violation (SQLSTATE 23505) and answers `false`. Any other
 * failure rejects the claim, which the backend answers -32002 (outcome unknown).
 *
 * The claim is its own statement on a pooled client (autocommit): never run it inside a transaction of yours, which the
 * unique violation would abort. (`ON CONFLICT DO NOTHING RETURNING` reads the same on Postgres, but pg-mem, which the
 * tests use, returns the row on a conflict too.)
 *
 * Works with any client whose `query(text, values)` rejects with the SQLSTATE as `code`: `pg`'s `Pool` or `Client`, or
 * pg-mem's adapter.
 */
import type { CantonPrivyReplayStore } from "@fairmint/canton-privy-sdk/server";

/** The part of a Postgres client the store uses. */
export interface PostgresQueryable {
  query(
    text: string,
    values?: readonly unknown[],
  ): Promise<{ readonly rows: unknown[] }>;
}

/** The default table: create it once, with your migrations ({@link replayClaimsTableSql}). */
export const DEFAULT_REPLAY_TABLE = "canton_privy_replay_claims";

/** Postgres's SQLSTATE for a unique violation. */
const UNIQUE_VIOLATION = "23505";

/** The table's DDL. Claims are kept for good: a claim must not lapse while the payload could still be accepted. */
export function replayClaimsTableSql(table = DEFAULT_REPLAY_TABLE): string {
  return `CREATE TABLE IF NOT EXISTS ${quoteIdentifier(table)} (
  operation_id text PRIMARY KEY,
  claimed_at timestamptz NOT NULL DEFAULT now()
)`;
}

/**
 * `shared: true` tells the backend that a first claim proves the operation was never submitted. Set it only when every
 * condition of docs/replay-stores.md ("When to set `shared: true`") holds; left out, the store does not claim it.
 */
export function createPostgresReplayStore(
  client: PostgresQueryable,
  options: { readonly table?: string; readonly shared?: true } = {},
): CantonPrivyReplayStore {
  const table = quoteIdentifier(options.table ?? DEFAULT_REPLAY_TABLE);
  return {
    ...(options.shared === true ? { shared: true as const } : {}),
    async claim({ operationId }) {
      try {
        await client.query(`INSERT INTO ${table} (operation_id) VALUES ($1)`, [
          operationId,
        ]);
      } catch (error) {
        if (sqlState(error) === UNIQUE_VIOLATION) return false;
        throw error;
      }
      return true;
    },
    async isClaimed({ operationId }) {
      const result = await client.query(
        `SELECT 1 FROM ${table} WHERE operation_id = $1`,
        [operationId],
      );
      return result.rows.length > 0;
    },
  };
}

function sqlState(error: unknown): unknown {
  return typeof error === "object" && error !== null && "code" in error
    ? error.code
    : undefined;
}

/** A table name as a quoted identifier; only plain names are accepted. */
function quoteIdentifier(name: string): string {
  if (!/^[a-z_][a-z0-9_]{0,62}$/u.test(name)) {
    throw new Error(
      "The replay table name must be a plain lowercase SQL identifier.",
    );
  }
  return `"${name}"`;
}
