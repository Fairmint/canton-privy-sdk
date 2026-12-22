/**
 * The attempts table on Postgres. Works with `pg`'s `Pool` or `Client`, or any client whose `query(text, values)`
 * answers `{ rows }`.
 */
import type { Attempt, AttemptStore } from "./attempts.js";

export interface PostgresQueryable {
  query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }>;
}

/** Create it once, with your migrations. */
export const ATTEMPTS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS canton_attempts (
  party_id text NOT NULL,
  command_id text NOT NULL,
  operation_id text NOT NULL,
  synchronizer_id text NOT NULL,
  begin_exclusive bigint NOT NULL,
  expires_at timestamptz NOT NULL,
  deduplicated boolean NOT NULL,
  update_id text,
  PRIMARY KEY (party_id, command_id)
)`;

export interface PostgresAttemptStore extends AttemptStore {
  /** Every open row, for the job that settles them. */
  open(): Promise<Attempt[]>;
}

export function postgresAttempts(
  client: PostgresQueryable,
): PostgresAttemptStore {
  return {
    async find(partyId, commandId) {
      const { rows } = await client.query(
        "SELECT * FROM canton_attempts WHERE party_id = $1 AND command_id = $2",
        [partyId, commandId],
      );
      return rows.map(attemptOf)[0];
    },
    async save(attempt) {
      const { rows } = await client.query(
        `INSERT INTO canton_attempts (party_id, command_id, operation_id, synchronizer_id, begin_exclusive, expires_at, deduplicated)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (party_id, command_id) DO UPDATE SET
  operation_id = EXCLUDED.operation_id,
  begin_exclusive = LEAST(canton_attempts.begin_exclusive, EXCLUDED.begin_exclusive),
  expires_at = GREATEST(canton_attempts.expires_at, EXCLUDED.expires_at)
WHERE canton_attempts.update_id IS NULL AND canton_attempts.synchronizer_id = EXCLUDED.synchronizer_id
  AND canton_attempts.deduplicated AND EXCLUDED.deduplicated
RETURNING command_id`,
        [
          attempt.partyId,
          attempt.commandId,
          attempt.operationId,
          attempt.synchronizerId,
          attempt.beginExclusive,
          attempt.expiresAt,
          attempt.deduplicated,
        ],
      );
      return rows.length > 0;
    },
    async setExecuted({ partyId, commandId }, updateId) {
      await client.query(
        "UPDATE canton_attempts SET update_id = $3 WHERE party_id = $1 AND command_id = $2",
        [partyId, commandId, updateId],
      );
    },
    async remove({ partyId, commandId, expiresAt }) {
      await client.query(
        `DELETE FROM canton_attempts
WHERE party_id = $1 AND command_id = $2 AND expires_at = $3 AND update_id IS NULL`,
        [partyId, commandId, expiresAt],
      );
    },
    async open() {
      const { rows } = await client.query(
        "SELECT * FROM canton_attempts WHERE update_id IS NULL ORDER BY expires_at",
      );
      return rows.map(attemptOf);
    },
  };
}

/** Drivers answer a `bigint` as a string and a `timestamptz` as a `Date`. */
function attemptOf(row: unknown): Attempt {
  const value = row as Record<string, string | null> & {
    readonly expires_at: string | Date;
    readonly deduplicated: boolean | number | string;
  };
  return {
    partyId: value["party_id"]!,
    commandId: value["command_id"]!,
    operationId: value["operation_id"]!,
    synchronizerId: value["synchronizer_id"]!,
    beginExclusive: Number(value["begin_exclusive"]),
    expiresAt: new Date(value.expires_at).toISOString(),
    // `pg` answers a boolean. Other drivers may answer 1 or text; anything unknown is the safe value.
    deduplicated: [true, 1, "t", "true"].includes(value.deduplicated),
    ...(value["update_id"] !== null ? { updateId: value["update_id"]! } : {}),
  };
}
