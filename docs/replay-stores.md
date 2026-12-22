# Replay stores

A replay store records which prepared operations were already submitted, so a signed operation executes at most once.
Pass one to `createCantonPrivyServer` as `replayStore`. Read this to choose a store for your deployment or to write
one.

```ts
interface CantonPrivyReplayStore {
  readonly claim: (input: { readonly operationId: string }) => Promise<boolean>;
  readonly isClaimed?: (input: {
    readonly operationId: string;
  }) => Promise<boolean>;
  readonly shared?: true;
}
```

A claim covers one prepared operation, not a payment. Preparing the same `commandId` again gives a new operation, which
no earlier claim refuses. Before you send a payment again, follow
[When the outcome is unknown](integration-guide.md#when-the-outcome-is-unknown).

**`claim`** answers exactly `true` the first time an operation ID is claimed, and exactly `false` every time after.

- When the store cannot answer, `claim` rejects. It never answers a `true` or `false` it did not record. The backend
  then answers -32002 (outcome unknown), since the claim may have been recorded before the failure.
- Keep claims for good, or at least as long as the ledger could still accept the payload. The signature covers only the
  payload, and a token issued later for the same payload has the same operation ID.

**`isClaimed`** is read-only, and answers exactly `true` or `false`. It is optional, but give every shared store one:

- Members' signature approvals of an organization's transaction or party need it. Without it they are refused before
  anything is relayed (approve with an access token instead). When it fails or answers anything else, the approval,
  `execute` and `allocateParty` are refused with nothing submitted (-32603).
- The organization functions report an already claimed operation at once instead of `pending`.
- `execute` reads it before it refuses an operation the server's settings no longer fit (another hashing scheme, an
  external call no longer allowed), or an organization's operation for any reason. Already claimed, or no clear
  answer, is -32002. When the settings no longer fit, so is a store without `isClaimed`, and (except for an
  organization's operation) one without `shared: true`: the server may have executed the operation before its settings
  changed. Any other refusal of an organization's operation, without `isClaimed`, says nothing was submitted, although
  an earlier send may have executed.

**`shared: true`** tells the backend that a first claim proves the operation was never submitted
([below](#when-to-set-shared-true)).

Treat every operation ID as an opaque string. For organizations the backend also claims keys derived from an
operation's (`<claim key>:attribution:...`), which record how a signature approval was attributed. A lost one could let
a misattributed approval execute.

## When you need a shared store

The default is an in-memory store, which covers one process only.

| Deployment                                                    | What you need                                                                                                                       |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| One long-lived process, built-in ledger port                  | The default is enough. Across restarts the participant's command deduplication, which the built-in port always sends, is the guard. |
| Several instances (serverless functions, containers)          | A shared, durable store, so every instance refuses a replay before the ledger. The ledger's deduplication is the second guard.      |
| A ledger port of your own that does not forward deduplication | A shared, durable store. Without it, nothing stops a replay on another instance.                                                    |
| Organization wallets (`organization` option)                  | Required: one durable store shared by every instance. Without `replayStore`, `createCantonPrivyServer` throws.                      |

## When to set `shared: true`

`execute` asks the command policy again. When the policy refuses there (you turned a rule off after the user signed),
the backend claims the operation, so it can never run, and answers:

| Store                                 | The caller gets                                                                                   |
| ------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Without `shared` (the in-memory too)  | -32002, outcome unknown: another instance, or this one before a restart, may have run it already. |
| With `shared: true`, on a first claim | The refusal itself with `submitted: false`: preparing again is safe.                              |

The same rule decides the answer when the server
[cannot get its access token for an execute](ledger-clients.md#when-the-access-token-fails).

Set it only when all of these hold. A wrong `shared: true` reports an executed operation as not submitted, and a user
who then tries again pays twice.

- Every instance uses this store.
- Claims survive restarts and failovers. A replica that receives writes asynchronously can lose the newest ones.
- It holds every claim whose payload the ledger could still accept. When you move from another store, the in-memory
  default included, copy its claims or leave `shared` unset. Waiting is no substitute: an operation ID names a payload,
  and a token issued later for the same payload has the same one.
- The server's `audience` did not change. It is part of the operation ID, so a change hides every earlier claim: leave
  `shared` unset for as long as the ledger could accept a payload signed under the old one.

## Recipes

Copy one into your application. Both pass [the conformance kit](#the-conformance-kit).
[`examples/devnet-reference/replay`](../examples/devnet-reference/replay) has versions with a configurable table and key
prefix, tested in CI.

### Postgres

```sql
CREATE TABLE IF NOT EXISTS canton_privy_replay_claims (
  operation_id text PRIMARY KEY,
  claimed_at timestamptz NOT NULL DEFAULT now()
);
```

```ts
import type { CantonPrivyReplayStore } from "@fairmint/canton-privy-sdk/server";

/** `pg`'s `Pool`, or any client that rejects with the SQLSTATE as `code`. */
interface Queryable {
  query(text: string, values: unknown[]): Promise<{ rows: unknown[] }>;
}

export function createPostgresReplayStore(
  pool: Queryable,
): CantonPrivyReplayStore {
  return {
    shared: true, // only when every condition above holds; else leave this line out
    async claim({ operationId }) {
      try {
        await pool.query(
          "INSERT INTO canton_privy_replay_claims (operation_id) VALUES ($1)",
          [operationId],
        );
        return true;
      } catch (error) {
        // 23505, unique violation: already claimed. Any other failure must reject.
        if ((error as { code?: unknown } | null)?.code === "23505")
          return false;
        throw error;
      }
    },
    async isClaimed({ operationId }) {
      const { rows } = await pool.query(
        "SELECT 1 FROM canton_privy_replay_claims WHERE operation_id = $1",
        [operationId],
      );
      return rows.length > 0;
    },
  };
}
```

- Of any number of racing inserts exactly one succeeds. Every other gets the unique violation.
- Pass a pool, never a client inside a transaction of yours: the unique violation would abort that transaction, and a
  rollback would lose the claim.
- Read and write the primary. `isClaimed` on a lagging replica can miss a claim.
- Never delete rows.

### Redis

```ts
import type { CantonPrivyReplayStore } from "@fairmint/canton-privy-sdk/server";

/** The part of an ioredis client the store uses. */
interface RedisClient {
  set(key: string, value: string, mode: "NX"): Promise<"OK" | null>;
  exists(key: string): Promise<number>;
}

export function createRedisReplayStore(
  redis: RedisClient,
): CantonPrivyReplayStore {
  const key = (operationId: string) => `canton-privy:replay:${operationId}`;
  return {
    shared: true, // only when every condition above holds; else leave this line out
    async claim({ operationId }) {
      return (await redis.set(key(operationId), "1", "NX")) === "OK";
    },
    async isClaimed({ operationId }) {
      return (await redis.exists(key(operationId))) === 1;
    },
  };
}
```

- Redis runs each command atomically, so exactly one racing claim answers `OK`.
- Never set `EX` or `PX` on these keys, and use a `maxmemory-policy` that never evicts them: `noeviction`, or a
  `volatile-*` policy (these keys have no TTL).
- Turn persistence on. Only the append-only file with `appendfsync always` keeps every acknowledged claim through a
  crash. With `everysec` or snapshots, or a failover to a replica, the newest claims can be lost: leave `shared` unset.

## The conformance kit

`cantonPrivyReplayStoreContract(makeStore, { describe, it, expect })` (`/server`) registers the contract as test cases
in your test framework. Vitest's and Jest's `describe`, `it` and `expect` fit as they are.

<!-- docs-typecheck: prelude
import type { CantonPrivyReplayStore } from "@fairmint/canton-privy-sdk/server";
declare class Pool {}
declare function createPostgresReplayStore(pool: Pool): CantonPrivyReplayStore;
-->

```ts
import { cantonPrivyReplayStoreContract } from "@fairmint/canton-privy-sdk/server";
import { describe, expect, it } from "vitest";

cantonPrivyReplayStoreContract(() => createPostgresReplayStore(new Pool()), {
  describe,
  it,
  expect,
});
```

It checks:

- claim-once, per operation ID;
- a single winner among concurrent claims of one operation ID, through one store and across several stores;
- `isClaimed`, when the store has it: `false` before the claim, `true` after, and it never claims;
- through a real backend: a signed submission is accepted once, a replay is -32002, and a claim the store fails to
  answer is -32002 too.

It cannot check that claims survive a restart or that every instance uses the store: those stay yours to ensure.

`makeStore` may be called several times per case and may be async. Every store it returns must share one backing
state, as a deployment's instances do: a new client of the same database, not a new database. Each case uses fresh
random operation IDs, so the stores may share a table or keyspace with earlier runs.

## Telling an outage from a replay

A replayed operation and a store that is down both answer -32002, because the caller must do the same in both cases:
look the outcome up. The server's `onError` tells them apart. Its event's `cause` is a `CantonPrivyError` with code
`STATE_CONFLICT`. When the store failed, that error has a `cause` of its own, the store's error. For a replay it has
none.
