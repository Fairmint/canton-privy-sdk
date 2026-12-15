# Replay stores

A replay store records which prepared operations were already submitted, so a signed operation executes at most once.
Pass one to `createCantonPrivyServer` as `replayStore`. Read this to choose a store for your deployment or to write
one.

```ts
interface CantonPrivyReplayStore {
  claim(input: { operationId: string }): Promise<boolean>;
  isClaimed?(input: { operationId: string }): Promise<boolean>;
}
```

Rules for a store:

- `claim` answers exactly `true` the first time an operation ID is claimed, and exactly `false` every time after.
- When the store cannot answer, `claim` rejects. It never answers a `true` or `false` it did not record. The backend
  then answers -32002 (outcome unknown), since the claim may have been recorded before the failure.
- Keep claims for good, or at least as long as the ledger could still accept the payload. The signature covers only the
  payload, and a token issued later for the same payload has the same operation ID.

`isClaimed`:

- It is read-only, and answers exactly `true` or `false`. Any other answer, or a rejection, is never read as
  unclaimed: the approval is refused before relay, and `execute` and `allocateParty` of the operation are refused
  (-32603, nothing submitted).
- The organization functions use it to report an already-claimed operation at once instead of `pending`.
- It is optional, except for members' signature approvals of an organization's transaction or party. Without it those
  approvals are refused before anything is relayed (approve with an access token instead).

Organization operations also claim keys the backend derives from the operation's claim key: the hold and the decision
of each signature approval (`<claim key>:attribution:hold:<attempt>:<user>` and `…:attribution:done:<attempt>:<user>`)
and a recorded misattribution (`<claim key>:attribution:mismatch`). Treat them as opaque claims. A durable store keeps
them at least until the operation expires: a lost hold or mismatch could let a misattributed approval execute.

## When you need a shared store

The default is an in-memory store, which covers one process only.

| Deployment                                                    | What you need                                                                                                                                                                                           |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| One long-lived process, built-in ledger port                  | The default is enough. Across restarts the participant's command deduplication, which the built-in port always sends, is the guard.                                                                     |
| Several instances (serverless functions, containers)          | The ledger's deduplication still guards each execute. A shared store also makes every instance refuse a replay before the ledger, and makes a policy refusal's `submitted: false` at `execute` certain. |
| A ledger port of your own that does not forward deduplication | A shared, durable store. Without it, nothing stops a replay on another instance.                                                                                                                        |
| Organization wallets (`organization` option)                  | Required: one durable store shared by every instance. Without `replayStore`, `createCantonPrivyServer` throws.                                                                                          |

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

`makeStore` may be called several times per case and may be async. Every store it returns must share one backing
state, as a deployment's instances do: a new client of the same database, not a new database. Each case uses fresh
random operation IDs, so the stores may share a table or keyspace with earlier runs.

## Recipes

`examples/devnet-reference/replay/` has two durable stores. Each passes the kit, on pg-mem and ioredis-mock in CI. Copy
them into your application; they are examples, not part of the package.

### Postgres (`postgres.ts`)

- One row per claimed operation, never deleted: `operation_id text PRIMARY KEY` (`replayClaimsTableSql()` gives the
  DDL; run it with your migrations).
- `claim` is a plain `INSERT`. Of any number of racing inserts exactly one succeeds (`true`); every other fails with a
  unique violation (SQLSTATE 23505, `false`). Any other failure rejects.
- Run the claim in autocommit, on a pooled client, never inside a transaction of yours: the unique violation would
  abort that transaction.
- Works with any client whose `query(text, values)` rejects with the SQLSTATE as `code` (`pg`'s `Pool` or `Client`).

### Redis (`redis.ts`)

- `SET <prefix><operationId> 1 NX`, with no expiry. Redis runs each command atomically, so exactly one racing claim
  answers `OK`.
- Never set `EX` or `PX` on these keys, and use a `maxmemory-policy` that never evicts them: `noeviction`, or a
  `volatile-*` policy (these keys have no TTL, so a `volatile-*` policy does not evict them).
- Use a Redis with persistence (AOF or RDB) that your deployment treats as durable. A claim lost on restart lets a
  replay through to the ledger, where deduplication is then the only guard.
- Works with ioredis (`set(key, value, "NX")` and `exists(key)`).
