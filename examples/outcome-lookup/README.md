# Never pay twice: record and look up

An execute whose answer was lost may have moved the money. This example keeps one row per payment, saved before anyone
can sign, and asks the ledger what became of it. Why, and what each row allows:
[When the outcome is unknown](../../docs/integration-guide.md#when-the-outcome-is-unknown).

- [`attempts.ts`](attempts.ts): `recordAttempt` before a signature, `recordPrepared` for the SDK's route, `settleAttempt`
  for a job, and `findOutcome`, the lookup itself.
- [`postgres.ts`](postgres.ts): the table and its statements. For another database, implement `AttemptStore`.

Copy both files into your server. They need only `@fairmint/canton-privy-sdk`. The guide shows how to connect them to a
user's, a server's and an organization's wallet.

- **Hashing scheme V2** signs no expiry, so a row that never executed stays open for 25 hours after it. V3, the default,
  and V4 close it within a minute or two.
- **On a ledger without traffic**, such as an idle LocalNet, a row can stay open until the participant processes
  something new. Any other transaction will do.

The [tests](../../test/unit/examples/outcome-lookup.test.ts) run it against the SDK's server and a fake participant: a
lost answer, a participant that fell behind, was pruned or was replaced, and the payments that may be sent again.
`npm run examples:typecheck`, at the repository root, checks the types.
