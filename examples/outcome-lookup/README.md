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
  and V4 close it within a minute or two. Under V2 a delayed first execute can also land after a second one, when the
  ledger no longer sees a duplicate (10 minutes by default), and the payment is made twice. Use V3, or give both the
  same input contracts: the ledger then refuses the later one, because they are spent. If the payment spends no
  contract, do not sign again until its row is gone.
- **On a ledger without traffic**, such as an idle LocalNet, a row can stay open until the participant processes
  something new. Any other transaction will do.

The [tests](../../test/unit/examples/outcome-lookup.test.ts) run it against the SDK's server and a fake participant: a
lost answer, a participant that fell behind, was pruned or was replaced by one with a shorter ledger, and the payments
that may be sent again.
`npm run examples:typecheck`, at the repository root, checks the types.
