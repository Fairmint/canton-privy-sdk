# Never pay twice: record and look up

An execute whose answer was lost may have moved the money. This example keeps one row per payment, saved before anyone
can sign, and asks the ledger what became of it. Why, and what each row allows:
[When the outcome is unknown](../../docs/integration-guide.md#when-the-outcome-is-unknown).

- [`attempts.ts`](attempts.ts): `recordAttempt` before a signature, `recordPrepared` for the SDK's route, `settleAttempt`
  for a job, and `findOutcome`, the lookup itself.
- [`postgres.ts`](postgres.ts): the table and its statements. For another database, implement `AttemptStore`.

Copy both files into your server. They need only `@fairmint/canton-privy-sdk`. The guide shows how to connect them to a
user's, a server's and an organization's wallet.

- **Signing again while a row is open** (the user declined, then changed their mind) is allowed only for transactions the
  SDK's server prepared under hashing scheme V3 (the default) or V4. The server sends each with a deduplication period
  longer than it can live, so the ledger refuses whichever comes second. That holds within one participant user: give
  every server that shares the table the same `userId`, and change it only when no row is open. A ledger port of your
  own must forward the period. If yours cannot, set `deduplicated` to `false` in `recordAttempt`.
- **Under hashing scheme V2, and for a standalone signer**, no other transaction may be signed until the row is gone: the
  first could land after the ledger stopped looking for duplicates, and the payment would be made twice. For a
  standalone signer that includes signing the same transaction again after Privy failed: whether your code already sent
  it is not in the row.
- **How long a row stays open** when nothing executed: a minute or two past the expiry under V3 and V4. V2 signs no
  expiry, nor does a transaction a standalone signer gets without a max record time: 25 hours. So set a short max record
  time when you prepare for a standalone signer.
- **On a ledger without traffic**, such as an idle LocalNet, a row can stay open until the participant processes
  something new. Any other transaction will do.

The [tests](../../test/unit/examples/outcome-lookup.test.ts) run it against the SDK's server and a fake participant: a
lost answer, a participant that fell behind, was pruned or was replaced by one with a shorter ledger, and the payments
that may be sent again. The [LocalNet smoke](../devnet-reference/README.md) runs `attempts.ts` against a real
participant, under V3: a lost answer, two signed transactions, and one that was never sent.
`npm run examples:typecheck`, at the repository root, checks the types.
