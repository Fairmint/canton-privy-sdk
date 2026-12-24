# Outcomes

What to do after a transaction fails, and above all when nobody knows whether it executed. Read it before your app moves
anything of value.

```mermaid
flowchart TD
    E[The request rejected] --> O{"error.outcome"}
    O -->|not-submitted| N["Nothing was sent.<br/>It can be prepared again."]
    O -->|rejected| R["The ledger refused it.<br/>It did not execute."]
    O -->|unknown| U["It may have executed.<br/>Do not send it again."]
    U --> L["Look it up on the ledger"]
    L -->|found| D["It executed: check it, then deliver"]
    L -->|"not found, and past its expiry"| N
    L -->|"cannot tell yet"| L
```

## Handling an error

Every error carries an `outcome` ([errors.md](errors.md)):

- `not-submitted`: this call submitted nothing. Preparing again is safe, unless an earlier send of the same payment is
  still `unknown`.
- `rejected`: the ledger refused this submission, and it did not execute. The same exception applies: an earlier send
  that did execute may be the cause, having spent the contracts.
- `unknown`: the ledger may have executed it. Never send it again before you looked it up.

In the page:

<!-- docs-typecheck: prelude
import type { DappClient } from "@canton-network/dapp-sdk";
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
declare const dapp: DappClient, transferCommand: Cip103Command, paymentId: string;
declare function showDone(): void;
declare function showPending(paymentId: string): void; -->

```ts
import {
  CantonProviderError,
  isCantonPrivyUserRejection,
} from "@fairmint/canton-privy-sdk";

try {
  await dapp.prepareExecuteAndWait({
    commandId: paymentId,
    commands: [transferCommand],
  });
  showDone();
} catch (error) {
  if (isCantonPrivyUserRejection(error)) {
    // The user said no. Not a failure.
  } else if (
    error instanceof CantonProviderError &&
    error.outcome !== "unknown"
  ) {
    throw error; // This send did not execute: show it, and let the user try again.
  } else {
    showPending(paymentId); // Your server finds out (below). Offer no "try again" yet.
  }
}
```

Every code and field: [Errors](errors.md).

## Never pay twice

An execute whose answer was lost, or that the participant could not settle in time, ends as -32002: the transaction may
have executed. The same is true when the page closes after the user approved. Sending the payment again then can pay
twice, and nothing in the SDK stops it: preparing the same `commandId` again makes a new operation, and the ledger
refuses a repeated `commandId` for a short time only (10 minutes with the default `ttlMs`).

So keep one row per payment, saved before anyone can sign, and let the ledger close it. Give each payment its own
`commandId`, and never a second one. Store it with your order, together with the contracts the payment spends (a
transfer's `inputHoldingCids`): you need both to send it again and to settle it by hand. The row then says what you may
do:

| The payment's row | Means                              | What to do                                                                                                             |
| ----------------- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Has an `updateId` | It executed.                       | Check what the transaction did (below), then deliver.                                                                  |
| Open              | Unknown.                           | Send nothing, look again. Alert when it stays open minutes past `expiresAt`. Never delete it because the lookup fails. |
| None              | Nothing sent under it can execute. | It may be sent, or sent again: the same `commandId` and the same input contracts.                                      |

### The code

It is in [`examples/outcome-lookup`](../examples/outcome-lookup/): copy `attempts.ts` and `postgres.ts`, and create
the table. Then connect them:

<!-- docs-typecheck: prelude
import type { CantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import type { CantonLedgerApi, CantonPrivyOrganization, CantonPrivyOrganizationTicket, PrivyServerWalletPolicy } from "@fairmint/canton-privy-sdk/server";
import { recordAttempt, recordPrepared, settleAttempt } from "../../examples/outcome-lookup/attempts.js";
import { postgresAttempts, type PostgresQueryable } from "../../examples/outcome-lookup/postgres.js";
declare const pool: PostgresQueryable, org: CantonPrivyOrganization;
declare const proposal: Extract<Parameters<CantonPrivyOrganization["propose"]>[0], { kind: "transaction" }>;
declare function handleCanton(request: Request): Promise<Response>;
declare function ledgerApi(): CantonLedgerApi;
declare function isTreasuryPayout(intent: CantonPrivySigningIntent): boolean;
declare function saveTicket(ticket: CantonPrivyOrganizationTicket): Promise<void>;
-->

```ts
const attempts = postgresAttempts(pool);

// User wallets: mount this instead of handleCanton. Without a saved row, the page gets nothing to sign.
export async function handleCantonRecorded(request: Request) {
  return recordPrepared(await handleCanton(request), ledgerApi(), attempts);
}

// Server wallets: in the wallet's policy. A throw refuses the signature.
export const authorize: PrivyServerWalletPolicy["authorize"] = async (
  intent,
) => {
  if (intent.kind !== "party" && !isTreasuryPayout(intent)) {
    return { allow: false, reason: "Not a treasury payout." };
  }
  if (intent.kind === "transaction") {
    await recordAttempt(ledgerApi(), attempts, intent.prepared);
  }
  return { allow: true, decisionId: crypto.randomUUID() };
};

// Organizations: before you save the ticket or show it to a member.
const ticket = await org.propose(proposal);
if (ticket.kind === "transaction") {
  await recordAttempt(ledgerApi(), attempts, ticket.prepared);
}
await saveTicket(ticket);

// A job, every minute, and when the page asks. One lookup that fails never stops the others: its row stays open.
export async function settleOpenAttempts() {
  for (const attempt of await attempts.open()) {
    await settleAttempt(ledgerApi(), attempts, attempt).catch(console.error);
  }
}
```

<details>
<summary><b>How it decides</b></summary>

- **It executed** when the party's transactions since the row was saved include its `commandId`.
- **It never will** when it is not among them and the participant has processed its synchronizer past `expiresAt`. The
  participant says so in an `OffsetCheckpoint`. Your server's clock does not count: the participant may be behind.
- **Anything else is unknown**, and the row stays open. On a participant without traffic it can stay open for hours: any
  transaction it processes after `expiresAt` lets the job close it.
- **When the user asks to sign again**, the row is looked up first. A user who declined may sign again at once: should
  both be sent, the ledger refuses the second as a duplicate. After `expiresAt`, only a final answer allows a new
  signature. Under hashing scheme V2 (not the default), and for a standalone signer, only a final answer ever does: the
  first could execute when the ledger no longer sees a duplicate. The ledger looks for duplicates of one participant
  user, so every server that sends a payment must have the same `userId`.

These rules follow Canton's documentation and source. An opt-in CI job runs them against a LocalNet participant (step 7
of [`localnet-smoke.ts`](../examples/devnet-reference/scripts/localnet-smoke.ts)), not on DevNet or MainNet. Before you
rely on them, check on your participant that the row of a declined payment goes away soon after its `expiresAt`.

</details>

### What it cannot do for you

- **`executed` proves that a transaction ran, not that you were paid.** The page chooses the `commandId` and the commands.
  Check the amount and the receiver in the ledger's own data: the transaction by its `updateId`, or what your own party
  received.
- **A new `commandId` is a new payment.** The ledger cannot tell that it repeats the first. Every `org.propose` makes a
  new one: propose the same action again only when the first ticket's row is gone, or `org.status` answered `rejected`,
  `expired` or `failed`. Reusing the input contracts (a transfer's `inputHoldingCids`) is a second guard: the first
  transaction spent them if it executed.
- **Read from the participant that executed.** Offsets are its own. Before you replace it or restore it from a backup,
  settle every open row. After a crash there is no "before": stop the job, refuse every payment, and settle the open rows
  by hand. A restored participant may have forgotten the first payment, so neither the lookup nor the ledger's refusal of
  duplicates protects you.
- **To settle a row by hand**, as you also must when the participant pruned past its start, find out whether the payment
  executed. Ask the receiver, or look on a participant that has the history for the transaction that spent the payment's
  input contracts. If it executed, set the row's `update_id`. Delete the row only when another payment spent them, or
  when they are still active on a participant that has processed a transaction later than `expiresAt`. If the payment
  spends no contract, look for what it would have created, on a participant that hosts the receiver, has the history
  since the row was saved, and has processed a transaction later than `expiresAt`. Delete the row only when it is not
  there.
- **To cancel a payment**, first make your server refuse its `commandId`, then wait until its row is gone. A page left
  open can still send it.
- **`DUPLICATE_COMMAND`** as `cantonErrorId` means an earlier one was accepted, and `SUBMISSION_ALREADY_IN_FLIGHT` that one
  is on its way: the job finds it.

Creating a party is safe to repeat: the same key and hint give the same party, so call `connect` or `onboard` again.
