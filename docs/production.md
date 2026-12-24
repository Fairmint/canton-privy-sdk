# Production settings

Settings to choose before real users arrive. Each section stands alone.

| You want to                                             | Read                                                                |
| ------------------------------------------------------- | ------------------------------------------------------------------- |
| Stop a user from creating party after party             | [One party per user](#one-party-per-user)                           |
| Serve users on a participant with over 10,000 parties   | [A participant with many parties](#a-participant-with-many-parties) |
| Have other operators also host or confirm your parties  | [Parties on several participants](#parties-on-several-participants) |
| Bound how long a request or an approval may take        | [Deadlines](#deadlines)                                             |
| Bound what one caller may cost you                      | [Rate limits](#rate-limits)                                         |
| Replace the server's `secret` without refusing anything | [Rotate the binding secret](#rotate-the-binding-secret)             |
| Move to another Canton hashing scheme                   | [Change the hashing scheme](#change-the-hashing-scheme)             |

Going to MainNet: the [checklist](mainnet-checklist.md) lists these with everything else. Every option:
[Configuration](configuration.md).

## One party per user

A key can have many parties, and each costs traffic. `policy.party.allow` defaults to allowing every caller who passes
`writes`, so set a limit. Keep one row per user, unique on the user ID, and reserve it before the ledger call:

<!-- docs-typecheck: prelude
import type { PrivyVerifiedCaller } from "@fairmint/canton-privy-sdk/privy-node";
declare const parties: {
  find(userId: string): Promise<string | undefined>;
  claim(userId: string, partyId: string): Promise<string>;
};
-->

```ts
import {
  CantonPrivyPartyRefusedError,
  type CantonPrivyPolicy,
} from "@fairmint/canton-privy-sdk/server";

// policy: { writes, account, commands, party }
const party: CantonPrivyPolicy<PrivyVerifiedCaller>["party"] = {
  // Early: refuses before the user is asked to sign.
  allow: async ({ caller, account }) => {
    const stored = await parties.find(caller.subject);
    return stored === undefined || stored === account.partyId;
  },
  // Binding: claim inserts the row unless the user has one, and returns the row's party.
  allocate: async ({ caller, partyId, allocate }) => {
    if ((await parties.claim(caller.subject, partyId)) !== partyId) {
      throw new CantonPrivyPartyRefusedError("You already have a party.", {
        reason: "already-has-party",
      });
    }
    await allocate();
  },
  // Also records a party the user created before you kept this table.
  onAllocated: async ({ caller, partyId }) => {
    await parties.claim(caller.subject, partyId);
  },
};
```

- `allow` alone is not a limit: two requests at once both pass it. The unique row is.
- Keep the row when `allocate()` fails: the party may exist, and a retry gives the same party ID.
- For a limit of n, claim one of n numbered rows per user.
- To limit who may create a party at all, check your own rule in `allow` too, such as a KYC state.
- Give the stored party to the page as `partyPolicy.storedPartyId` ([returning users](integration-guide.md#returning-users)).

## A participant with many parties

`onboard` and `connect` look for the user's party in the participant's whole party list, because the participant cannot
search by key. The defaults read 10,000 parties in at most 10 seconds. Past either bound the list is incomplete, and
both may refuse with `STATE_CONFLICT`, unless you pass a `partyHint`, rather than create a second party.

- Raise the bounds with [`partyListing`](configuration.md#partylisting). The user waits for the listing.
- Or store each user's party and pass it (`partyPolicy.storedPartyId`, or `onboard({ partyHint })`): the SDK then looks
  up that party alone.

## Parties on several participants

By default a party is hosted on your server's participant alone. `partyHosting` creates it on several, so that other
operators also see, or must also confirm, the party's transactions.

This option has not been tested on a live network with several hosts. Run the whole path on DevNet before you rely on it.

<!-- docs-typecheck: prelude
declare const OWN_PARTICIPANT: string;
declare const SECOND_PARTICIPANT: string;
declare const THIRD_PARTICIPANT: string;
-->

```ts
import type { CantonPartyHosting } from "@fairmint/canton-privy-sdk";

// createCantonPrivyServer({ ..., partyHosting })
const partyHosting: CantonPartyHosting = {
  // The complete list, your own participant included. Each is a full UID: name::1220…
  participants: [
    { participantUid: OWN_PARTICIPANT, permission: "CONFIRMATION" },
    { participantUid: SECOND_PARTICIPANT, permission: "CONFIRMATION" },
    { participantUid: THIRD_PARTICIPANT, permission: "OBSERVATION" },
  ],
  confirmationThreshold: 2,
};
```

- `confirmationThreshold` has no default. At 1, any one confirming host can confirm for the party alone. At the number of
  confirming hosts, every one of them must be up for the party to transact.
- The user sees every host and the threshold before signing. The backend refuses a topology that differs from the option
  in any host, permission or threshold.
- One topology transaction fits about 30 hosts with names of a usual length, and about 10 with the longest ones.

**The other hosts accept the party themselves.** Signing is the user's part. Each other operator then accepts the same
party on their own participant. This SDK never contacts another participant, and does not tell the operators. Your
server gets what they need here:

```ts
import type { PrivyVerifiedCaller } from "@fairmint/canton-privy-sdk/privy-node";
import {
  CantonPrivyPartyOutcomeUnknownError,
  type CantonPrivyPolicy,
  type CantonPrivySignedPartyTopology,
} from "@fairmint/canton-privy-sdk/server";

declare function tellOperators(
  partyId: string,
  topology: CantonPrivySignedPartyTopology,
): Promise<void>; // yours

// policy: { writes, account, commands, party }
const party: CantonPrivyPolicy<PrivyVerifiedCaller>["party"] = {
  allocate: async ({ partyId, allocate }) => {
    try {
      const allocation = await allocate();
      if (allocation.outcome === "pending") {
        await tellOperators(partyId, allocation.signedTopology);
      }
    } catch (error) {
      // Your participant may have accepted it. An organization's hook does not run again for this proposal.
      if (error instanceof CantonPrivyPartyOutcomeUnknownError) {
        await tellOperators(partyId, error.signedTopology);
      }
      throw error;
    }
  },
};
```

<details>
<summary><b>What each operator submits</b></summary>

Each operator submits the same signed topology to their own participant, with their own credentials:
`POST /v2/parties/external/allocate` (`allocateExternalParty` in `@fairmint/canton-node-sdk`), with

- `synchronizer`: `synchronizerId`
- `onboardingTransactions`: one `{ transaction }` for each of `topologyTransactions`
- `multiHashSignatures`: one `{ format: "SIGNATURE_FORMAT_RAW", signature: signatureBase64, signedBy:
publicKeyFingerprint, signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519" }`

It holds no secret and names every host, so an operator can check the party, hosts and threshold before submitting it.
An operator who has only the party ID can instead authorize the pending proposal from the Canton console.

</details>

**Until they have, connecting fails with a pending error.** Its `code` is `LEDGER_OUTCOME_UNKNOWN` (`rpcCode` -32002), and
its `safeContext.partyPending` is `true`:

> The party is signed and waiting for its other hosts to accept. Connect again once they have.

Nothing was lost. `policy.party.onAllocated` does not run yet, so do not treat the user as connected. A row you
reserved in `policy.party.allocate` stays. Connect again with the same `partyHint`: the part before `::` in the error's `safeContext.partyId`. Once the last host has
accepted, that finds the party, `onAllocated` runs with outcome `recovered`, and nothing is signed again. A user who
connects earlier is asked to sign the same party again, which is harmless
(`demo/scripts/localnet-party-hosting.ts` runs all of this on two LocalNet participants). Without the hint, and without the party in `partyPolicy.storedPartyId`, connecting creates a second
party under the default name.

<details>
<summary><b>Rules and edge cases</b></summary>

- **Transactions go through one participant.** Your server's participant prepares and executes all of them, also when it
  only observes the party. The other hosts confirm or observe. They are not a fallback when yours is down.
- **Do not change `partyHosting` while a party is pending.** Its operation is refused, an organization's open proposal
  can end as `failed` (propose it again), and connecting again would create
  the same party with other hosts. Changing the option never changes a party that exists.
- **Update every page before you set the option.** A page built with an earlier version refuses the party, because it does
  not know the `hosting` field.
- **Your own `CantonPartyPort`** receives `hosting` in `generateTopology` and `allocate`. Answer `pending` from
  `allocate` until the party exists on your participant.
- **Organizations** pin the same list in the member's browser: pass `partyHosting` to
  `verifyCantonPrivyOrganizationTicket` instead of `participantUid`. The call that submits the party gets the
  pending error: the approval that meets the threshold, `status()` or `resumeByIntent()`. Until the other hosts accept, `status()` throws `-32002` without `partyPending`, and
  `resumeByIntent()` answers `claimed`. After that it returns
  the party as `recovered`.

</details>

## Deadlines

Set these yourself. Only the user's approval has a default:

- **Page to server:** `timeoutMs` on `useCantonPrivy` or `connectCantonPrivy`.
- **Server to participant:** [a `fetch` with a deadline](ledger-clients.md#deadlines).
- **The user's approval:** `ttlMs` on the server, 5 minutes by default. To raise it, set `maxPreparedTtlMs` in the page
  to at least the same (`useCantonPrivy`, `createCantonPrivySession`, or `onboard` and `connect`). Otherwise the page
  refuses every operation before it asks the user.

A deadline that ends an execute already sent leaves the outcome [unknown](outcomes.md), so keep it well
above your participant's usual time.

## Rate limits

By default each caller has 120 reads and 10 transactions a minute. `writesPerMinute` is two budgets of that size, one
for preparing and one for submitting, so preparing never uses up what is left for submitting. Past a budget the server
answers 429 with `Retry-After`; the error has `retryAfterMs`.

- The default limiter counts in one process. For several instances, pass a shared `limits.limiter`: an object with
  `consume({ key, kind, limit, windowMs })` that answers whether the call is allowed.
- `GET` is not limited, and `authenticate` runs before the limit. Put an IP or edge limit in front.

## Rotate the binding secret

Rotate without refusing operations in flight:

1. On every instance, add the new secret to `previousSecrets`.
2. On every instance, make the new one `secret` and move the old one to `previousSecrets`.
3. Once the longest operation lifetime has passed, remove the old one. That is `ttlMs`, or with organizations up to 24
   hours for a transaction and 72 hours for a party.

Finish each step everywhere before the next. A **leaked** secret can forge operations: never list it, replace it at
once.

After a secret is gone, an operation prepared under it is refused as not submitted, even one that already ran. So look
the outcome up before you prepare it again.

## Change the hashing scheme

The server refuses to execute an operation prepared under another `hashingSchemeVersion`. The error's message says so
when the replay store can show it never ran ([`shared: true`](replay-stores.md#when-to-set-shared-true)); otherwise the
outcome is `unknown`.
Handle it by its `outcome`, as any other. Before you change it:

- Check that the synchronizer's protocol version supports the new scheme
  ([supported-versions.md](supported-versions.md#protocol-version)).
- Finish or reject open organization proposals: they can no longer execute.
- Change every instance at once. While two run different schemes, some executes are refused.
