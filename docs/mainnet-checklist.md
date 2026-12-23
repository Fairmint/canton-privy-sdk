# MainNet checklist

What to change and check before the first MainNet transaction. Signing, the wire protocol and every SDK check are the
same as on DevNet. Only the participant, the synchronizer, the funding source and the keys change. Do the
[integration guide](integration-guide.md) on DevNet first, and keep that setup working while you add MainNet.

The SDK does not run a participant, buy traffic or decide recovery. You supply:

- **A participant** that hosts your users' parties, with a participant user your server acts as.
- **Traffic** on the synchronizer for every submission your users and server wallets make.
- **A recovery policy** for a lost Privy login or a departed organization signer ([recovery.md](recovery.md)).

## Settings that change

| Setting          | DevNet                                                                  | MainNet                                                                                                   |
| ---------------- | ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Participant      | Your DevNet validator's participant                                     | Your MainNet validator's participant (or a hosting provider's). A new `ledgerApi` URL and token.          |
| Participant user | DevNet `userId`                                                         | A MainNet participant user with `actAs` rights for the parties it serves.                                 |
| Synchronizer     | DevNet global synchronizer                                              | MainNet global synchronizer. Set `synchronizerId`, or let the server read the one connected synchronizer. |
| `networkId`      | e.g. `canton:devnet`                                                    | A MainNet value. The browser reads it from the server's `GET`; never hard-code it in the page.            |
| `audience`       | Your DevNet origin                                                      | Your MainNet origin.                                                                                      |
| Binding `secret` | DevNet secret                                                           | A new secret (`openssl rand -hex 32`), the same on every MainNet instance.                                |
| Funding source   | Validator wallet tap or faucet ([devnet-funding.md](devnet-funding.md)) | Real Canton Coin, bought or transferred. There is no tap. Never allow `AmuletRules_DevNet_Tap`.           |
| Privy app        | Privy dev app                                                           | A separate production Privy app, with its own allowed origins and policies.                               |

## Keys: never reuse DevNet keys

A party ID is `hint::fingerprint`, and the fingerprint is the key's. A key used on DevNet must not sign on MainNet.

- [ ] A **separate Privy app** for MainNet. Its users get new `canton` wallets with new keys, so their MainNet parties
      are new parties.
- [ ] A **new P-256 authorization key** for server wallets and organizations. Do not copy the DevNet key or its Privy
      registration.
- [ ] **New key quorums** for organizations. Members approve with their MainNet Privy logins.
- [ ] A **new binding secret**. Tokens issued on DevNet must not verify on MainNet.
- [ ] MainNet keys and secrets in a different secret store, or path, from DevNet's. The authorization key lives in a
      secret store or a KMS, never in the repository.

## Server

MainNet mistakes cost real funds. These apply on DevNet too.

- [ ] **Exact version.** Install with `npm install --save-exact`, and read the changelog before each upgrade. Before 1.0
      a minor version may break your integration ([versioning.md](versioning.md#before-10)).
- [ ] **Unknown outcomes.** Record every prepared payment, run the lookup job, and send again only as
      [the guide](integration-guide.md#when-the-outcome-is-unknown) says. Getting this wrong pays twice.
- [ ] **Several instances.** Pass a shared, durable `replayStore` (a unique-key row, or Redis `SET NX` without expiry)
      with `isClaimed`, and a shared `limits.limiter`. The in-memory ones work for one process only
      ([replay-stores.md](replay-stores.md)). Set `shared: true` only on a store that meets [its
      conditions](replay-stores.md#when-to-set-shared-true).
- [ ] **Rate limits.** Every `execute` and party allocation costs traffic. The defaults are 120 reads and 10
      transactions a minute per caller: set `limits.readsPerMinute` and `limits.writesPerMinute` for your app
      ([how they count](integration-guide.md#rate-limits)). They do not cover `GET` or callers who fail to
      authenticate, so put an IP or edge limit in front.
- [ ] **Who may create parties.** `policy.party.allow` allows every caller who may write. Limit it, for example to
      [one party per user](integration-guide.md#one-party-per-user).
- [ ] **Many parties.** If the participant knows more than 10,000 parties, raise `partyListing` or pass each user's
      stored party ([how](integration-guide.md#a-participant-with-many-parties)).
- [ ] **A gateway in front of the participant.** If it allows paths one by one, allow [every path the server
      calls](ledger-clients.md#ledger-api-paths).
- [ ] **Deadlines.** Set `timeoutMs` in the page and a deadline on the ledger client. Neither has one by default
      ([deadlines](integration-guide.md#deadlines)).
- [ ] **Secret rotation.** Practise it once on DevNet: `previousSecrets` keeps operations in flight valid
      ([steps](integration-guide.md#rotate-the-binding-secret)). Drop a leaked secret at once.
- [ ] **Identity.** `authenticate` reads the caller from your session headers (for example `verifyPrivyRequest`),
      never from the request body. The caller's `subject` is a stable user ID, never a token.
- [ ] **Privy's verification key.** Give the `PrivyClient` your app's `jwtVerificationKey`. Without it each process
      fetches Privy's keys, and while that fails every signed-in user gets 401.
- [ ] **Writes.** `policy.writes` decides who may write (a feature flag, a KYC state). Deny by default.
- [ ] **Commands.** `policy.commands` allows only the actions your app needs. Leave out DevNet-only packs.
- [ ] **Token packages.** Transfer and allocation commands run the token factory contract's own code, so vet on your
      participant only the token packages you trust.
- [ ] **Organization wallets on the user route.** Set `personalWalletsOnly: true`, or a member whose signature alone
      satisfies the quorum can act for the organization's party
      ([why](privy-setup.md#linked-wallets-are-not-always-the-users-own)).
- [ ] **Organizations.** One durable `replayStore` shared by every instance. Prefer a backup signer to a single signer.
- [ ] **Logs and alerts.** Log `onError` events on the server. Alert on code -32002 (outcome unknown), on 401s that rise
      together (`cause` says which check failed) and on category `unavailable` or `timeout`. `authenticate` must never throw
      an error that quotes a token.
- [ ] **Browser.** A strict `Content-Security-Policy` (`script-src` your origin and Privy's, no inline scripts) and
      `frame-ancestors`. The app's approval dialog is the only consent, so no other script may run in the page.

## Privy

- [ ] The production Privy app has `canton` embedded wallets on, and only your MainNet origins allowed.
- [ ] Server wallets and organizations have their Privy policies set. Privy enforces `policy_ids` on canton raw
      signing ([privy-setup.md](privy-setup.md)).

## Participant and traffic

- [ ] **The participant hosts the parties.** Every party the SDK creates is an external party hosted on the participant
      behind `ledgerApi`, with confirmation rights (threshold 1), and that participant prepares and executes every
      transaction your users sign. The backend refuses a topology that hosts the party anywhere else, unless you set
      `partyHosting`. With a hosting provider, their participant hosts it and you agree the terms with them.
- [ ] **Other hosts, if you set `partyHosting`.** The SDK has not been tested on a live network with several hosts: run
      the whole path on DevNet first. Agree with each operator how and when they accept a party. Choose the threshold
      on purpose: at 1, any confirming host can confirm for the party alone; at the number of confirming hosts, one that
      is offline stops the party ([how it works](integration-guide.md#parties-on-several-participants)).
- [ ] **Hosting costs.** You know who pays for hosting and for traffic ([who pays](#traffic)).
- [ ] **Traffic is funded and monitored.** See [Traffic](#traffic).
- [ ] **Deduplication.** Keep the participant's maximum deduplication duration (Canton's default is 7 days) above the
      longest operation lifetime plus 5 minutes: at most 24 hours and 5 minutes.

## Before you announce

- [ ] Run the flow you ran on DevNet: create a party, receive CC, send CC, and one application choice. Record each
      step's update ID.
- [ ] Decide and publish your recovery policy for users and organizations.

## Traffic

Traffic is the messages the Global Synchronizer's sequencers must order and deliver. Your participant spends it for
the parties it hosts. Accounting is per participant: every hosted party shares one balance. The SDK adds no fee of its
own.

The network fee a validator pays is the synchronizer fee for this traffic. Canton's [list of
fees](https://docs.canton.network/overview/reference/tokenomics-of-gsync#fee-schedules-and-round-snapshots) names two
more, both small: a holding fee on Canton Coin and a fee for transfer preapprovals. It names none for hosting a party.
Who pays depends on who runs the participant that hosts your parties:

- **Your own validator.** You run the node and buy its traffic.
- **A hosting provider.** Their terms decide. Agree the fee, who pays for the traffic, and what happens to the parties
  when the contract ends.

How traffic works:

- **What spends it.** The confirmation request a participant sends when it `execute`s a user's transaction, and
  topology transactions such as a party allocation. Confirmation responses are free (since Splice 0.5.11). `prepare`
  is answered by your participant and reaches no synchronizer; `execute` is what is sequenced. Periodic ACS
  commitments, DAR vetting and built-in workflows such as rewards collection spend traffic with no user activity, so
  budget a baseline above your users' volume.
- **How it is paid.** A free base rate (`burstAmount` per `burstWindow`) is spent first. Beyond it, the participant
  buys extra traffic by burning Canton Coin, priced in USD per MB (`extraTrafficPrice`) and converted at the open
  mining round's CC price, at least `minTopupAmount` per purchase. The validator app can buy it automatically: it tops
  up `target throughput × minimum top-up interval` bytes (at least `minTopupAmount`) when the extra traffic balance
  falls below that and the interval has passed. SV governance sets the values on the `AmuletRules` contract; read them,
  and the CC price, from Scan.
- **Running out.** With no base-rate or extra traffic left, the sequencers refuse your participant's messages until the
  base rate recovers or a top-up lands. Near a reserved balance the validator app aborts only its own submissions. So
  monitor the balance and pause your app's writes before it runs out.
- **Per-party limits (optional, off by default).** Canton can charge each submission to an account for its single
  `actAs` party. With enforcement on, `prepare` and `execute` are refused when that party's account is short, and
  accounts are funded only through the participant's `TrafficService`, with no automatic top-up.

Details and the queries for current values: Canton's [Synchronizer
traffic](https://docs.canton.network/global-synchronizer/deployment/synchronizer-traffic) and [Local traffic
management](https://docs.canton.network/global-synchronizer/production-operations/local-traffic-management).
