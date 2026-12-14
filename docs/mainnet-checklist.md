# MainNet checklist

Signing is the same on MainNet as on DevNet. The SDK, the wire protocol and every check are unchanged. What changes
is the participant, the synchronizer, the funding source, and the keys. This page lists each change and what the
hosting participant must have in place. There is no separate MainNet signing document.

Do the [integration guide](integration-guide.md) on DevNet first, and keep that setup working while you add MainNet.

## What you supply

The SDK does not run a participant, buy traffic or decide recovery. Each adopter supplies:

- **A participant** that hosts your users' parties, with a participant user your server acts as.
- **Traffic** on the synchronizer for every submission your users and server wallets make.
- **A recovery policy**: what happens when a user loses their Privy login, or an organization loses a signer. See
  [recovery.md](recovery.md).

## Settings that change

| Setting          | DevNet                                                                  | MainNet                                                                                                   |
| ---------------- | ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Participant      | Your DevNet validator's participant                                     | Your MainNet validator's participant (or a hosting provider's). A new `ledgerApi` URL and token.          |
| Participant user | DevNet `userId`                                                         | A MainNet participant user with `actAs` rights for the parties it serves.                                 |
| Synchronizer     | DevNet global synchronizer                                              | MainNet global synchronizer. Set `synchronizerId`, or let the server read the one connected synchronizer. |
| `networkId`      | e.g. `canton:devnet`                                                    | A MainNet value. The browser reads it from the server's `GET`; never hard-code it in the page.            |
| `audience`       | Your DevNet origin                                                      | Your MainNet origin.                                                                                      |
| Binding `secret` | DevNet secret                                                           | A new secret of 32 or more random bytes, shared by every MainNet instance.                                |
| Funding source   | Validator wallet tap or faucet ([devnet-funding.md](devnet-funding.md)) | Real Canton Coin, bought or transferred. There is no tap. Never allow `AmuletRules_DevNet_Tap`.           |
| Privy app        | Privy dev app                                                           | A separate production Privy app, with its own allowed origins and policies.                               |

## Never reuse DevNet keys

A party ID is `hint::fingerprint`, and the fingerprint is the key's. A key used on DevNet must not sign on MainNet.

- Use a **separate Privy app** for MainNet. Its users get new `canton` wallets with new keys, so their MainNet parties
  are new parties.
- Create a **new P-256 authorization key** for server wallets and organizations. Do not copy the DevNet key or its
  Privy registration.
- Create **new key quorums** for organizations. Members approve with their MainNet Privy logins.
- Create a **new binding secret**. Tokens issued on DevNet must not verify on MainNet.
- Store MainNet keys and secrets in a different secret store, or a different path, from DevNet's.

## The hosting participant

Every party the SDK creates is an external party hosted on your participant with confirmation rights (threshold 1).
Your participant prepares and executes every transaction your users sign.

- **Who hosts the party.** Your participant, the one behind `ledgerApi`. The backend refuses a topology that hosts the
  party anywhere else. If you use a hosting provider, their participant hosts the party and you agree the terms with
  them.
- **Traffic.** On the Global Synchronizer, traffic is the messages its sequencers must order and deliver. Your
  participant spends it for the parties it hosts: the confirmation request it sends when it `execute`s a user's
  transaction, and topology transactions such as a party allocation. Confirmation responses are free (since Splice
  0.5.11). `prepare` is answered by your participant and reaches no synchronizer; `execute` is what is sequenced. It
  also spends some traffic with no user activity (periodic ACS commitments, DAR vetting, built-in workflows such as
  rewards collection), so budget a baseline above your users' volume. Accounting is per participant: every party it hosts shares one balance.
- **Per-party limits (optional).** Canton can also charge each submission to an account for its single `actAs` party.
  It is off by default. With enforcement on, `prepare` and `execute` are refused when that party's account is short,
  and accounts are funded only through the participant's `TrafficService`, with no automatic top-up.
- **Paying for it.** A free base rate (`burstAmount` per `burstWindow`) is spent first. Beyond it, the participant buys
  extra traffic by burning Canton Coin, priced in USD per MB (`extraTrafficPrice`) and converted at the open mining
  round's CC price, at least `minTopupAmount` per purchase. The validator app can buy it automatically: it tops up
  `target throughput × minimum top-up interval` bytes (at least `minTopupAmount`) when the extra traffic balance falls
  below that and the interval has passed.
  The values are set by SV governance and kept on the `AmuletRules` contract; read them, and the CC price, from
  Scan, not from here.
- **Running out.** With no base-rate or extra traffic left, the sequencers refuse your participant's messages until the
  base rate recovers or a top-up lands. Near a reserved balance the validator app aborts only its own submissions, so
  monitor the balance and pause your app's writes before it runs out.
- **What it costs.** Your participant's traffic, plus running the validator or paying a hosting provider. The SDK adds
  no fee of its own.
- **Deduplication.** Keep the participant's maximum deduplication duration (Canton's default is 7 days) above the
  longest operation lifetime plus 5 minutes: at most 24 hours and 5 minutes.

Canton's [Synchronizer traffic](https://docs.canton.network/global-synchronizer/deployment/synchronizer-traffic) and
[Local traffic management](https://docs.canton.network/global-synchronizer/production-operations/local-traffic-management)
(optional per-party accounts on your participant) have the details and the queries for the current values.

## Server

Check these before the first MainNet transaction. They apply on DevNet too, but MainNet mistakes cost real funds.

- [ ] **Several instances.** Pass a shared `replayStore` (a unique-key row, or Redis `SET NX` without expiry) and a
      shared rate limiter. The in-memory ones work for one process only. See [replay-stores.md](replay-stores.md).
- [ ] **Rate limits.** Every `execute` and party allocation costs traffic. Set `limits.writesPerMinute` and `limits.readsPerMinute` per caller.
- [ ] **Identity.** `authenticate` reads the caller from your session headers (for example `verifyPrivyRequest`),
      never from the request body. The caller's `subject` is a stable user ID, never a token.
- [ ] **Writes.** `policy.writes` decides who may write (a feature flag, a KYC state). Deny by default.
- [ ] **Commands.** `policy.commands` allows only the actions your app needs. Leave out DevNet-only packs.
- [ ] **Token packages.** Transfer and allocation commands run the token factory contract's own code, so vet on your
      participant only the token packages you trust.
- [ ] **Organization wallets on the user route.** Choose `verifyPrivyRequest`'s `personalWalletsOnly`. With `false`
      (the default), Privy lists an organization's key-quorum wallet among each member's linked accounts, so a member
      whose signature alone satisfies the quorum can act for the organization's party through the user route. Pass
      `true` to keep only the user's own wallets.
- [ ] **Organizations.** One durable `replayStore` shared by every instance. Prefer a backup signer to a single signer.
- [ ] **Logs.** Log `onError` events on the server. `authenticate` must never throw an error that quotes a token.
- [ ] **Browser.** A strict `Content-Security-Policy` (`script-src` your origin and Privy's, no inline scripts) and
      `frame-ancestors`. The app's approval dialog is the only consent, so no other script may run in the page.

## Privy

- [ ] The production Privy app has `canton` embedded wallets on, and only your MainNet origins allowed.
- [ ] Server wallets and organizations have their Privy policies set. Privy enforces `policy_ids` on canton raw
      signing. See [privy-setup.md](privy-setup.md).
- [ ] The MainNet authorization key lives in a secret store or a KMS, never in the repository.

## Before you announce

- [ ] Run the same flow you ran on DevNet: create a party, receive CC, send CC, and one application choice.
- [ ] Record each step's update ID.
- [ ] Decide and publish your recovery policy for users and organizations.
