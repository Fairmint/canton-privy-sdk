# DevNet evidence

Ledger update IDs from live runs on Canton DevNet with Privy's dev app. Each row names the wallet kind that signed:

- `user`: a user's Privy `canton` embedded wallet, approved in the browser.
- `server`: a Privy `canton` wallet held for the app's server. An organization is a server wallet owned by a Privy key
  quorum, so its rows are `server`.

The [playground](../demo/) is a simulation and is never evidence. Only rows on this page are.

## Grant reference flow (Milestone 1)

The grant's DevNet flow goes through the browser user-wallet path: connect with Privy, then create the external party,
receive CC and send CC, plus one application Daml choice. A server-wallet run does not fill these rows. The final
pre-release pass records them.

| Step                                 | Wallet kind | Date | Update ID                    | Notes |
| ------------------------------------ | ----------- | ---- | ---------------------------- | ----- |
| Connect with Privy                   | `user`      |      | none (no ledger transaction) |       |
| External-party allocation            | `user`      |      |                              |       |
| CC receive (accept a transfer offer) | `user`      |      |                              |       |
| CC send                              | `user`      |      |                              |       |
| Application choice (non-CC example)  | `user`      |      |                              |       |

## Organizations, 30 November 2026

Organization wallets ran end to end through apiv2's organizations on its preview deployment
([apiv2 #1871](https://github.com/Fairmint/apiv2/pull/1871)), which uses this SDK's `/privy-node` adapter. Every row is
wallet kind `server`: an organization's Privy wallet owned by its key quorum.

| Step                         | Wallet kind | Date        | Update ID                                                              | Notes                                                    |
| ---------------------------- | ----------- | ----------- | ---------------------------------------------------------------------- | -------------------------------------------------------- |
| CNTN mint offer              | `server`    | 30 Nov 2026 | `12203f3543be33b86f4e9913f97a3f8ab2baffb9be6a1b56edc80cfe142d63956b16` | The offer to the organization.                           |
| Mint-offer accept            | `server`    | 30 Nov 2026 | `1220d06019ca7073474640b385118ca2290069844feb7c9769db13609b72cee42a76` | Signed by the organization's key quorum. Offset 5505026. |
| CNTN pre-approval            | `server`    | 30 Nov 2026 | `1220adb20a2bf19a1670aac6fcb24e89703ee3acfad0ea23702e998bade24f0bbb54` |                                                          |
| Issuer pre-approval          | `server`    | 30 Nov 2026 | `1220e4fcc9c9d8763689aabcb94a5e9db76f3997ec667c3284cc0f7ad8f8a2bd7013` |                                                          |
| 2-of-2 transfer-offer accept | `server`    | 30 Nov 2026 | `122087b7505dd74243aacc279acafecce33e13709b626fffd77f7ac7ea2170f8de6f` | Pending at one approval, executed at two.                |

The same runs also passed, without a separate update ID on this page:

- Party allocation on the approval that met the threshold.
- A 1-of-n transaction.
- A signers change on the same wallet, key and party: add a member, remove one, raise the threshold to 2.
- A removed member's approval of an intent opened before the change, refused by Privy with HTTP 400.
- The app secret alone refused for a quorum-owned wallet: 401, and 403 on an owner change.
- Privy enforcing a wallet's `policy_ids` on canton raw signing (`PRIVY_POLICY_DENIED`).

Observed in the same runs:

- Approvals count from Privy's `signed_at`.
- Privy names intent members without `did:privy:` while quorums carry it; the SDK compares both forms as one.
- Privy leaves open intents pending after a quorum change until they expire.

## Not verified live yet

- **Rejecting an intent with a JSON body.** `@privy-io/node` 0.42's `intents.reject` sends no body and Privy answers 415. The `/privy-node` adapter sends `{}`. That fix is tested against the test suite's fake Privy only.
- **Record-time tolerance near 24 hours.** A transaction approved close to the end of its 24-hour window should still
  execute. The check was proposed on 30 November and is due on 1 December 2026.
- **Webhooks.** Verifying a Privy webhook delivery against a live Privy app.
- **`exportPrivateKey` denied by policy** for a `canton` wallet, and `override_policy_ids` for delegated signers.

## Checking an update ID

Each ID is a Canton update ID on DevNet. A participant that hosts one of the transaction's parties returns it from the
Ledger API's update lookup by ID. The final pre-release pass adds how a reviewer without access to those
participants checks each row.
