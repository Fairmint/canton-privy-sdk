# Recovery

What survives when something goes wrong with a Privy wallet, and what to do. The short version: a Canton party
outlives anything that happens to the app or to Privy's records, but its key can never be rotated. Whoever controls the
key controls the party.

## What the party depends on

A party the SDK onboards is an external party whose namespace is the wallet key's fingerprint
(`partyHint::fingerprint`). It is hosted on your participant and signed for by that one Ed25519 key, which Privy holds.

- **The party survives** the app's database, a lost ticket, an expired proposal, a redeploy, or a new server secret.
  `onboard` (and `listParties` / `findParty` for user wallets) finds it again from the key alone.
- **The key cannot change.** There is no key rotation for an external party's namespace. Lose the key and the party,
  and what it holds, are lost. Leak the key and someone else can sign for the party.

## A key was exported

Privy lets the wallet's owner export a key unless a policy denies it. `createPrivyCantonPolicy` always denies
`exportPrivateKey`, and the SDK has no export helper.

If a key was exported anyway (Privy sends `wallet.private_key_export`):

- The party still exists and still holds its assets.
- The SDK no longer treats the wallet as safe: the key is outside Privy's custody, so a policy hook no longer stands
  between the key and a signature. Stop signing with it through the SDK (remove it from your configuration).
- Move the assets to a new party whose key never left Privy as soon as possible. Sign that transfer with the exported
  key, outside the SDK. Assume whoever holds the export can move them first.
- Do not delete the old party's record: you need its ID for the audit trail and for anything sent to it later.

`wallet.archived` is the same alarm for the SDK: an archived wallet cannot sign. Restore it in Privy if the archive was
a mistake; otherwise treat it as a lost key.

To retire a wallet on purpose (a compromised or exported key, a decommissioned server wallet), archive it with
`archivePrivyCantonWallet({ client, owner, walletId })` from `/privy-node`. `owner` is required and has no default:
`{ authorizationKey }` archives only a wallet that key alone owns (a server wallet of this app) and refuses anything
else with `WALLET_OWNERSHIP_MISMATCH`; `{ anyOwner: true }` archives any canton wallet of the app, a user's embedded
wallet or an organization's key-quorum wallet included, with no member's approval, so keep it for a deliberate operator
step. It refuses a wallet of another chain with `WALLET_KIND_UNSUPPORTED`, and a second call answers
`alreadyArchived: true`. Privy authorizes the archive with the app secret (`@privy-io/node` 0.42 sends no authorization
signature for it). The party is unaffected: move its assets first, while the wallet can still sign.

## An organization member left

The organization's party is signed for by its key quorum, so a departed member is a membership change, never a key
change. Runbook:

1. **Decide in the app** whether the remaining members still meet the threshold, and who replaces the member. The SDK
   enforces no signer policy; your `authorizeSigners` hook does.
2. **Propose a signers change** without the member: `org.propose({ kind: "signers", to: { userIds, publicKeysDer,
threshold } })`. The current members approve it, including, if your policy allows, the departing member while they
   still can.
3. **Store the new quorum** only once `status` answers `executed`: as the wallet's `keyQuorum` and the backend's
   `organization.keyQuorum`.
4. **Re-propose open work.** Every proposal prepared under the old signers can no longer execute. `supersededIntentIds`
   lists them; the sweep closes them.

If the remaining members **cannot** meet the threshold (the member left with the only approval that mattered), the
quorum cannot change itself. What Privy allows then is limited to the quorum's own members: if the app's key is a
member and the quorum's keys alone meet the threshold, the app can approve the change; otherwise the wallet is stuck,
and so are the party and its assets. This is why a single signer, or a threshold equal to the member count, is a
disaster-recovery risk: keep a backup member (a person, or a key in your own custody) from the start.

## A user lost their Privy login

A user's embedded wallet belongs to their Privy account. If they regain the account (Privy's own recovery: email, a
linked login, MFA recovery), their wallet and party come back with it. If the account is gone for good, so is the key:
the app cannot sign for that party. A delegated signer (the app's key quorum as an additional signer) lets the server
sign for the user under the app's policy, including moving assets to a new party the user controls.

## The app's authorization key was lost or leaked

- **Lost:** a server wallet owned by that key alone can no longer sign. If the key was one member of an organization's
  quorum, the remaining members can replace it with a signers change.
- **Leaked:** treat every wallet it owns as exposed, as for an exported key. Privy's policies still apply, but they cannot read a
  Canton transaction, and the SDK's policy hooks are not in the attacker's path. Move assets to wallets owned by a new key.

Prefer a KMS key (`{ sign, publicKeyDer }`) so the private key never enters the process.
