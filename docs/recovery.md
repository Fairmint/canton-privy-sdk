# Recovery

What survives when a Privy wallet goes wrong, and what to do. A Canton party outlives anything that happens to the app
or to Privy's records, but its key can never be rotated. Whoever controls the key controls the party.

| What happened                                       | Go to                                                                           |
| --------------------------------------------------- | ------------------------------------------------------------------------------- |
| You need to move a key out of Privy                 | [Exporting a key](#exporting-a-key)                                             |
| A key was exported, or a wallet archived            | [A key was exported](#a-key-was-exported)                                       |
| An organization member left                         | [An organization member left](#an-organization-member-left)                     |
| An organization answers `WALLET_OWNERSHIP_MISMATCH` | [An approved change was not adopted](#an-approved-change-was-not-adopted)       |
| A user lost their Privy login                       | [A user lost their Privy login](#a-user-lost-their-privy-login)                 |
| The app's authorization key was lost or leaked      | [The app's authorization key](#the-apps-authorization-key-was-lost-or-leaked)   |
| A transaction ended with an unknown outcome         | [When the outcome is unknown](integration-guide.md#when-the-outcome-is-unknown) |

## What the party depends on

A party the SDK onboards is an external party. Its namespace is the wallet key's fingerprint
(`partyHint::fingerprint`). It is hosted on your participant and signed for by that one Ed25519 key, which Privy holds.

- **The party survives** the app's database, a lost ticket, an expired proposal, a redeploy, or a new server secret.
  `onboard` (and `listParties` / `findParty` for user wallets) finds it again.
- **The key alone is enough only while the participant's party list is complete.** The built-in listing reads at most
  10,000 parties in 10 seconds (the server's `partyListing` option raises both). Past that, `onboard` and `connect`
  need the party's hint, so store each party ID.
- **The key cannot change.** An external party's namespace has no key rotation. Lose the key and the party, and what it
  holds, are lost. Leak the key and someone else can sign for the party.

## Exporting a key

Export is the last resort, for moving a party's assets out by hand or to custody outside Privy. The party survives an
export, and whoever holds the exported key can sign for it. The wallet does not: once the key leaves Privy's custody,
neither Privy's policies nor the SDK's policy hooks stand between the key and a signature, so the SDK treats the wallet
as compromised ([below](#a-key-was-exported)).

**Export needs a policy that allows it.** `createPrivyCantonPolicy` always denies `exportPrivateKey`, with no option to
turn that off, so Privy refuses an export of a wallet under it (`PRIVY_POLICY_DENIED`). To export, the wallet's owner
must first attach a policy that allows `exportPrivateKey`, as its own reviewed step.

### A user's own wallet

From the browser, use `exportCantonPrivyKey` from `/browser`, over `useExportWallet()` from
`@privy-io/react-auth/extended-chains`. It asks the app's `confirm` with an `export` intent (describe it with
`describeCantonPrivySigningIntent`), then opens Privy's export modal. The key is shown in Privy's iframe on Privy's
domain: neither the app nor the SDK ever sees it.

<!-- docs-typecheck: prelude
import type { ExportCantonPrivyKeyOptions } from "@fairmint/canton-privy-sdk/browser";
declare const wallet: ExportCantonPrivyKeyOptions["wallet"], confirm: ExportCantonPrivyKeyOptions["confirm"]; -->

```ts
import { useExportWallet } from "@privy-io/react-auth/extended-chains";
import { exportCantonPrivyKey } from "@fairmint/canton-privy-sdk/browser";

const { exportWallet } = useExportWallet();
await exportCantonPrivyKey({ wallet, exportWallet, confirm });
```

### A server wallet

A server wallet is one its single authorization key owns alone. Export it from the server with `exportPrivyCantonKey`
from `/privy-node`.

- Privy encrypts the key with HPKE (RFC 9180, `PRIVY_KEY_EXPORT_HPKE_SUITE`: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
  ChaCha20Poly1305, no `info` and no AAD) to a recipient key you supply.
- The SDK signs the request with the owner's authorization key, sends it itself and returns only Privy's ciphertext. It
  never decrypts the key, so the key is never in the server's memory in the clear.
- Keep the recipient's private key where you will decrypt (a KMS, an offline machine), never next to the server.

<!-- docs-typecheck: prelude
import { PrivyClient } from "@privy-io/node";
declare const client: PrivyClient, walletId: string, recipientSpkiBase64: string; -->

```ts
import { exportPrivyCantonKey } from "@fairmint/canton-privy-sdk/privy-node";

const exported = await exportPrivyCantonKey({
  client, // new PrivyClient({ appId, appSecret })
  appId: process.env.PRIVY_APP_ID!,
  authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!, // the wallet's owner
  walletId,
  recipient: { publicKeyDer: recipientSpkiBase64 }, // P-256 SPKI DER, base64
});
// exported: { walletId, address, suite, encapsulatedKey, ciphertext }, all base64
```

Decrypt where the recipient key lives, for example with `@hpke/core` and `@hpke/chacha20poly1305`. The SDK ships no
decrypt helper, so it needs neither at runtime:

<!-- docs-typecheck: prelude
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import type { PrivyCantonKeyExport } from "@fairmint/canton-privy-sdk/privy-node";
declare const recipientKey: CryptoKey, exported: PrivyCantonKeyExport;
declare function base64ToBytes(base64: string): Uint8Array<ArrayBuffer>; -->

```ts
const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Chacha20Poly1305(),
});
const recipient = await suite.createRecipientContext({
  recipientKey,
  enc: base64ToBytes(exported.encapsulatedKey),
});
const privateKey = new TextDecoder().decode(
  await recipient.open(base64ToBytes(exported.ciphertext)),
);
```

`exportPrivyCantonKey` refuses with:

| Code                        | When                                                                                    |
| --------------------------- | --------------------------------------------------------------------------------------- |
| `NO_CANTON_WALLET`          | Privy does not have the wallet, or it is archived                                       |
| `WALLET_KIND_UNSUPPORTED`   | the wallet is of another chain                                                          |
| `INVALID_SIGNING_REQUEST`   | the recipient is not a P-256 SPKI key, or another option is malformed                   |
| `WALLET_OWNERSHIP_MISMATCH` | Privy refuses the key's signature: the key does not own the wallet alone                |
| `PRIVY_POLICY_DENIED`       | the wallet's Privy policy denies the export (its `policy_violation` code or a bare 400) |

The URL and the app ID are part of what the key signs. Pass the `appId` and `apiUrl` the `PrivyClient` was built with.
Omitted, `apiUrl` is what the client defaults to (`PRIVY_API_BASE_URL`, else `https://api.privy.io`). A mismatch is
also `WALLET_OWNERSHIP_MISMATCH`, with `safeContext.hint` of `signed-url-or-app-id`: check both before suspecting the
wallet's owner. No error carries the key, the signature, the ciphertext or Privy's message.

### An organization wallet

An organization wallet (owned by a key quorum with users, more than one key, or a threshold above 1) cannot be exported
through the SDK yet. `exportPrivyCantonKey` signs with one authorization key, so Privy refuses it
(`WALLET_OWNERSHIP_MISMATCH`). The SDK has no path for the intent the quorum's members would approve. Plan recovery as
moving the assets with proposals its signers approve, not as an export.

## A key was exported

An export of a server or organization wallet is a security event, planned or not. Privy sends
`wallet.private_key_export`. Page someone (see [Security alerts](organizations.md#security-alerts)).

- The party still exists and still holds its assets.
- **The SDK refuses the wallet from then on.** It reads Privy's `exported_at`. A wallet whose key was ever exported is
  refused (`WALLET_OWNERSHIP_MISMATCH`) before anything is signed, and is never replaced by a new key (a new key is a
  new party). This covers server wallets, organization wallets, and a user's wallet the server signs for as a delegated
  wallet.
- A user's own browser signature still works. Privy's browser wallet carries no export mark, and the user holds the key
  anyway.
- Move the assets to a new party whose key never left Privy as soon as possible. Sign that transfer with the exported
  key, outside the SDK. Assume whoever holds the export can move them first.
- Keep the old party's record: you need its ID for the audit trail and for anything sent to it later. Archive the Privy
  wallet once its assets are moved ([below](#archiving-a-wallet)).

`wallet.archived` is the same alarm for the SDK: an archived wallet cannot sign. Restore it in Privy if the archive was
a mistake. Otherwise treat it as a lost key.

### Archiving a wallet

To retire a wallet on purpose (a compromised or exported key, a decommissioned server wallet), use
`archivePrivyCantonWallet({ client, owner, walletId })` from `/privy-node`. Move the party's assets first, while the
wallet can still sign. The party is unaffected.

`owner` is required and has no default:

- `{ authorizationKey }` archives only a wallet that key alone owns (a server wallet of this app). Anything else is
  `WALLET_OWNERSHIP_MISMATCH`.
- `{ anyOwner: true }` archives any canton wallet of the app, a user's embedded wallet or an organization's key-quorum
  wallet included, with no member's approval. Keep it for a deliberate operator step.

A wallet of another chain is `WALLET_KIND_UNSUPPORTED`, and a second call answers `alreadyArchived: true`. Privy
authorizes the archive with the app secret (`@privy-io/node` 0.42 sends no authorization signature for it).

## An organization member left

The organization's party is signed for by its key quorum, so a departed member is a membership change, never a key
change. Runbook:

1. **Decide in the app** whether the remaining members still meet the threshold, and who replaces the member. The SDK
   enforces no signer policy. Your `policy.organization.actor` hook does (`kind: "signers"`).
2. **Propose a signers change** without the member:
   `org.propose({ kind: "signers", to: { userIds, publicKeysDer, threshold } })`. The current members approve it,
   including, if your policy allows, the departing member while they still can.
3. **Store the new quorum** once `status` answers `executed`, and not before: as the wallet's `keyQuorum` and the
   backend's `organization.keyQuorum`.
4. **Re-propose open work.** Every proposal prepared under the old signers can no longer execute. `supersededIntentIds`
   lists them, and the sweep closes them. See [Signers changes](organizations.md#signers-changes).

**If the remaining members cannot meet the threshold** (the member left with the only approval that mattered), the
quorum cannot change itself. Privy then allows only the quorum's own members to act. If the app's key is a member and
the quorum's keys alone meet the threshold, the app can approve the change. Otherwise the wallet is stuck, and so are
the party and its assets.

This is why a single signer, or a threshold equal to the member count, is a disaster-recovery risk. Keep a backup member
(a person, or a key in your own custody) from the start.

## An approved change was not adopted

Privy applies a signers, owner or additional-signers change as soon as the members approve it. If your app missed that
(a lost webhook, a crash before the write), it still declares the old signers. Every `propose` and `listIntents`, and so
the sweep, then fails with `WALLET_OWNERSHIP_MISMATCH`, not retryable. Its message ends with "if a change was just
approved, resume its ticket to adopt it". To adopt it:

1. Build the organization with the **old** declaration and call `status(ticket)` with the stored ticket of the change.
2. When it answers `executed`, store its `keyQuorum` (a signers or owner change), or its signers' `keyQuorumId`s as
   `additionalSignerIds`.
3. Build the organization again from what you stored, then list and propose as usual.

- If `status` itself answers `WALLET_OWNERSHIP_MISMATCH`, two changes executed. Adopt the other open signers or change
  tickets first, then try this one again.
- If you hold no ticket, `recoverSigners()` returns one for a signers change. There is no such call for an owner or
  additional-signers change: store every ticket when you propose.
- The [sweep recipe](organizations.md#a-sweep-cron) does this for every ticket you stored, on every run.

If you know of no approved change, someone else changed the wallet at Privy: treat it as a security event.

## A user lost their Privy login

A user's embedded wallet belongs to their Privy account.

- **The user regains the account** through Privy's own recovery (email, a linked login, MFA recovery): their wallet and
  party come back with it.
- **The account is gone for good:** so is the key, and the app cannot sign for that party.
- **A delegated signer** (the app's key quorum as an additional signer) lets the server sign for the user under the
  app's policy, including moving assets to a new party the user controls. See
  [delegated wallets](privy-setup.md#delegated-wallets).

## The app's authorization key was lost or leaked

To replace a key you still hold and that did not leak, see [Rotate the secrets](privy-setup.md#rotate-the-secrets).

- **Lost:** a server wallet owned by that key alone can no longer sign. If the key was one member of an organization's
  quorum, the remaining members can replace it with a signers change.
- **Leaked:** treat every wallet it owns as exposed, as for an exported key. Privy's policies still apply, but they
  [cannot read a Canton transaction](privy-setup.md#privy-policies-cannot-read-canton-transactions), and the SDK's
  policy hooks are not in the attacker's path. Move assets to wallets owned by a new key.

Prefer a KMS key (`{ sign, publicKeyDer }`) so the private key never enters the process.
