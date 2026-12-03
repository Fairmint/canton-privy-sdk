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

## Exporting a key

Export is the last resort, for moving a party's assets out by hand or to custody outside Privy. The party survives
an export: its namespace is the key's fingerprint, and whoever holds the exported key can sign for it. What changes is
the wallet: once the key leaves Privy's custody, Privy's policies and the SDK's policy hooks no longer stand between the
key and a signature, so the SDK treats the wallet as compromised.

**Export needs a policy that allows it.** `createPrivyCantonPolicy` always denies `exportPrivateKey` (there is no option
to turn that off), so Privy refuses an export of a wallet under it (`PRIVY_POLICY_DENIED`). To export, the wallet's
owner must first attach a policy that allows `exportPrivateKey`, deliberately, as its own reviewed step.

**A user's own wallet**, from the browser: `exportCantonPrivyKey` from `/browser`, over `useExportWallet()` from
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

**A server wallet** (one its single authorization key owns alone), from the server: `exportPrivyCantonKey` from
`/privy-node`. The key is encrypted with HPKE (RFC 9180, `PRIVY_KEY_EXPORT_HPKE_SUITE`: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, no `info`
and no AAD) to a recipient key you supply. The SDK signs the request with the owner's authorization key, sends it
itself and returns only Privy's ciphertext: it never decrypts the key, so the key is never in the server's memory in the
clear. Keep the recipient's private key where you will decrypt (a KMS, an offline machine), never next to the server.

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

**An organization wallet** (owned by a key quorum with users, or more than one key, or a threshold above 1) cannot be
exported through the SDK yet. `exportPrivyCantonKey` signs with one authorization key, so Privy refuses it
(`WALLET_OWNERSHIP_MISMATCH`). Such an export needs an intent that the quorum's members approve, and the SDK has no
such path. Plan recovery for an organization wallet as moving its assets with proposals its signers approve, not as
an export.

Decrypt where the recipient key lives, for example with `@hpke/core` and `@hpke/chacha20poly1305` (the SDK does not
ship a decrypt helper, so it needs neither at runtime):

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

`exportPrivyCantonKey` refuses before anything is exported: a wallet Privy does not have or that is archived
(`NO_CANTON_WALLET`), a wallet of another chain (`WALLET_KIND_UNSUPPORTED`), a recipient that is not a P-256 SPKI key or
another malformed option (`INVALID_SIGNING_REQUEST`). Privy refusing the key's signature (the key does not own the wallet
alone) is `WALLET_OWNERSHIP_MISMATCH`. The URL and the app ID are
part of what the key signs, so pass the `appId` and `apiUrl` the `PrivyClient` was built with; omitted, `apiUrl` is what
the client defaults to (`PRIVY_API_BASE_URL`, else `https://api.privy.io`). A mismatch makes Privy refuse the signature
too: the same `WALLET_OWNERSHIP_MISMATCH`, whose `safeContext.hint` is `signed-url-or-app-id`, so check both before
suspecting the wallet's owner. A wallet whose Privy policy denies the export is `PRIVY_POLICY_DENIED`, whether Privy
answers with its `policy_violation` code or with a bare HTTP 400. No error carries the key, the signature, the
ciphertext or Privy's message.

## A key was exported

An export of a server or organization wallet is a security event, planned or not: Privy sends
`wallet.private_key_export`. Page someone (see [Security alerts](organizations.md#security-alerts)).

- The party still exists and still holds its assets.
- **The SDK refuses the wallet from then on.** It reads Privy's `exported_at`: a server or organization wallet, and a
  user's wallet the server signs for as a delegated wallet, whose key was ever exported is refused
  (`WALLET_OWNERSHIP_MISMATCH`) before anything is signed, and is never replaced by a new key (a new key is a new
  party). A user's own browser signature still works: Privy's browser wallet carries no export mark, and the user holds
  the key anyway.
- Move the assets to a new party whose key never left Privy as soon as possible. Sign that transfer with the exported
  key, outside the SDK. Assume whoever holds the export can move them first.
- Do not delete the old party's record: you need its ID for the audit trail and for anything sent to it later. Archive
  the Privy wallet once its assets are moved (below).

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
   enforces no signer policy; your `policy.organization.actor` hook does (`kind: "signers"`).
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
