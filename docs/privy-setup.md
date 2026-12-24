# Privy setup

What to configure in Privy's dashboard and on your server before the SDK can sign for Canton. Start with the
checklist; the sections below explain each item.

Versions: `@privy-io/node` 0.42.0 or later on the server (webhook verification, intent listing,
`formatRequestForAuthorizationSignature` for approvals by signature) and `@privy-io/react-auth` 3.51.4 or later in the
browser.
The peer ranges in `package.json` say which versions install ([tested versions](supported-versions.md#privy)).

**On this page:** [checklist](#checklist) · [verify a request](#verifying-a-users-request) ·
[secret and authorization key](#the-app-secret-and-the-authorization-key) · [policies](#policies) ·
[key quorums](#key-quorums) · [webhooks](#webhooks) · [server wallets](#server-wallets) ·
[delegated wallets](#delegated-wallets)

## What each wallet needs

| In Privy                                                          | User | Server | Delegated | Organization |
| ----------------------------------------------------------------- | :--: | :----: | :-------: | :----------: |
| App ID and app secret                                             |  ✓   |   ✓    |     ✓     |      ✓       |
| Login, allowed origins, identity tokens                           |  ✓   |        |     ✓     |      ✓       |
| `canton` embedded wallets on                                      |  ✓   |        |     ✓     |              |
| An [authorization key](#the-app-secret-and-the-authorization-key) |      |   ✓    |     ✓     |      ✓       |
| A [`canton` policy](#policies)                                    |      |   ✓    |     ✓     |      ✓       |
| A [key quorum](#key-quorums)                                      |      |        |     ✓     |      ✓       |
| A [webhook](#webhooks)                                            |      |        |           |   optional   |

## Checklist

| Setting                                                          | Where                                                                         | Needed for                                                                               | If missing                                                                                                                                                                             |
| ---------------------------------------------------------------- | ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Embedded wallets on, with the `canton` chain                     | Dashboard: Wallets, Embedded wallets                                          | User wallets, delegated wallets, pregeneration                                           | Privy creates no `canton` wallet; the server's account check refuses with `PRIVY_LINKED_WALLET_REQUIRED`, a delegated wallet with `NO_CANTON_WALLET`                                   |
| Create embedded wallets on login (or create them in the app)     | Dashboard: Embedded wallets                                                   | User wallets                                                                             | The session's wallet step stays open until the app creates the wallet with Privy's `useCreateWallet({ chainType: "canton" })` (browser) or `pregenerateCantonPrivyUserWallet` (server) |
| Allowed origins: every web origin that loads Privy               | Dashboard: Configuration, App settings, Domains                               | The browser SDK                                                                          | Privy's browser SDK refuses to start, so the browser helpers fail with `PRIVY_SIGNING_FAILED` or `PRIVY_UNAVAILABLE`                                                                   |
| Identity tokens: "Return user data in an identity token"         | Dashboard: User management, Authentication, Advanced                          | Every user-wallet request (`verifyPrivyRequest`), unless you pass `identityToken: false` | 401 on every request; the server's `onError` gets the reason as `cause`                                                                                                                |
| App ID and app secret, on the server only                        | Dashboard: Configuration, App settings, Basics                                | Every `/privy-node` call                                                                 | Privy answers 401: `PRIVY_UNAVAILABLE`                                                                                                                                                 |
| The verification key, on the server only as `jwtVerificationKey` | Dashboard: Configuration, App settings                                        | Recommended for user wallets                                                             | The server fetches Privy's keys. While that fails, every signed-in user gets 401                                                                                                       |
| The app's authorization key (P-256), on the server only          | Generated by you; its public key registered where a wallet or quorum names it | Server wallets, organizations, delegated wallets, signers, the driver                    | `AUTHORIZATION_KEY_UNAVAILABLE` (missing or malformed key); Privy answers 401 for a key that is not the owner: `PRIVY_UNAVAILABLE`                                                     |
| A `canton` policy for each server or organization wallet         | `createPrivyCantonPolicy` (or the dashboard: Policies)                        | Server wallets, organizations, signers, the driver                                       | `WALLET_POLICY_MISMATCH` (the wallet's policies differ from the configured `privyPolicyIds`); Privy refusing to sign: `PRIVY_POLICY_DENIED`                                            |
| A key quorum for each organization (and for a delegated signer)  | `createPrivyKeyQuorum` or `createPrivyNodeOrganizationQuorum`                 | Organizations, delegated wallets                                                         | `MANAGED_WALLET_REQUIRES_RECOVERY` (no wallet owned by it), `SIGNER_NOT_GRANTED` (delegated signer absent)                                                                             |
| A webhook endpoint and its signing secret                        | Dashboard: Configuration, Webhooks                                            | Organization proposals completing without a page refresh                                 | `WEBHOOK_INVALID` for every delivery (wrong or missing secret); without the endpoint, proposals complete only through `status`, `approve` or the sweep                                 |
| MFA, when the app requires it for signing                        | Dashboard: Configuration, MFA                                                 | Approvals by access token                                                                | `PRIVY_MFA_REQUIRED` (pass `mfaToken`), `PRIVY_MFA_FAILED`                                                                                                                             |

## Verifying a user's request

`verifyPrivyRequest` (`/privy-node`) is the server's `authenticate`. It verifies Privy's access token and identity
token, and requires both to name the same user. The tokens come from the `authorization: Bearer` and `privy-id-token`
headers, which `useCantonPrivy` sends.

```ts
import { PrivyClient } from "@privy-io/node";
import { verifyPrivyRequest } from "@fairmint/canton-privy-sdk/privy-node";

const authenticate = verifyPrivyRequest({
  client: new PrivyClient({
    appId: process.env.PRIVY_APP_ID!,
    appSecret: process.env.PRIVY_APP_SECRET!,
    jwtVerificationKey: process.env.PRIVY_JWT_VERIFICATION_KEY!, // the PEM text, "BEGIN PUBLIC KEY" lines included
  }),
});
```

| Option                         | Default          | What it does                                                                                                                                           |
| ------------------------------ | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `identityToken: false`         | reads the header | For an app without identity tokens. The access token alone names the user, and the wallets always come from Privy: at least one Privy request per call |
| `personalWalletsOnly: true`    | `false`          | Drops wallets that are not the user's own ([below](#linked-wallets-are-not-always-the-users-own))                                                      |
| `accessToken`, `identityToken` | the two headers  | Functions of the request that return the token, for example from a cookie                                                                              |

- A refused request is answered 401 with no reason. Your log gets the reason: `onError`'s `cause` says which token was
  missing or could not be verified. It never quotes a token.
- When Privy cannot be asked for a user's wallets, the answer is 503, not 401.

## Linked wallets are not always the user's own

Privy lists an organization's `canton` wallet among the linked accounts of every member of its key quorum, with the same
fields as their own embedded wallet. A member signs with it alone when the quorum's threshold is 1. If your users can be
members of organizations, exclude those wallets twice:

- **On the server:** `verifyPrivyRequest({ client, personalWalletsOnly: true })`. It asks Privy who owns each wallet, 4
  at a time, and keeps each answer for a minute. If your app keeps its own list, pass it as `excludedWalletAddresses` to
  `assertPrivyIdentityLinkedCantonKey` instead.
- **In the page:** answer the organization wallets' addresses from your server, and pass them to `useCantonPrivy` or
  `userWallet` as `excludedWalletAddresses`. For the hook, pass `null` until the answer arrives: no wallet is selected
  or created meanwhile. Never fall back to an empty list when the call fails.

`classifyPrivyCantonWallet` (`/privy-node`) tells the two apart. A user's own wallet has no policy and no external ID,
and its owner is that user alone.

## Privy policies cannot read Canton transactions

Privy sees a `canton` raw sign as a hash. A Privy policy can allow or deny the method, a time window or key export. It
cannot tell a transfer of 1 token from a transfer of everything. So the SDK's own hooks make the semantic check:

- the server's `policy.commands` and `policy.organization.actor`;
- each wallet's or signer's `policy.authorize(intent)`, asked before every raw sign. `signer()` and organizations read the
  intent's commands back from the prepared transaction. A server wallet's `provider()` passes the commands your code sent,
  and trusts your participant to have prepared them.

Configure both. The Privy policy is the second lock: it holds when the app's code is wrong, and it stops key export.

## The app secret and the authorization key

- Keep both on the server, never in the browser or a log. The SDK never puts either in an error.
- Keep `PrivyClient`'s `logLevel` below `debug`: Privy's debug logs print the authorization-signature header.
- The app secret alone cannot sign for a wallet that a key or key quorum owns, or change its quorum or policy. The
  authorization key is what signs.

Generate the authorization key once per environment:

```ts
import { generateP256KeyPair } from "@privy-io/node";

const { privateKey, publicKey } = await generateP256KeyPair();
// privateKey: base64 PKCS#8. Store it in your secret manager as PRIVY_AUTHORIZATION_KEY.
// publicKey: base64 DER SPKI. The SDK's options call it publicKeyDer.
```

Privy's dashboard can make one too (Wallets, Authorization keys, New key). Privy keeps no copy of the private key.

Or keep the key in a KMS and pass `{ sign(payload), publicKeyDer }`, so the private key never enters the process:

- `publicKeyDer` is the P-256 public key, base64 DER SPKI. Server, organization and delegated wallets need it.
- `sign(payload)` returns the ECDSA P-256 signature over the SHA-256 of `payload`, as base64 DER, not the raw 64 bytes.
- The SDK checks the key once: it signs a fixed probe (never a Privy request) and verifies it against `publicKeyDer`. A
  failure is `AUTHORIZATION_KEY_UNAVAILABLE`, and its message says which part is wrong. It is retryable only when
  `sign()` threw.

Pass the key once:

```ts
import { PrivyClient } from "@privy-io/node";
import { privyServerWallets } from "@fairmint/canton-privy-sdk/privy-node";

const client = new PrivyClient({
  appId: process.env.PRIVY_APP_ID!,
  appSecret: process.env.PRIVY_APP_SECRET!,
});
const privy = privyServerWallets(client, {
  authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!,
  appId: process.env.PRIVY_APP_ID!, // only for approvals by signature
});
// createCantonPrivyServer({ ..., privy })
```

### Rotate the secrets

**The app secret.** A Privy app can have [several at
once](https://docs.privy.io/basics/get-started/dashboard/app-secrets): create a new one, deploy it, then delete the old
one.

**The authorization key**, while you still hold the old one. (Lost or leaked:
[Recovery](recovery.md#the-apps-authorization-key-was-lost-or-leaked).) `previousAuthorizationKeys` lists up to 3
earlier keys that may still own server wallets, so jobs keep running while you move the wallets. The SDK reads each
wallet's owner at Privy and signs with that key. An owner that is neither the current key nor a listed one is refused
(`WALLET_OWNERSHIP_MISMATCH`).

Only server wallets use a listed key. New wallets, organizations, delegated wallets, standalone signers and approvals
use `authorizationKey` alone, and so does the Wallet Gateway driver. The SDK has no helper to move a wallet, and this
repository's tests do not cover the Privy calls below: rehearse them on a dev app.

1. Generate the new key. Keep the old one deployed.
2. **Delegated signers:** put the new key beside the old one in the app's key quorum, with threshold 1. The quorum's ID
   stays the same, so users grant nothing again.
3. **Organizations** whose quorum has the app's key as a member: open a
   [signers change](organizations.md#signers-changes) with the new `publicKeysDer`, and have it approved. The app cannot
   approve for them from then until step 4 is done.
4. Deploy the new key on every instance, with the old one in the list:

   <!-- docs-typecheck: prelude
   import type { PrivyClient } from "@privy-io/node";
   import { privyServerWallets } from "@fairmint/canton-privy-sdk/privy-node";
   declare const client: PrivyClient; -->

   ```ts
   const privy = privyServerWallets(client, {
     authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!, // the new key
     previousAuthorizationKeys: [process.env.PRIVY_PREVIOUS_AUTHORIZATION_KEY!],
   });
   ```

   An instance still on the old settings refuses a wallet that a new instance creates. If your app creates wallets while
   it deploys, first deploy the old key as `authorizationKey` with the new one in the list.

5. Move each policy the old key owns (those of delegated signers too), then each server wallet, to the new key. The old
   key signs each change:

   <!-- docs-typecheck: prelude
   import type { PrivyClient } from "@privy-io/node";
   declare const client: PrivyClient, oldPrivateKey: string, oldPublicKeyDer: string, newPublicKeyDer: string;
   declare const signerQuorumId: string, policyId: string, walletId: string; -->

   ```ts
   const authorization_context = {
     authorization_private_keys: [oldPrivateKey],
   };
   // Step 2: a quorum of the app's key alone. In step 7, list the new key only.
   await client.keyQuorums().update(signerQuorumId, {
     public_keys: [oldPublicKeyDer, newPublicKeyDer],
     authorization_threshold: 1,
     authorization_context,
   });
   // Step 5.
   const owner = { public_key: newPublicKeyDer };
   await client.policies().update(policyId, { owner, authorization_context });
   await client.wallets().update(walletId, { owner, authorization_context });
   ```

   - A `provider` or `signer` keeps the key it was made with. Make it again after its wallet moved.
   - `createPrivyCantonPolicy` finds a policy by its owner. Call it with the new key only after the policy moved, or it
     creates a second one.

6. Check that nothing still needs the old key. Page through its wallets, archived ones included, until no server wallet
   is left (organization and delegated wallets are listed by their quorum's keys too). For policies, compare each
   `client.policies().list()` item's `owner_id` with the old key's.

   <!-- docs-typecheck: prelude
   import type { PrivyClient } from "@privy-io/node";
   declare const client: PrivyClient, oldPublicKeyDer: string; -->

   ```ts
   import { listPrivyCantonWallets } from "@fairmint/canton-privy-sdk/privy-node";

   const page = await listPrivyCantonWallets({
     client,
     owner: { publicKeyDer: oldPublicKeyDer },
     includeArchived: true,
   });
   ```

7. Remove the old key from `previousAuthorizationKeys` and from the app's key quorum, and deploy. A listed key is still
   trusted: whoever holds it can sign for the wallets it owns, and the SDK accepts it as an owner. If it may have leaked,
   remove it as soon as the wallets are moved.
8. Destroy the old key.

The wallet keeps its ID, its key and its party.

## Policies

`createPrivyCantonPolicy` creates a `canton` policy, or finds it by name and owner. The policy allows every method and
always denies `exportPrivateKey`:

<!-- docs-typecheck: prelude
import { PrivyClient } from "@privy-io/node";
import { createPrivyCantonPolicy } from "@fairmint/canton-privy-sdk/privy-node";
declare const client: PrivyClient, publicKeyDer: string; -->

```ts
const { policyId } = await createPrivyCantonPolicy({
  client,
  name: "treasury",
  owner: { publicKeyDer }, // or { keyQuorumId }: an organization's own quorum
});
// the wallet's policy: { id, privyPolicyIds: [policyId], authorize }
```

- Privy enforces the wallet's `policy_ids` on `canton` raw signing. A refusal is `PRIVY_POLICY_DENIED` and is never
  retried.
- Let a quorum own an organization's policy, so the app's key alone can never loosen it.
- A policy name is at most 100 characters, a rule name at most 50.
- To allow signing only for a time, pass `validFromMs`, `validUntilMs` or both (epoch milliseconds; Privy compares whole
  seconds). A policy of the same name and owner with another window is `STATE_CONFLICT`.
- Exporting a key (`exportCantonPrivyKey` in the browser, `exportPrivyCantonKey` on the server) needs a policy that
  allows `exportPrivateKey`, attached deliberately. An export is a security event: see
  [Exporting a key](recovery.md#exporting-a-key).

## Key quorums

An organization's wallet is owned by a key quorum: Privy users, optionally P-256 keys, and a threshold.

<!-- docs-typecheck: prelude
import { PrivyClient } from "@privy-io/node";
import { createPrivyKeyQuorum } from "@fairmint/canton-privy-sdk/privy-node";
declare const client: PrivyClient, publicKeyDer: string; -->

```ts
const quorum = await createPrivyKeyQuorum({
  client,
  userIds: ["did:privy:alice", "did:privy:bob"], // with or without did:privy:
  includeAppKey: { publicKeyDer }, // optional: the app's key as a member
  threshold: 2,
  displayName: "Acme treasury", // at most 50 characters
});
```

- To get `userIds` from email addresses, call `resolvePrivyUserIds({ client, emails })`. An email with no Privy user is
  left out of the answer. With `createMissing: true` it creates that user, with no wallet.
- If the quorum's keys alone meet the threshold, the app can sign without any person. Keep the threshold above the
  number of keys unless that is the point.
- For an organization of users only, leave out `includeAppKey`. The app's authorization key then signs none of its
  approvals, though `privyServerWallets` still needs one ([Organizations](organizations.md#lifecycle)).
- A single member is a disaster-recovery risk: losing that login loses the wallet, its party and what it holds.
- Privy returns user IDs without `did:privy:` in an intent's approvals and with it in the quorum. The SDK compares them
  canonically, so store either form.
- A quorum's authorization keys are base64 DER SPKI, and the SDK compares them exactly.
- A change to a quorum is a `PATCH` intent that the current members approve. A member's browser approval refuses it, so
  approve a signers change on the server ([Organizations](organizations.md)).

## Webhooks

1. In the dashboard, add an endpoint (your route) for `intent.authorized`, `intent.executed`, `intent.failed`,
   `intent.rejected`, `wallet.private_key_export` and `wallet.archived`. If users own wallets, or let your server sign
   with them, add `user.deleted`, `user.unlinked_account`, `user.transferred_account`, `mfa.disabled` and
   `wallet.recovered`: each names the user, so you can pause signing for them.
2. Copy its signing secret to the server (`PRIVY_WEBHOOK_SECRET`). Pass it to `verifyPrivyWebhook`, or give it to
   `PrivyClient` as `webhookSigningSecret`.
3. Run the sweep too: Privy sends no event when an intent expires
   ([Organizations](organizations.md#webhooks-and-the-sweep)).
4. Send a test event and check that your route accepts it. The SDK's checks sign their own events: no delivery from Privy
   has been tested yet.

Rejecting an intent needs a JSON body, or Privy answers 415. `@privy-io/node` 0.42's `intents.reject` sends none, so use
the SDK's `rejectIntent`, which sends `{}`.

## Intent expiry

Privy accepts an intent expiry up to 72 hours and refuses 7 days. The SDK never asks for more than 72 hours: party and
signers proposals live at most 72 hours, organization transactions at most 24 hours (Canton's preparation tolerance).

## Server wallets

A server wallet is owned by the app's authorization key alone. `server.serverWallet({ resourceKey, policy, auth })`
finds it by a name derived from `resourceKey`, and creates it only with `create: true` ([integration
guide](integration-guide.md#policy-managed-server-wallet)).

- **Checked before every signature:** its address is its key's fingerprint (`WALLET_PUBLIC_KEY_MISMATCH`), the app's key
  alone owns it, with no other signer than the configured ones (`WALLET_OWNERSHIP_MISMATCH`), and its Privy policies are
  exactly the configured ones (`WALLET_POLICY_MISMATCH`). A wallet that is archived, exported, imported or derived is
  refused, never replaced.
- **Who is asked, in order:** the server's `policy.account`, `policy.party` and `policy.commands`, with the spec's
  `auth` as the caller (`policy.writes` is not asked), then the wallet's own `policy.authorize`, then Privy's policy. A
  denial is `MANAGED_POLICY_DENIED`, or `PRIVY_POLICY_DENIED` when it is Privy's.
- **For another Canton client:** `treasury.signer()` (behind the server's policy) and `createPrivyCantonSigner`
  (`/privy-node`, no backend) give the same wallet as a signer. It recomputes the hash from the prepared bytes, reads
  the commands from them, asks the policy, and refuses what it cannot read (`UNSUPPORTED_TRANSACTION`).

## Delegated wallets

A delegated wallet is a user's own `canton` wallet with the app's key quorum added as a signer. The server can then
sign for the user under the app's policy.

1. Create a key quorum of the app's key (`createPrivyKeyQuorum` with `includeAppKey`, threshold 1).
2. Grant it on the user's wallet. Either the user grants it in the browser with `grantCantonPrivyServerSigner`
   (through `confirm`, with a `delegation` intent), naming the Privy policy IDs the signer is held to, or you
   pregenerate the wallet with the signer (`pregenerateCantonPrivyUserWallet({ delegatedSigner })`).
3. On the server, use
   `server.serverWallet({ kind: "delegated", userId, address, signer: { keyQuorumId, policyIds }, policy, auth })`.

To let the user withdraw it, call `revokeCantonPrivyServerSigner` in the browser:

<!-- docs-typecheck: prelude
import type { PrivyCantonBrowserWallet } from "@fairmint/canton-privy-sdk/browser";
declare const wallet: PrivyCantonBrowserWallet; -->

```tsx
import { useSigners } from "@privy-io/react-auth"; // or @privy-io/expo
import { revokeCantonPrivyServerSigner } from "@fairmint/canton-privy-sdk/browser";

const { removeSigners } = useSigners();
const revoke = () => revokeCantonPrivyServerSigner({ wallet, removeSigners });
```

- It removes every additional signer of the wallet, not only yours: Privy's `removeSigners` takes only the wallet.
- It does not ask `confirm`, because it only takes authority away. Show your own prompt if you want one.
- The server's next sign with that wallet is refused with `SIGNER_NOT_GRANTED`, until the user adds the signer again.

Before every sign the SDK checks the wallet exactly and refuses with `SIGNER_NOT_GRANTED`, `WALLET_POLICY_MISMATCH`,
`WALLET_OWNERSHIP_MISMATCH` or `NO_CANTON_WALLET`. Privy enforces the signer's `override_policy_ids` on `canton` raw
signing, and the SDK's own policy is asked either way.

## Verified against Privy

Checked live on Privy's dev app on 10 December 2026 (CI jobs `live-privy-owner` and `live-privy-browser`). The
user-wallet checks (`npm run live:privy-user`) need no app secret; how to run every live check is in
[CONTRIBUTING.md](../CONTRIBUTING.md#live-checks), and what each proves is in its script's header.

- **Policies:** a policy that denies export refuses `exportPrivateKey` (HTTP 400). A wallet's policy is enforced on
  `canton` raw signing (`PRIVY_POLICY_DENIED`, HTTP 400). A delegated signer's `override_policy_ids` is enforced too:
  a deny policy is refused with `PRIVY_POLICY_DENIED`, an allow policy signs.
- **Authorization:** the app secret alone is refused (HTTP 401, and 403 on an owner change).
- **Quorums:** DER keys come back byte for byte, and a `PATCH` keeps the fields it omits. A member removed from a
  quorum cannot approve its pending intent, and an approval they gave before removal no longer counts.
- **Intent expiry:** 72 hours is accepted, 7 days refused (HTTP 400).
- **Delegated wallets:** the wallet is listed under its user (`owner_id` set, not under another user), its quorum is the
  user alone (threshold 1), and the user's linked accounts name it.
- **Reject:** the SDK's reject (an empty JSON body) is answered `rejected` and reads back `rejected`. `@privy-io/node`'s
  own `intents().reject(id)`, with no body, is refused (HTTP 415).
- **From a member's browser page:**
  - The member reads their pending intent (`GET /v1/intents/<id>`) with their own access token (200, no CORS block).
    A made-up token gets 401, an unknown intent 404, and a user outside the quorum 404.
  - `useAuthorizationSignature`'s `generateAuthorizationSignature` signs the SDK helper's request. Privy accepts it,
    executes the intent and counts the member as approver.
