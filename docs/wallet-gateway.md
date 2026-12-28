# Wallet Gateway

The Privy signing driver lets a Canton Wallet Gateway (`@canton-network/wallet-gateway-remote`, from
[canton-network/wallet](https://github.com/canton-network/wallet)) keep its users' keys in Privy. Read this page if you
run a Gateway and want Privy to hold its keys. If you run your own backend instead, use the
[integration guide](integration-guide.md).

**Status:** the driver is proposed to canton-network/wallet in
[pull request 3272](https://github.com/canton-network/wallet/pull/3272), as the package
`@canton-network/core-signing-privy`. It is not merged, and no released Wallet Gateway has it. Until one does, build the
Gateway yourself: [`examples/wallet-gateway-privy`](../examples/wallet-gateway-privy) has a script for it, config files
for LocalNet and DevNet, and a page that sends transactions. A script has run it on DevNet with a real Privy app and
participant ([what was tested](../examples/wallet-gateway-privy/README.md#what-was-tested)). This repository keeps
[a copy of the driver](../integrations/wallet-gateway-privy-driver) for that build.

## How it works

```mermaid
sequenceDiagram
    actor U as User
    participant D as dApp (dapp-sdk)
    participant G as Wallet Gateway + Privy driver
    participant P as Privy
    participant C as Canton participant
    D->>G: prepareExecute
    G->>C: prepare
    G->>U: approve?
    U-->>G: yes
    G->>G: driver recomputes the hash
    G->>P: sign it
    G->>G: driver verifies the signature
    G->>C: execute
```

The driver is a signing provider named `privy`, built on this SDK's `privySigningDriverMethods` (`/privy-node`).

- **Keys.** Each Gateway user's key is a Privy `canton` wallet, owned by the Gateway's Privy authorization key and
  carrying the configured Privy policies. These are server wallets that only that key controls, not a Privy user's own
  embedded wallets.
- **Who owns which key.** The driver finds a key by an external ID derived from the user and the key's name, so a user
  reaches only their own keys. The user is the SHA-256 of the exact JWT `sub`, not the SDK's reading of it: the `sub`
  comes from any identity provider, and the SDK reads a Privy user ID as the same user with or without `did:privy:`.
  So `alice` and `did:privy:alice` are two users with separate keys.
- **Parties.** They are external parties (`PartyMode.EXTERNAL`). The Gateway builds the party's topology from the key,
  the driver signs it, and the Gateway allocates the party on its participant (upstream
  `wallet-gateway/remote/src/ledger/wallet-allocation/signing-providers/external-wallet-allocator.ts` at `6eb1dc11`).
- **Signing.** The user approves each transaction in the Gateway, except those sent with a Gateway API key. The driver
  then signs only what it can check. It recomputes the hash from the transaction (hashing scheme V3 or V2) or from the
  topology transactions. It binds a transaction to the key's own party and a topology to the configured participant
  alone, signs, and verifies the signature. A hash it cannot recompute is refused, never signed blind.
- **Signatures.** The driver keeps each signature in the Gateway's signing store, a database the Gateway's config names.
  The Gateway reads it back to execute, so a restart between signing and executing loses nothing. The store never holds
  a private key of this provider.
- **Privy policy.** Privy enforces the keys' policies on every signature. The policy below allows signing (optionally
  within a time window) and always denies key export.

## What it supports

| Driver method                                                | Privy driver                                                                                                |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| `createKey`                                                  | Creates the user's key, or returns it when it exists (a name is 1 to 64 letters, digits, spaces or `_.:-`). |
| `getKeys`                                                    | The user's keys.                                                                                            |
| `signTransaction`                                            | Prepared transactions and party topologies, as above. Signed on return.                                     |
| `getTransaction`, `getTransactions`, `subscribeTransactions` | The user's signed transactions, from the signing store. `getTransactions` looks at the 100 most recent.     |
| `signMessage`                                                | Refused, before Privy is called.                                                                            |
| `getConfiguration`, `setConfiguration`                       | The provider, party mode, participant and policy ID. Never a secret; nothing changes at runtime.            |

Errors are the SDK's codes (see [Errors](errors.md)) with their safe message, never Privy's response body or a secret.

## Run a Wallet Gateway with the Privy driver

These steps need a Wallet Gateway with the driver.
[`examples/wallet-gateway-privy`](../examples/wallet-gateway-privy) builds one and does steps 2 and 3 for you.

1. Create a Privy app, and an authorization key (P-256) in the Privy dashboard ([Privy setup](privy-setup.md)).
2. Create the keys' Privy policy, owned by the authorization key. It allows signing and always denies key export:

<!-- docs-typecheck: prelude
import { PrivyClient } from "@privy-io/node";
import {
  createPrivyCantonPolicy,
  privyNodeAuthorizationKey,
} from "@fairmint/canton-privy-sdk/privy-node";
declare const client: PrivyClient; -->

```ts
const { publicKeyDer } = await privyNodeAuthorizationKey({
  keyRef: "wallet-gateway",
  privateKey: process.env.PRIVY_AUTHORIZATION_KEY!,
});
const { policyId } = await createPrivyCantonPolicy({
  client,
  name: "wallet-gateway",
  owner: { publicKeyDer },
});
```

3. Add the provider to the Gateway's config file, under `signingProviders`, and a `signingStore`. `participantId` is the
   participant that hosts the Gateway's parties:

```json
{
  "signingProviders": {
    "privy": {
      "appId": "<Privy app ID>",
      "participantId": "<participant ID>",
      "privyPolicyIds": ["<policyId>"]
    }
  },
  "signingStore": {
    "connection": { "type": "sqlite", "database": "signing-store.sqlite" }
  }
}
```

4. Put the secrets in the Gateway's environment, never in the config file: `PRIVY_APP_SECRET` and
   `PRIVY_AUTHORIZATION_KEY` (base64 PKCS#8, as the dashboard gives it). `appSecretEnv` and `authorizationKeyEnv`
   rename them. Back up the authorization key: without it, no existing party can sign.
5. Start the Gateway: `node wallet-gateway/remote/dist/index.js -c ./config.json` in the canton-network/wallet folder
   you built. A missing value, or one the driver refuses (a malformed participant ID or authorization key), leaves the
   provider unregistered, with a warning at startup.

## Limits

- **One participant.** A driver signs topologies for one participant. A Gateway network on another participant cannot
  create parties with it.
- **Check the ledger before you submit again.** A transaction the Gateway shows as `signed` may already have been sent:
  it stays `signed` when the ledger did not confirm. Look for its command ID or its effect on the ledger. Submit the
  command again, for the user to approve, only once you know that it did not execute and no longer can. Otherwise a
  payment can be made twice.
- **No messages.** `signMessage` is refused, and `privy` is not in the Gateway's message-signing providers.
- **The Gateway picks the hashing scheme.** Its `hashingScheme.version` is V3 by default. The driver also signs V2, which
  has no expiry that the ledger enforces, so keep V3.
- **A key is one party's.** It signs only for the party whose namespace is that key, not as another party's delegated key.
- **No organization wallets.** A key owned by a Privy key quorum is refused.
- **A key keeps its policies and owner.** After `privyPolicyIds` or the authorization key changes, the driver refuses to
  sign with existing keys. Before you replace the authorization key,
  [move the wallets and the policy to the new one](privy-setup.md#rotate-the-secrets).
- **No content policy.** The driver's own policy allows every transaction it could check. The Gateway decides, by its
  user's approval or an API key, so a compromised Gateway can sign anything with its users' keys. Privy's policy limits methods and time, not content (see
  [Privy policies cannot read Canton transactions](privy-setup.md#privy-policies-cannot-read-canton-transactions)).
- **Listing keys reads every key.** Every user's key is owned by the one authorization key, and Privy lists wallets by
  owner, not by user. `getKeys` reads every page of the authorization key's wallets, so it slows as the total number of
  keys grows. Signing looks the one key up by its address.

## CIP-0103 composition

The Gateway is a CIP-0103 wallet. A dApp reaches it through `@canton-network/dapp-sdk`, and the Gateway, not your
backend, prepares, signs (through the driver) and executes. That is the second path in
[CIP-0103 composition](cip-0103.md). Its keys are the Gateway's own Privy wallets, so a party there is never also
signed by your app-side provider. Keep each action on one path, from prepare to execute.

## Check the driver locally

`npm run check:gateway-driver` installs the published `@canton-network/core-*` packages, then typechecks and tests the
driver against this checkout's source, with fakes and no network. The published library has no `SigningProvider.PRIVY`
yet, so the check adds it (`local/core-signing-lib.ts`). `local/signing.test.ts` also runs the driver over this
repository's fake Privy API, to pin the signing boundary (hash, participant, users, messages). It is not part
of `npm run verify`; CI runs it as a job that is not required. Its install has no lockfile, so those packages' own
dependencies are not pinned.
