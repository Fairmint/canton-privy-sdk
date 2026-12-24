# Wallet Gateway

The Privy signing driver lets a Canton Wallet Gateway (`@canton-network/wallet-gateway-remote`, from
[canton-network/wallet](https://github.com/canton-network/wallet)) keep its users' keys in Privy. Read this page if you
run a Gateway and want Privy to hold its keys. If you run your own backend instead, use the
[integration guide](integration-guide.md).

**Status:** the driver is prepared in this repository
([`integrations/wallet-gateway-privy-driver`](../integrations/wallet-gateway-privy-driver)) as the package
`@canton-network/core-signing-privy` for canton-network/wallet. It is not in a released Wallet Gateway, and no upstream
pull request is open yet. The Gateway loads only the providers it ships. Until the driver is released upstream, build
the Gateway yourself: [`examples/wallet-gateway-privy`](../examples/wallet-gateway-privy) has a script for it, config
files for LocalNet and DevNet, and a page that sends transactions. A script has run it on DevNet with a
real Privy app and participant ([what was tested](../examples/wallet-gateway-privy/README.md#what-was-tested)).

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
- **Signing.** The user approves each transaction in the Gateway. The driver then signs only what it can check. It
  recomputes the hash from the transaction under one hashing scheme (`hashingSchemeVersion`, V3 unless configured) or
  from the topology transactions. It binds a transaction to the key's own party and a topology to the configured
  participant alone, signs, and verifies the signature. A hash it cannot recompute is refused, never signed blind.
- **Privy policy.** Privy enforces the keys' policies on every signature. The policy below allows signing (optionally
  within a time window) and always denies key export.

## What it supports

| Driver method                                                | Privy driver                                                                                                 |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| `createKey`                                                  | Creates the user's key, or returns it when it exists (a name is 1 to 64 letters, digits, spaces or `_.:-`).  |
| `getKeys`                                                    | The user's keys.                                                                                             |
| `signTransaction`                                            | Prepared transactions and party topologies, as above. Signed on return.                                      |
| `getTransaction`, `getTransactions`, `subscribeTransactions` | Transactions this Gateway process signed, from memory, and a key-quorum key's Privy intents. No count limit. |
| `signMessage`                                                | Refused, before Privy is called.                                                                             |
| `getConfiguration`, `setConfiguration`                       | The provider, party mode, participant and policy ID. Never a secret; nothing changes at runtime.             |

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

3. Add the provider to the Gateway's config file, under `signingProviders`. `participantId` is the participant that
   hosts the Gateway's parties. `hashingSchemeVersion` must equal the Gateway's `hashingScheme.version` (both default
   to V3):

```json
{
  "signingProviders": {
    "privy": {
      "appId": "<Privy app ID>",
      "participantId": "<participant ID>",
      "privyPolicyIds": ["<policyId>"],
      "hashingSchemeVersion": "HASHING_SCHEME_VERSION_V3"
    }
  }
}
```

4. Put the secrets in the Gateway's environment, never in the config file: `PRIVY_APP_SECRET` and
   `PRIVY_AUTHORIZATION_KEY` (base64 PKCS#8, as the dashboard gives it). `appSecretEnv` and `authorizationKeyEnv`
   rename them.
5. Start the Gateway: `node wallet-gateway/remote/dist/index.js -c ./config.json` in the canton-network/wallet folder
   you built. A missing value, or one the driver refuses (a malformed participant ID or authorization key), leaves the
   provider unregistered, with a warning at startup.

## Limits

- **One participant.** A driver signs topologies for one participant. A Gateway network on another participant cannot
  create parties with it.
- **Single replica, memory only.** Signed transactions are kept in the Gateway process: up to 1,000 per user, for the
  1,000 most recently active users. After a restart, on another replica, or once a user's history is evicted, the
  Gateway can no longer execute a transaction that was signed but not executed, and it refuses to sign it a second time.
  A transaction not signed yet, or already executed, is not affected. Run a single Gateway replica.
- **After a restart, check the ledger before you submit again.** A transaction the Gateway shows as `signed` may already
  have been sent: it stays `signed` when the ledger did not confirm. Look for its command ID or its effect on the ledger.
  Submit the command again, for the user to approve, only once you know that it did not execute and no longer can.
  Otherwise a payment can be made twice.
- **No messages.** `signMessage` is refused, and `privy` is not in the Gateway's message-signing providers.
- **One hashing scheme.** As of upstream `6eb1dc11`, the Gateway's `hashingScheme.version` is V2 or V3, default V3
  (`wallet-gateway/remote/src/config/Config.ts`, `src/init.ts`). The driver signs under its `hashingSchemeVersion`
  alone, V3 unless configured, so it signs no V2 transaction (no ledger-enforced expiry) unless set to.
- **No content policy.** The driver's own policy allows every transaction it could check. The Gateway user's approval
  is the decision, so a compromised Gateway can sign anything with its users' keys. Privy's policy limits methods and time, not content (see
  [Privy policies cannot read Canton transactions](privy-setup.md#privy-policies-cannot-read-canton-transactions)).
- **Listing keys reads every key.** Every user's key is owned by the one authorization key, and Privy lists wallets by
  owner, not by user. Listing a user's keys (`getKeys`, `getTransactions` by public key) reads every page of the
  authorization key's wallets, so it slows as the total number of keys grows. Signing by public key looks the key up
  directly, with Privy's listing filtered to that key's address. `getTransactions` by public key also reads every page
  of each key-quorum key's Privy intents and each intent's state, so it slows as a key's history grows. It leaves out
  raw-sign intents of `bytes`, which only another tool with the same app secret can have opened.

## CIP-0103 composition

The Gateway is a CIP-0103 wallet. A dApp reaches it through `@canton-network/dapp-sdk`, and the Gateway, not your
backend, prepares, signs (through the driver) and executes. That is the second path in
[CIP-0103 composition](cip-0103.md). Its keys are the Gateway's own Privy wallets, so a party there is never also
signed by your app-side provider. Keep each action on one path, from prepare to execute.

## Check the driver locally

`npm run check:gateway-driver` installs the published `@canton-network/core-signing-lib`, then typechecks and tests the
driver against this checkout's source, with fakes and no network. The published library has no `SigningProvider.PRIVY`
yet, so the check adds it (`local/core-signing-lib.ts`). `local/signing.test.ts` also runs the driver over this
repository's fake Privy API, to pin the signing boundary (hash, participant, hashing scheme, messages). It is not part
of `npm run verify`; CI runs it as a job that is not required. Its install has no lockfile, so the library's own
dependencies are not pinned.
