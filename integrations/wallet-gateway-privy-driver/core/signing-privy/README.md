# @canton-network/core-signing-privy

This package provides a signing driver for integrating the Wallet Gateway with
[Privy](https://www.privy.io/) server wallets. It implements the `SigningDriverInterface` defined
in `@canton-network/core-signing-lib`. Keys are Privy wallets on the `canton` chain: Privy holds
them, and the Wallet Gateway only sees public keys and signatures.

The driver is a thin wrapper over the Wallet Gateway driver methods of
[`@fairmint/canton-privy-sdk`](https://www.npmjs.com/package/@fairmint/canton-privy-sdk)
(`privySigningDriverMethods`, from its `/privy-node` entry).

## Installation

This package is part of the Wallet Gateway monorepo and is typically installed as a workspace dependency.

```bash
pnpm add @canton-network/core-signing-privy
```

## Usage

```typescript
import PrivySigningDriver, {
    type PrivyConfig,
} from '@canton-network/core-signing-privy'

const config: PrivyConfig = {
    appId: '<Privy app ID>',
    appSecret: '<Privy app secret>',
    authorizationKey: '<authorization private key, base64 PKCS#8 P-256>',
    participantId: 'participant1::1220...',
    privyPolicyIds: ['<Privy policy ID>'],
}

// Throws on a missing or malformed value (participant ID, authorization key)
const driver = new PrivySigningDriver(config)
```

The driver uses external parties (`PartyMode.EXTERNAL`): the Wallet Gateway takes the public key
from `createKey`, builds the party's topology transactions, has the driver sign their hash, and
allocates the party. It needs the user's `sub` claim: each Wallet Gateway user reaches only their
own keys. The `sub` may come from any identity provider, so the driver keys a user's wallets by the
SHA-256 of the exact `sub`, never by the `sub` itself: `alice` and `did:privy:alice` are two users
with separate keys.

### Features

- **Key Management**:
    - `createKey`: Creates a Privy `canton` wallet owned by the authorization key, with the
      `privyPolicyIds` policies. Creating a key with the same name again for the same user returns
      the same key.
    - `getKeys`: Lists the user's keys.
- **Signing**:
    - `signTransaction`: Signs a prepared transaction or a party's topology transactions. The
      driver does not sign the hash it is given blind: it recomputes it from the transaction
      (under the configured `hashingSchemeVersion`, V3 by default) or from the topology transactions, and refuses a hash it cannot
      recompute. It signs a transaction only for the key's own party, and a topology only for that
      party hosted on `participantId` alone. It signs transactions under one hashing scheme,
      `hashingSchemeVersion` (V3 unless configured). It verifies the signature before returning it.
- **Transaction Monitoring**:
    - `getTransaction`, `getTransactions` and `subscribeTransactions`: A key signs at once, so a
      transaction is `signed` on return. The driver keeps the signed transactions in memory, per
      user: up to 1,000 per user, for up to 1,000 users, least recently used evicted first.
- **Configuration**:
    - `getConfiguration`: Returns the provider, the party mode, `participantId` and the policy ID,
      never a secret.
    - `setConfiguration`: Changes nothing; the configuration is fixed when the driver is built.

`signMessage` is not supported: the driver returns an error without calling Privy. A blank `sub`
gets an error from every method.

## Configuration

The driver accepts a `PrivyConfig` object:

| Property               | Type       | Description                                                                                                                         |
| :--------------------- | :--------- | :---------------------------------------------------------------------------------------------------------------------------------- |
| `appId`                | `string`   | Privy app ID.                                                                                                                       |
| `appSecret`            | `string`   | Privy app secret.                                                                                                                   |
| `authorizationKey`     | `string`   | Authorization private key, base64 PKCS#8 P-256. It owns every key the driver makes.                                                 |
| `participantId`        | `string`   | The participant that hosts the parties.                                                                                             |
| `privyPolicyIds`       | `string[]` | Privy policy IDs that every key gets, and every key it signs with must carry.                                                       |
| `hashingSchemeVersion` | `string`   | Optional. `HASHING_SCHEME_VERSION_V3` (default) or `HASHING_SCHEME_VERSION_V2`. Match the Wallet Gateway's `hashingScheme.version`. |

### Privy setup

1. Create a Privy app and note its app ID and app secret.
2. Create an authorization key (P-256) in the Privy dashboard. Its private key goes in the Wallet
   Gateway's environment, never in the config file.
3. Create a Privy policy for `canton` wallets, owned by the authorization key, that allows raw
   signing and denies `exportPrivateKey`, and note its ID. `createPrivyCantonPolicy` from
   `@fairmint/canton-privy-sdk/privy-node` creates one. Privy enforces it on every signature.

### Wallet Gateway Configuration

When running the Wallet Gateway (Remote), listing `privy` under `signingProviders` opts the
provider in:

- `signingProviders.privy.appId`: Privy app ID. Required.
- `signingProviders.privy.participantId`: The participant that hosts the parties. Required.
- `signingProviders.privy.privyPolicyIds`: Privy policy IDs for the keys. Required.
- `signingProviders.privy.appSecretEnv`: Name of the environment variable that holds the app
  secret. Defaults to `PRIVY_APP_SECRET`.
- `signingProviders.privy.authorizationKeyEnv`: Name of the environment variable that holds the
  authorization private key. Defaults to `PRIVY_AUTHORIZATION_KEY`.
- `signingProviders.privy.hashingSchemeVersion`: The only hashing scheme the driver signs under.
  Set it to the Wallet Gateway's `hashingScheme.version`. Defaults to `HASHING_SCHEME_VERSION_V3`.

The secret values stay in those environment variables and are never stored in the config file. If
a value is missing, or the driver refuses it (a malformed participant ID or authorization key), the
Wallet Gateway does not register the provider and reports a warning at startup.

```json
{
    "signingProviders": {
        "privy": {
            "appId": "<Privy app ID>",
            "participantId": "participant1::1220...",
            "privyPolicyIds": ["<Privy policy ID>"],
            "appSecretEnv": "PRIVY_APP_SECRET",
            "authorizationKeyEnv": "PRIVY_AUTHORIZATION_KEY"
        }
    }
}
```

## Limits

- The Wallet Gateway user approves each transaction in the Wallet Gateway. The driver adds its
  own checks (the hash, the party, the participant) and Privy enforces its policies; it does not
  judge what a transaction does.
- One driver serves one participant. A party on another participant cannot be created with it.
- Signed transactions are kept in memory. After a Wallet Gateway restart, on another replica, or
  once the user's history is evicted (more than 1,000 users since the user's last request),
  `getTransaction` does not find a transaction signed before; sign it again.
- About 1,000 keys in all. Privy lists wallets by owner, not by user, and every user's key has
  the same owner: the authorization key. A listing reads at most 10 pages of 100 wallets, every
  user's included. Past that, `getKeys`, `getTransactions` by public key and `signTransaction` by
  public key fail with `PRIVY_UNAVAILABLE`, unless the driver created or listed that key since
  the Wallet Gateway started. The Wallet Gateway names keys by public key when it signs a
  transaction, and lists them before it creates a party.
- Hashing scheme V4 is not used: the Wallet Gateway configures V2 or V3.
- Errors carry the Canton Privy error code (for example `PRIVY_POLICY_DENIED`) and a safe
  message, never Privy's response body or a secret.

## License

Apache-2.0
