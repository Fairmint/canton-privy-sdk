# Server wallet for wallet-sdk

A script that uses a Privy server wallet as the external signer of Canton's official
[`@canton-network/wallet-sdk`](https://www.npmjs.com/package/@canton-network/wallet-sdk) 1.9.0. There is no backend
route and no user. wallet-sdk builds and submits, Privy signs, and this SDK checks what is signed. It:

1. finds or creates the Privy `canton` wallet `example/treasury` (`createPrivyCantonSigner`);
2. onboards its party, with the hint `treasury`;
3. accepts the Amulet (Canton Coin) transfers that wait for the party;
4. transfers 10 Amulet to `RECIPIENT`, and prints the update ID.

Before every signature the signer recomputes the hash from the bytes, reads the command from them and asks `policy` in
`index.ts`. That policy allows this party's onboarding, accepting a transfer to it, and one transfer of at most 10 Amulet to
`RECIPIENT`. Everything else is refused.

> [!IMPORTANT]
> wallet-sdk prepares under hashing scheme V2, which signs no expiry, so the ledger does not stop a late submission. For
> payouts, prefer `server.serverWallet(...).provider()`, which uses V3.

Use this when you already have a wallet-sdk backend. For a wallet behind the SDK's own server and policy, use
`server.serverWallet` ([integration guide](../../docs/integration-guide.md#policy-managed-server-wallet)).

## Environment

| Variable                           | What                                                                                                                                     |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `PRIVY_APP_ID`, `PRIVY_APP_SECRET` | The Privy app.                                                                                                                           |
| `PRIVY_AUTHORIZATION_KEY`          | The app's P-256 key, base64 PKCS#8 ([how to make one](../../docs/privy-setup.md#the-app-secret-and-the-authorization-key)).              |
| `PRIVY_POLICY_ID`                  | The wallet's Privy policy, owned by that key ([`createPrivyCantonPolicy`](../../docs/privy-setup.md#policies)).                          |
| `LEDGER_URL`                       | The participant's Ledger JSON API base URL.                                                                                              |
| `AUTH_TOKEN`                       | The participant user's access token, also sent to the registry. The user needs the right to create external parties and to act for them. |
| `PARTICIPANT_ID`                   | The participant's ID, `name::1220…`, without `PAR::`. The new party may be hosted there only.                                            |
| `REGISTRY_URL`                     | The token-standard registry for Amulet.                                                                                                  |
| `RECIPIENT`                        | The party that receives the transfer.                                                                                                    |

## Run it

On DevNet or LocalNet ([LocalNet commands](../devnet-reference/README.md#localnet)). From the repository root:

```sh
npm install --package-lock=false
npm --prefix examples/wallet-sdk-server-wallet install --package-lock=false
npm --prefix examples/wallet-sdk-server-wallet start   # builds the SDK first
```

- **The transfer needs Canton Coin.** A new party holds none, so the first run creates the party and then fails at the
  transfer. Send Canton Coin to the party it printed ([DevNet funding](../../docs/devnet-funding.md)), then run it again:
  the wallet is found, not created, and the transfer you sent is accepted first.
- **A run that failed after `submit`:** read the error's `outcome`. With `rejected`, nothing executed and you can run it
  again. With `unknown`, it may have executed: look the transfer up first, because every run is a new transfer.
