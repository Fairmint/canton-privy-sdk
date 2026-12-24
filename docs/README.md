# Documentation

New here? Do the [Quickstart](../README.md#quickstart), then come back for the page you need.

```mermaid
flowchart LR
    A["<b>Learn</b><br/>Concepts"] --> B["<b>Build</b><br/>Quickstart,<br/>Integration guide"]
    B --> C["<b>Decide</b><br/>What users may sign,<br/>what they see"]
    C --> D["<b>Harden</b><br/>Outcomes,<br/>Production settings"]
    D --> E["<b>Launch</b><br/>MainNet checklist"]
```

## I want to…

| Task                                               | Page                                                                       |
| -------------------------------------------------- | -------------------------------------------------------------------------- |
| Learn the words, or choose a kind of wallet        | [Concepts](concepts.md)                                                    |
| Build the server and the page                      | [Integration guide](integration-guide.md)                                  |
| Set up the Privy dashboard, keys and policies      | [Privy setup](privy-setup.md)                                              |
| Use Canton's dapp-sdk, or offer several wallets    | [CIP-0103 and dapp-sdk](cip-0103.md)                                       |
| Show balances, send and accept tokens              | [Send and receive tokens](token-transfers.md)                              |
| Connect wallet-sdk or another client to my server  | [Ledger clients](ledger-clients.md)                                        |
| See which official Canton SDKs it works with       | [Supported versions](supported-versions.md#cantons-official-sdks)          |
| Allow my own Daml choices, or another token        | [Token standard](token-standard.md)                                        |
| Have several people approve each transaction       | [Organizations](organizations.md)                                          |
| Handle an error, and never pay twice               | [Outcomes](outcomes.md)                                                    |
| Run several instances, set limits, rotate a secret | [Production settings](production.md), [Replay stores](replay-stores.md)    |
| Get test Canton Coin                               | [DevNet funding](devnet-funding.md)                                        |
| Go live                                            | [MainNet checklist](mainnet-checklist.md)                                  |
| Handle a lost login, a leaked key or a leaver      | [Recovery](recovery.md)                                                    |
| Review the security model                          | [Signing boundary](signing-boundary.md), [Security policy](../SECURITY.md) |
| Hold a Wallet Gateway's keys in Privy              | [Wallet Gateway](wallet-gateway.md)                                        |
| Write the backend in another language              | [Wire spec](wire-spec.md), [test vectors](vectors/)                        |

## Reference

| Page                                        | What it lists                                               |
| ------------------------------------------- | ----------------------------------------------------------- |
| [Configuration](configuration.md)           | Every option, its default and when to change it             |
| [Errors](errors.md)                         | Every error code, its outcome and whether to retry          |
| [Supported versions](supported-versions.md) | Canton, Splice, Privy and Node versions, and bundle sizes   |
| [Public API](../api/)                       | Every exported name and its declaration, one file per entry |
| [Versioning](versioning.md)                 | What a version number means, and where fixes go             |
| [Changelog](../CHANGELOG.md)                | What changed in each release                                |

Runnable code is in [`examples/`](../examples/README.md). For a coding agent, start at [`AGENTS.md`](../AGENTS.md) or
[`llms.txt`](../llms.txt).
