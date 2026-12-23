# canton-privy-sdk documentation

The package's public documentation. The [README](../README.md) takes you from install to a first signed transaction.
Then pick the page for your task.

## Start here

| Page                                        | Read it when                                                                                                        |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| [Concepts](concepts.md)                     | You are new to Canton or Privy, or you choose between a user, server and organization wallet.                       |
| [Integration guide](integration-guide.md)   | You build the integration: the backend on any framework, the page, server wallets, organizations, unknown outcomes. |
| [Privy setup](privy-setup.md)               | You configure Privy: dashboard settings, keys, policies, key quorums, webhooks.                                     |
| [Ledger clients](ledger-clients.md)         | You choose how your server reaches the participant's Ledger API.                                                    |
| [Supported versions](supported-versions.md) | You check which Canton, Splice, Privy and Node versions work.                                                       |
| [MainNet checklist](mainnet-checklist.md)   | You move a working DevNet integration to MainNet.                                                                   |

## Wallets and approvals

| Page                                    | What it covers                                                                                                   |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| [Signing boundary](signing-boundary.md) | What the browser may hold and propose, what the backend checks, what a signature authorizes, what the user sees. |
| [Token standard](token-standard.md)     | Token actions, other token registries, rules for your own Daml choices, and how to test a policy.                |
| [Organizations](organizations.md)       | Wallets owned by a Privy key quorum: approvals, signer changes, your own templates, messages, webhook and sweep. |
| [Recovery](recovery.md)                 | What to do when a login, a signer or a key is lost, a key leaks, or an approved change was not adopted.          |
| [CIP-0103](cip-0103.md)                 | This SDK next to CIP-0103 wallets and the Wallet Gateway: when to use which.                                     |
| [Wallet Gateway](wallet-gateway.md)     | The Privy signing driver for the Wallet Gateway. Not in a Gateway release yet.                                   |

## Server side

| Page                                | What it covers                                                                                      |
| ----------------------------------- | --------------------------------------------------------------------------------------------------- |
| [Configuration](configuration.md)   | The options of the server, the hooks and the main browser functions: defaults and limits.           |
| [Wire spec](wire-spec.md)           | `canton-privy-rpc` v1: every request, response, token and rule a backend implements.                |
| [Errors](errors.md)                 | Every error code with its outcome, category, wire code and retry rule.                              |
| [Replay stores](replay-stores.md)   | Claim-once storage for several server instances, when to set `shared: true`, and its contract test. |
| [DevNet funding](devnet-funding.md) | How to get Canton Coin on DevNet for a test party.                                                  |
| [Vectors](vectors/)                 | JSON test vectors generated from the test suite. See its README for licensing.                      |

## Project

| Page                               | What it covers                                                          |
| ---------------------------------- | ----------------------------------------------------------------------- |
| [Versioning](versioning.md)        | Semver rules, the Privy-break rule, fixes and upgrades, who to contact. |
| [Security policy](../SECURITY.md)  | How to report a vulnerability.                                          |
| [Contributing](../CONTRIBUTING.md) | Setup, checks and rules for a change.                                   |
| [Changelog](../CHANGELOG.md)       | What changed in each release.                                           |

## Examples

The TypeScript examples are in [`examples/`](../examples/), and CI typechecks each one. The examples in this repository
build the SDK from source. In your own app, install the published package.

| Example                                                             | What it shows                                                                      |
| ------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| [`react-user-wallet`](../examples/react-user-wallet/)               | A user wallet in React with `useCantonPrivy` and `useConfirmQueue`.                |
| [`devnet-reference`](../examples/devnet-reference/)                 | The DevNet reference backend, wired to DA's `LedgerProvider` or node-sdk.          |
| [`wallet-sdk-server-wallet`](../examples/wallet-sdk-server-wallet/) | A server wallet with `@canton-network/wallet-sdk`.                                 |
| [`outcome-lookup`](../examples/outcome-lookup/)                     | Never pay twice: record each payment before it is signed, and look its outcome up. |
| [`daml`](../examples/daml/)                                         | A small Daml package, and the rules that let a wallet sign its commands.           |
| [`organization-approvals`](../examples/organization-approvals/)     | An organization: the backend proposes, each member checks and approves.            |
| [`dapp-sdk-browser`](../examples/dapp-sdk-browser/)                 | The SDK's provider behind `@canton-network/dapp-sdk`.                              |
| [`wallet-gateway-privy`](../examples/wallet-gateway-privy/)         | A Wallet Gateway built with the Privy driver, and a page that uses it.             |
| [`conformance-python`](../examples/conformance-python/)             | A Python server written from the wire spec, which passes the runner.               |

The [playground](../demo/) is a simulation over an in-memory participant, not evidence of a live integration. The
[live checks](../CONTRIBUTING.md#live-checks) run against Privy and a LocalNet participant.
