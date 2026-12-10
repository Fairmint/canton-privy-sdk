# canton-privy-sdk documentation

These pages are the package's public documentation. They replace the old project wiki. Start with the
[repository README](../README.md) for the quick starts, then pick the page for your task.

## Start here

| Page                                        | Read it when                                                                |
| ------------------------------------------- | --------------------------------------------------------------------------- |
| [Integration guide](integration-guide.md)   | You are adding Canton signing to an app that already uses Privy.            |
| [Privy setup](privy-setup.md)               | You configure the Privy dashboard: wallets, origins, policies, signer keys. |
| [Ledger clients](ledger-clients.md)         | You choose how your server reaches the participant's Ledger API.            |
| [Supported versions](supported-versions.md) | You check which Canton, Splice, Privy and Node versions work.               |
| [MainNet checklist](mainnet-checklist.md)   | You move a working DevNet integration to MainNet.                           |

## Wallets and approvals

| Page                                    | What it covers                                                                                                   |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| [Signing boundary](signing-boundary.md) | What the browser may hold and propose, what the backend checks, what a signature authorizes, what the user sees. |
| [Token standard](token-standard.md)     | Token actions, rule packs, and how to allow your own Daml choices.                                               |
| [Organizations](organizations.md)       | Organization wallets owned by a Privy key quorum: setup, approvals, signer changes.                              |
| [Recovery](recovery.md)                 | What survives when a user or signer loses access, and what does not.                                             |
| [CIP-0103](cip-0103.md)                 | The SDK's provider next to CIP-0103 wallets and the Wallet Gateway. When to use which.                           |
| [Wallet Gateway](wallet-gateway.md)     | The Privy signing driver for the Wallet Gateway: setup, what it signs, limits. Not in a Gateway release yet.     |

## Server side

| Page                                | What it covers                                                                       |
| ----------------------------------- | ------------------------------------------------------------------------------------ |
| [Wire spec](wire-spec.md)           | `canton-privy-rpc` v1: every request, response, token and rule a backend implements. |
| [Errors](errors.md)                 | Every error code with its outcome, category, wire code and retry rule.               |
| [Replay stores](replay-stores.md)   | Claim-once storage for several server instances, and its contract test.              |
| [DevNet funding](devnet-funding.md) | How to get Canton Coin on DevNet for a test party.                                   |
| [Vectors](vectors/)                 | JSON test vectors generated from the test suite.                                     |

## Project

| Page                                                    | What it covers                                                          |
| ------------------------------------------------------- | ----------------------------------------------------------------------- |
| [Versioning](versioning.md)                             | Semver rules, the Privy-break rule, the support window, who to contact. |
| [Differences from the grant](differences-from-grant.md) | Where 1.0 differs from the Canton Dev Fund proposal, and why.           |
| [Security policy](../SECURITY.md)                       | How to report a vulnerability.                                          |
| [Contributing](../CONTRIBUTING.md)                      | Setup, checks and rules for a change.                                   |
| [Changelog](../CHANGELOG.md)                            | What changed in each release.                                           |

## Examples

Each TypeScript example is a private package in [`examples/`](../examples/), and `npm run examples:typecheck` checks it
against the built package. `conformance-python` is a Python server: the CI conformance job runs it.

| Example                                                             | What it shows                                                              |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| [`react-user-wallet`](../examples/react-user-wallet/)               | A user wallet in React with `useCantonPrivy` and `useConfirmQueue`.        |
| [`devnet-reference`](../examples/devnet-reference/)                 | The DevNet reference backend, wired to DA's `LedgerProvider` or node-sdk.  |
| [`wallet-sdk-server-wallet`](../examples/wallet-sdk-server-wallet/) | A server wallet with `@canton-network/wallet-sdk`.                         |
| [`organization-approvals`](../examples/organization-approvals/)     | An organization: the backend proposes, each member checks and approves.    |
| [`dapp-sdk-browser`](../examples/dapp-sdk-browser/)                 | The SDK's provider behind `@canton-network/dapp-sdk`.                      |
| [`conformance-python`](../examples/conformance-python/)             | A Python server written from the wire spec alone, which passes the runner. |

The [playground](../demo/) is a simulation. It runs the SDK's real backend over an in-memory participant and a stand-in
Privy wallet. It is not evidence of a live integration: the reference backend's LocalNet smoke
([`devnet-reference`](../examples/devnet-reference/)) runs against a real participant, and the
[live checks](../CONTRIBUTING.md#live-checks) run against Privy.
