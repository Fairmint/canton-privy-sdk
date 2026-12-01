# Playground (simulation)

A browser playground for `@fairmint/canton-privy-sdk`. Everything in it is simulated: the Privy
`canton` wallet, the participant, the backend. It contacts no Privy account and no Canton network.
Keys and state live in memory and clear on reload.

Hosted at <https://privy.canton.fairmint.com>.

## Run it locally

```bash
npm install --package-lock=false      # in the repository root
npm --prefix demo install --package-lock=false
npm --prefix demo run dev             # simulation server and page, local
npm --prefix demo test                # both SDK paths
npm --prefix demo run build           # typecheck, the path check, and static build
```

Open <http://127.0.0.1:5173/?sdk=node-sdk> or <http://127.0.0.1:5173/?sdk=wallet-sdk>, or use the
switch in the header. The static build runs the same simulated backend inside the page, with both
paths: <https://privy.canton.fairmint.com/?sdk=node-sdk> and
<https://privy.canton.fairmint.com/?sdk=wallet-sdk>. Managed (server) wallets need the local server.

## What the page shows

- A user wallet: sign in, create a party, connect a CIP-0103 provider, submit a command through the
  approval dialog. The "integrator code" panel shows the 1.0 API behind it.
- A token wallet over that provider, built with the SDK you pick (below): mint offers, a transfer
  offer to alice and its withdrawal, incoming offers, and a wallet ownership proof. The registrar and
  alice are simulated; their faucet buttons act outside CIP-0103.
- A managed (server) wallet and a local note, on the local server only.

## Two SDK paths

The token wallet exists twice, once per SDK, so you can pick the SDK you prefer and integrate
towards it, and so we can compare the code each SDK makes a consumer write. Both paths have the same
features, read the same simulated ledger (switching keeps your party and tokens), and submit every
write through the same CIP-0103 provider, so the user approves each one in the app's dialog and
Privy signs it.

| Path                      | Code                                                  | Where it runs                                                                                                                       |
| ------------------------- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| canton-node-sdk `0.0.301` | [`integrations/node-sdk/`](integrations/node-sdk)     | `createWallet` runs in the page, on the CIP-0103 provider. The app server issues and verifies the ownership challenge only.         |
| DA wallet-sdk `1.7.0`     | [`integrations/wallet-sdk/`](integrations/wallet-sdk) | The app server reads the participant and builds each command (`server.ts`); the page submits it through the provider (`wallet.ts`). |

Both implement one small interface, [`integrations/tokenWallet.ts`](integrations/tokenWallet.ts),
and call their SDK directly: there is no adapter layer. What they share is SDK-neutral: the
simulated participant, registry and Privy (`server/`), and the page (`src/`).
`scripts/check-integrations.mjs` (part of `npm run typecheck`) fails if the shared code imports
either SDK or one path imports the other's, and prints each path's code lines. Today: node-sdk 194
(of which 76 are the static build's page verifier), wallet-sdk 378.

[`COMPARISON.md`](COMPARISON.md) compares the two paths' consumer code in depth, with line links per
capability, a verdict per dimension and recommendations for both SDKs.

### Capability by capability

Lines are code lines (no comments or blank lines) in the path's files.

| Capability                        | canton-node-sdk                                                                      | DA wallet-sdk                                                                                                                                                                          | Lines (node / DA) |
| --------------------------------- | ------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- |
| Setup                             | `createWallet({ provider, partyId, network, registry, isActive })` in the page       | `SDK.create({ ledgerClientUrl, auth, synchronizerId, token })` on the app server, created lazily and retried                                                                           | 7 / 16            |
| Mint offers (DA Utility Registry) | `loadState().mintOffers`, `acceptMintOffer(cid)`                                     | By hand: an ACS read by template (`acsReader.raw`), a registrar trust check against `token.find(...).admin`, the Utilities API choice-context fetch and the `MintOffer_Accept` command | 1 / 75            |
| Balance                           | `balances[].unlocked`                                                                | By hand: `utxos.list` summed with decimal.js                                                                                                                                           | 1 / 6             |
| Incoming and outgoing offers      | `transferOffers.incoming` / `.outgoing`                                              | By hand: `transfer.pending` split by sender and receiver, memo read from the reason key                                                                                                | 2 / 17            |
| Transfer                          | `planTransfer` then `plan.submit()`; the plan names the registry's kind (`offer`)    | `transfer.create`; DA drops the registry's `transferKind`, so there is no preview                                                                                                      | 8 / 10            |
| Accept, reject, withdraw          | One call each                                                                        | `transfer.accept` / `.reject` / `.withdraw` (built on the server, submitted by the page)                                                                                               | 3 / 9             |
| Ownership proof                   | `proveWalletOwnership` in the page, `verifyWalletOwnership` on the server            | By hand: the message format, `signMessage` and `getPrimaryAccount`, DER to raw key, `keys.fingerprint`, `verifySignedTxHash`                                                           | 41 / 112          |
| Session end (`isActive`)          | An option of `createWallet`                                                          | Checked by hand before and after each build                                                                                                                                            | 1 / 2             |
| Running in the browser            | Yes: reads and writes go through the CIP-0103 provider                               | No: `SDK.create` needs `/v2/authenticated-user` and a participant token, so reads and builds need an app server, three routes and a round trip per action                              |                   |
| Errors                            | `WalletSubmitError { outcome, code }`                                                | The provider's raw CIP-0103 error (`code` only)                                                                                                                                        |                   |
| Test seams                        | `registry.fetch` can be passed                                                       | None: the ledger and registry clients use the global `fetch` (the playground wraps it, `server/simulatedNetwork.ts`)                                                                   |                   |
| Preapproval create                | `createTransferPreapproval` (tested only; the simulated participant does not run it) | No call                                                                                                                                                                                |                   |

Notes from the tests (`integrations/**/*.test.ts`, every shared check runs once per path):

- DA's transfer, accept, reject and withdraw commands pass the SDK's default `tokenStandardPolicy`
  unchanged. DA always writes the reason key, as `""` when there is no memo; the policy accepts it.
- node-sdk's `verifyWalletOwnership` is exported from the Node-only package root, so the static
  build checks node-sdk proofs with a page verifier
  ([`integrations/node-sdk/pageVerifier.ts`](integrations/node-sdk/pageVerifier.ts)).
- DA's cached ACS reader follows `/v2/updates`; the wallet-sdk path reads mint offers with the
  uncached `acsReader.raw`, as DA's token namespace does.
- The CNTN organization mint accept (`server/organization/`) builds its command by hand and uses
  neither SDK.

## Real network evidence

The playground proves nothing about a live network. For updates verified on DevNet, see
[`docs/devnet-evidence.md`](../docs/devnet-evidence.md).
