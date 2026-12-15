# Playground

A browser playground for `@fairmint/canton-privy-sdk`. The Canton side is always simulated: the participant, the
registry and the app backend run in memory and contact no Canton network. Privy is either simulated too, or live:

| Privy mode                | When                                                                                                         | Privy                                                                                                                                      |
| ------------------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Simulated                 | No app ID at build time (`appId` null in `privy.config.json`, no `VITE_PRIVY_APP_ID`), or `?privy=simulated` | An in-memory Ed25519 key shaped like Privy's `canton` wallet ([`useSimulatedPrivyWallet.ts`](src/useSimulatedPrivyWallet.ts)). No sign-in. |
| Live (default with an ID) | An app ID at build time (`privy.config.json` or `VITE_PRIVY_APP_ID`)                                         | Privy's real login and the user's real Privy `canton` embedded wallet ([`useLivePrivyWallet.ts`](src/useLivePrivyWallet.ts))               |

Keys and ledger state live in memory and clear on reload. A live Privy wallet is the user's own and stays.

Hosted at <https://privy.canton.fairmint.com>. When the build has a Privy app ID, the balloon next to the header's
"Simulated" badge links to the other mode.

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

## Live Privy

What is live and what is not:

- **Live:** Privy's login modal (email), the user's Privy `canton` embedded wallet (created with Privy's
  `useCreateWallet` on first sign-in), and Privy's `useSignRawHash`, which raw-signs the real hashes of the real
  prepared party topology and transactions. The SDK checks each signature against the wallet's key before the
  backend accepts it. The page's own dialog is the only consent: Privy shows nothing for a `canton` raw-hash
  signature.
- **Simulated:** the Canton participant, the registry, alice and the registrar's faucets, and the app backend (the
  SDK's real server, over the in-memory ledger). Nothing is submitted to a Canton network.
- **Not verified:** the in-page backend trusts the page. It does not verify the user's Privy access token. A real app
  does that on its server with `verifyPrivyRequest` from `/privy-node`, which needs `@privy-io/node`'s `PrivyClient`
  and so the app secret; and a check run in the same browser that holds the token would prove nothing. The server
  wallet below needs the app secret too, so it stays the local server's in-memory stand-in.

Only one file differs between the modes: [`useLivePrivyWallet.ts`](src/useLivePrivyWallet.ts) gives the page the same
wallet object [`useSimulatedPrivyWallet.ts`](src/useSimulatedPrivyWallet.ts) does, built with the SDK's `userWallet`
from Privy's `usePrivy`, `useCreateWallet` and `useSignRawHash`, under Privy's `PrivyProvider`
([`LivePrivyApp.tsx`](src/LivePrivyApp.tsx), loaded only in live mode). Onboarding, the CIP-0103 provider, the
token wallets and the approval dialog are the same code in both modes.

The app ID is public and lives in [`privy.config.json`](privy.config.json) (`appId`; null keeps the simulation).
`VITE_PRIVY_APP_ID` overrides it for a local run against your own Privy app (never the app secret, which Vite would
inline into the page):

```bash
VITE_PRIVY_APP_ID=<your app id> npm --prefix demo run dev     # or put it in demo/.env.local (see .env.example)
```

Then open <http://127.0.0.1:5173/>. Add `?privy=simulated` to switch back. A static build with an ID
(from the file, or `VITE_PRIVY_APP_ID=<id> npm --prefix demo run build`) is the hosted page.

The Privy app needs, in Privy's dashboard (see also [`docs/privy-setup.md`](../docs/privy-setup.md)):

- **Allowed origins** (Configuration, App settings, Domains): `http://127.0.0.1:5173`, `http://localhost:5173` and
  `https://privy.canton.fairmint.com`. Privy's SDK refuses to start on any other origin.
- **Login methods:** email (the page asks Privy for email only).
- **Embedded wallets** on, with the `canton` chain (an extended chain): the page creates the user's `canton` wallet
  on first sign-in. No server wallets, policies, key quorums or webhooks: those are for the server and
  organization wallets, which need the app secret.
- If the app requires MFA for signing, Privy shows its MFA step before each signature; cancelling it is a decline.

### Hosting

[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) builds the hosted page with the app ID in
[`privy.config.json`](privy.config.json), checked in: a Privy app ID ships in every Privy web page, so it is not a
secret and needs no GitHub variable. Null, the hosted page is the full simulation. Use a Privy app for this playground
alone: anyone can sign in to it from the hosted page, and its users' `canton` wallets are real Privy wallets.

## What the page shows

- A user wallet: sign in, create a party, connect a CIP-0103 provider, submit a command through the
  approval dialog. The Code tab shows the 1.0 API behind it.
- A token wallet over that provider, built with the SDK you pick (below): mint offers, a transfer
  offer to alice and its withdrawal, incoming offers, and a wallet ownership proof. The registrar and
  alice are simulated; their faucet buttons act outside CIP-0103.
- A managed (server) wallet and a local note, on the local server only.
- The status button (top right) opens the activity: recent results, the signer, the simulated
  ledger's contents, and Reset.

The page is built with [Mantine](https://mantine.dev) components with Fairmint's colors ([`src/theme.ts`](src/theme.ts)) and no custom CSS: the
presentation is in [`src/components/`](src/components), the logic in the `src/*.ts` files and `integrations/`.

## Two SDK paths

The token wallet exists twice, once per SDK, so you can pick the SDK you prefer and integrate
towards it, and so we can compare the code each SDK makes a consumer write. Both paths have the same
features, read the same simulated ledger (switching keeps your party and tokens), and submit every
write through the same CIP-0103 provider, so the user approves each one in the app's dialog and
Privy signs it.

| Path                      | Code                                                  | Where it runs                                                                                                                                                                                   |
| ------------------------- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| canton-node-sdk `0.0.301` | [`integrations/node-sdk/`](integrations/node-sdk)     | `createWallet` runs in the page, on the CIP-0103 provider (`wallet.ts`). The app server only mounts node-sdk's ownership challenger (`server.ts`).                                              |
| DA wallet-sdk `1.7.0`     | [`integrations/wallet-sdk/`](integrations/wallet-sdk) | The app server reads the participant and builds each command (`server.ts`, served by `routes.ts`); the page calls it (`client.ts`) and submits each command through the provider (`wallet.ts`). |

Each folder holds its whole path, page half and app server half, routes and client included, so a
consumer can copy one folder. Both implement one small interface,
[`integrations/tokenWallet.ts`](integrations/tokenWallet.ts), and call their SDK directly: there is
no adapter layer. What they share is SDK-neutral: the simulated participant, registry and Privy
(`server/`), and the page (`src/`), which only mount each path's routes. `scripts/check-integrations.mjs`
(part of `npm run typecheck`) fails if the shared code imports either SDK, or one path imports the
other path's files or SDK, and prints each path's code lines. Today: node-sdk 99 for a real app (228
with the static build's stand-in), wallet-sdk 504.

[`COMPARISON.md`](COMPARISON.md) compares the two paths' consumer code in depth, with line links per
capability, a verdict per dimension and recommendations for both SDKs (`npm run comparison:lines`
recounts its ranges).

### Capability by capability

Lines are code lines (no comments or blank lines) in the path's files, as COMPARISON.md counts them.

| Capability                        | canton-node-sdk                                                                              | DA wallet-sdk                                                                                                                                                                          | Lines (node / DA) |
| --------------------------------- | -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- |
| Setup                             | `createWallet({ provider, partyId, network, registry, cantonCoin, isActive })`               | `SDK.create({ ledgerClientUrl, auth, synchronizerId, token })` on the app server, created lazily and retried                                                                           | 8 / 19            |
| Mint offers (DA Utility Registry) | the DEMO token's `mintOffers`, `acceptMintOffer(cid)`                                        | By hand: an ACS read by template (`acsReader.raw`), a registrar trust check against `token.find(...).admin`, the Utilities API choice-context fetch and the `MintOffer_Accept` command | 2 / 72            |
| Balance                           | `walletTokens(state)`, the DEMO token's `available`                                          | By hand: `utxos.list` filtered and summed with decimal.js                                                                                                                              | 7 / 7             |
| Incoming and outgoing offers      | the DEMO token's `offers.incoming` / `.outgoing`                                             | By hand: `transfer.pending` filtered, split by sender and receiver, memo read from the reason key                                                                                      | 2 / 14            |
| Transfer                          | `planTransfer` then `plan.submit()`; the plan names the registry's kind (`offer`)            | `transfer.create`; DA drops the registry's `transferKind`, so there is no preview                                                                                                      | 13 / 26           |
| Accept, reject, withdraw          | One call each                                                                                | `transfer.accept` / `.reject` / `.withdraw` (built on the server, submitted by the page)                                                                                               | 3 / 17            |
| Ownership proof                   | `requestWalletOwnershipVerdict` in the page, `createWalletOwnershipChallenger` on the server | By hand: the message format, `signMessage` and `getPrimaryAccount`, DER to raw key, `keys.fingerprint`, `verifySignedTxHash`, a challenge store                                        | 36 / 106          |
| App server routes and client      | The challenger's two handlers                                                                | Four routes with hand-written body checks, a client, and the types they share                                                                                                          | 15 / 170          |
| Session end (`isActive`)          | An option of `createWallet`                                                                  | Checked by hand before and after each build                                                                                                                                            | 1 / 2             |
| Running in the browser            | Yes: reads and writes go through the CIP-0103 provider                                       | No: `SDK.create` takes a CIP-0103 provider, but first reads `/v2/authenticated-user`, which a dApp provider does not serve; so reads and builds need an app server                     |                   |
| Errors                            | `WalletSubmitError { outcome, code }`                                                        | The provider's raw CIP-0103 error (`code` only)                                                                                                                                        |                   |
| Test seams                        | `registry.fetch`, and the ownership client's `fetch`                                         | `ledgerProvider` for the ledger; the registry client uses the global `fetch` (the playground wraps it, `server/simulatedNetwork.ts`)                                                   |                   |
| Preapproval create                | `createTransferPreapproval` (tested only)                                                    | No call                                                                                                                                                                                |                   |

Notes from the tests (`integrations/**/*.test.ts`, every shared check runs once per path, each path
through its own HTTP routes on the local server's API):

- DA's transfer, accept, reject and withdraw commands pass the SDK's default `tokenStandardPolicy`
  unchanged. DA always writes the reason key, as `""` when there is no memo; the policy accepts it.
- `SDK.create({ ledgerProvider })` over the user's provider fails at its first read,
  `/v2/authenticated-user`.
- node-sdk's challenger is Node-only by design, so the static build answers its two routes with a
  stand-in in the page
  ([`integrations/node-sdk/pageVerifier.ts`](integrations/node-sdk/pageVerifier.ts)); the page code is
  the same.
- DA's cached ACS reader follows `/v2/updates`, which the simulated participant does not serve; the
  wallet-sdk path reads mint offers with the uncached `acsReader.raw`, as DA's token namespace does.
- The CNTN organization mint accept (`server/organization/`) builds its command by hand and uses
  neither SDK. The other organization examples below build theirs with node-sdk's `wallet.prepare`.

## Organization examples

Each runs on the simulated participant and in-memory Privy, prints what happened, and has a test in
`integrations/node-sdk/` or `server/organization/`:

| Command                       | What it shows                                                                                                                                                                             |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run org:one-signer`      | One member approves alone, then a backup signer is added on the same party (discouraged; shows why).                                                                                      |
| `npm run org:m-of-n`          | 2 of 3 members approve; a member is replaced on the same party, then a CNTN mint offer is accepted.                                                                                       |
| `npm run org:state`           | A read-only provider (`ledgerApi` only, as the organization's party) under node-sdk's `createWallet`: balance, incoming and outgoing offers, mint offers. Writes are refused.             |
| `npm run org:token-actions`   | Every CNTN action an app may need (mint accept and reject, transfer reject and withdraw, preapproval create and remove), each built by `wallet.prepare`, proposed, approved and executed. |
| `npm run org:send-burn`       | A send and a burn under `organization(spec).deadline()`, and a deadline too short to settle refused.                                                                                      |
| `npm run org:signers`         | Changing 2 of 3 signers to 3 of 4: the pending proposal is superseded and re-proposed to the new signers, and the party stays the same.                                                   |
| `npm run org:ownership-proof` | A message proposal proves the organization owns its party; node-sdk's `verifyWalletOwnership` checks it.                                                                                  |

The playground adds no rule of its own (`server/organization/organizationApp.ts`): members propose and approve, and
what the organization sends, to whom, and what it signs is theirs to decide.

## Real participants

The playground proves nothing about a live Canton network, in either Privy mode. The reference backend
([`examples/devnet-reference`](../examples/devnet-reference)) runs against a real participant: this repository's CI
runs its smoke on LocalNet.

The simulated participant never refuses a late execute. The record-time check
([`scripts/localnet-record-time.ts`](scripts/localnet-record-time.ts), `npm run localnet:record-time`) runs this
playground's organization flow and in-memory Privy against a LocalNet whose record-time tolerance is lowered to 180
seconds, and checks where the ledger refuses a late approval. How to run it:
[CONTRIBUTING.md](../CONTRIBUTING.md#live-checks).
