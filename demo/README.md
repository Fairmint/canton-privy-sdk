# Playground

A browser playground for `@fairmint/canton-privy-sdk`: sign in, create a party, approve and submit commands. The Canton
side is always simulated, so it contacts no Canton network. Privy is simulated or live. Hosted at
<https://privy.canton.fairmint.com>.

| Privy mode                | When                                                                                                         | Privy                                                                                                                                      |
| ------------------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Simulated                 | No app ID at build time (`appId` null in `privy.config.json`, no `VITE_PRIVY_APP_ID`), or `?privy=simulated` | An in-memory Ed25519 key shaped like Privy's `canton` wallet ([`useSimulatedPrivyWallet.ts`](src/useSimulatedPrivyWallet.ts)). No sign-in. |
| Live (default with an ID) | An app ID at build time (`privy.config.json` or `VITE_PRIVY_APP_ID`)                                         | Privy's real login and the user's real Privy `canton` embedded wallet ([`useLivePrivyWallet.ts`](src/useLivePrivyWallet.ts))               |

Keys and ledger state live in memory and clear on reload. A live Privy wallet is the user's own and stays. When the
build has a Privy app ID, the balloon next to the header's "Simulated" badge links to the other mode.

## Run it locally

```bash
npm install --package-lock=false      # in the repository root
npm --prefix demo install --package-lock=false
npm --prefix demo run dev             # simulation server and page, local
npm --prefix demo test                # both SDK paths
npm --prefix demo run build           # typecheck, the path check, and static build
```

Open <http://127.0.0.1:5173/?sdk=node-sdk> or <http://127.0.0.1:5173/?sdk=wallet-sdk>, or use the switch in the header.
The hosted static build runs the same simulated backend inside the page, with both paths. Managed (server) wallets
need the local server.

## What the page shows

- **A user wallet:** sign in, create a party, connect a CIP-0103 provider and submit a command through the approval
  dialog. The Code tab shows the 1.0 API behind it.
- **A token wallet** over that provider, built with the SDK you pick ([Two SDK paths](#two-sdk-paths)): mint offers, a
  transfer offer to alice and its withdrawal, incoming offers and a wallet ownership proof. The registrar and alice
  are simulated; their faucet buttons act outside CIP-0103.
- **A managed (server) wallet** and a local note, on the local server only.
- **The status button** (top right) opens the activity: recent results, the signer, the simulated ledger's contents,
  and Reset.

The page uses [Mantine](https://mantine.dev) components with Fairmint's colors ([`src/theme.ts`](src/theme.ts)) and no custom CSS. Presentation is in
[`src/components/`](src/components); logic is in the `src/*.ts` files and `integrations/`.

## Live Privy

The app ID is public and lives in [`privy.config.json`](privy.config.json) (`appId`; null keeps the simulation).
Point a local run at your own Privy app with `VITE_PRIVY_APP_ID` (never the app secret, which Vite would inline into
the page):

```bash
VITE_PRIVY_APP_ID=<your app id> npm --prefix demo run dev     # or put it in demo/.env.local (see .env.example)
```

Open <http://127.0.0.1:5173/>. Add `?privy=simulated` to switch back. A static build with an ID (from the file, or
`VITE_PRIVY_APP_ID=<id> npm --prefix demo run build`) is the hosted page.

What is live and what is not:

- **Live:** Privy's login modal (email), the user's Privy `canton` embedded wallet (created with `useCreateWallet` on
  first sign-in), and `useSignRawHash`, which raw-signs the real hashes of the real prepared topology and
  transactions. The SDK checks each signature against the wallet's key before the backend accepts it. The page's own
  dialog is the only consent: Privy shows nothing for a `canton` raw-hash signature.
- **Simulated:** the Canton participant, the registry, alice and the registrar's faucets, and the app backend (the
  SDK's real server over the in-memory ledger). Nothing is submitted to a Canton network.
- **Not verified:** the in-page backend trusts the page. It does not verify the user's Privy access token. A real app
  does that on its server with `verifyPrivyRequest` from `/privy-node`, which needs the app secret; a check in the
  same browser that holds the token would prove nothing. The server wallet needs the app secret too, so it stays the
  local server's in-memory stand-in.

Only one file differs between the modes: [`useLivePrivyWallet.ts`](src/useLivePrivyWallet.ts) gives the page the same
wallet object as [`useSimulatedPrivyWallet.ts`](src/useSimulatedPrivyWallet.ts), built with the SDK's `userWallet`
under Privy's `PrivyProvider` ([`LivePrivyApp.tsx`](src/LivePrivyApp.tsx), loaded only in live mode). Onboarding, the
CIP-0103 provider, the token wallets and the approval dialog are the same code in both modes.

### Privy app settings

The Privy app needs these in the dashboard (full setup: [`docs/privy-setup.md`](../docs/privy-setup.md)):

- **Allowed origins** (Configuration, App settings, Domains): `http://127.0.0.1:5173`, `http://localhost:5173` and
  `https://privy.canton.fairmint.com`. Privy's SDK refuses to start on any other origin.
- **Login methods:** email (the page asks Privy for email only).
- **Embedded wallets** on, with the `canton` chain (an extended chain). No server wallets, policies, key quorums or
  webhooks: those are for server and organization wallets, which need the app secret.
- If the app requires MFA for signing, Privy shows its MFA step before each signature; cancelling it is a decline.

### Hosting

[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) builds the hosted page with the app ID checked in at
[`privy.config.json`](privy.config.json). A Privy app ID ships in every Privy web page, so it is not a secret and
needs no GitHub variable. If it is null, the hosted page is the full simulation. Use a Privy app for this playground
alone: anyone can sign in from the hosted page, and those users' `canton` wallets are real Privy wallets.

## Two SDK paths

The token wallet exists twice, once per SDK, so you can pick the SDK you prefer and compare the code each makes a
consumer write. Both paths have the same features, read the same simulated ledger (switching keeps your party and
tokens), and submit every write through the same CIP-0103 provider, so the user approves each one in the app's dialog
and Privy signs it.

| Path                      | Code                                                  | Where it runs                                                                                                                                                                                   |
| ------------------------- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| canton-node-sdk `0.0.329` | [`integrations/node-sdk/`](integrations/node-sdk)     | `createWallet` runs in the page, on the CIP-0103 provider (`wallet.ts`). The app server only mounts node-sdk's ownership challenger (`server.ts`).                                              |
| DA wallet-sdk `1.9.0`     | [`integrations/wallet-sdk/`](integrations/wallet-sdk) | The app server reads the participant and builds each command (`server.ts`, served by `routes.ts`); the page calls it (`client.ts`) and submits each command through the provider (`wallet.ts`). |

Each folder holds its whole path, page half and server half, so a consumer can copy one folder. Both implement
[`integrations/tokenWallet.ts`](integrations/tokenWallet.ts) and call their SDK directly, with no adapter layer. The
shared code is SDK-neutral: the simulated participant, registry and Privy (`server/`), and the page (`src/`).
`scripts/check-integrations.mjs` (part of `npm run typecheck`) fails if shared code imports either SDK, or one path
imports the other's files or SDK, and prints each path's code lines. Today: node-sdk 99 for a real app (228 with the
static build's stand-in), wallet-sdk 504.

[`COMPARISON.md`](COMPARISON.md) compares the two paths capability by capability, with line links, a verdict per
dimension and recommendations for both SDKs (`npm run comparison:lines` recounts its ranges). In short: node-sdk has
calls for mint offers, balances, offer direction and ownership proofs, and runs in the page; wallet-sdk has none of
those and needs an app server between page and ledger.

Notes from the tests (`integrations/**/*.test.ts`; every shared check runs once per path, each through its own HTTP
routes on the local server's API):

- DA's transfer, accept, reject and withdraw commands pass the SDK's default `tokenStandardPolicy` unchanged. DA always
  writes the reason key, as `""` when there is no memo; the policy accepts it.
- `SDK.create({ ledgerProvider })` over the user's provider fails at its first read, `/v2/authenticated-user`.
- node-sdk's challenger is Node-only by design, so the static build answers its two routes with a stand-in in the page
  ([`integrations/node-sdk/pageVerifier.ts`](integrations/node-sdk/pageVerifier.ts)); the page code is the same.
- DA's cached ACS reader follows `/v2/updates`, which the simulated participant does not serve; the wallet-sdk path
  reads mint offers with the uncached `acsReader.raw`, as DA's token namespace does.
- The CNTN organization mint accept (`server/organization/`) builds its command by hand and uses neither SDK. The other
  organization examples build theirs with node-sdk's `wallet.prepare`.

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
what the organization sends, to whom, and what it signs is theirs to decide. Concepts:
[`docs/organizations.md`](../docs/organizations.md).

## Real participants

The playground proves nothing about a live Canton network, in either Privy mode. For a real participant, use the
reference backend ([`examples/devnet-reference`](../examples/devnet-reference)); this repository's CI runs its smoke on
LocalNet.

The simulated participant never refuses a late execute. The record-time check
([`scripts/localnet-record-time.ts`](scripts/localnet-record-time.ts), `npm run localnet:record-time`) runs the
organization flow and in-memory Privy against a LocalNet whose record-time tolerance is lowered to 180 seconds, and
checks where the ledger refuses a late approval. How to run it:
[CONTRIBUTING.md](../CONTRIBUTING.md#live-checks).
