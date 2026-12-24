# Wallet Gateway with Privy keys

Build Canton's Wallet Gateway with the [Privy driver](../../integrations/wallet-gateway-privy-driver), run it on your
machine, and send transactions to it from a small web page. How the driver works and its limits:
[Wallet Gateway](../../docs/wallet-gateway.md).

- **The Gateway** holds the users' parties. It prepares each transaction, asks the user in its own window, has Privy
  sign it, and executes it.
- **The page** uses [`@canton-network/dapp-sdk`](https://www.npmjs.com/package/@canton-network/dapp-sdk) 1.14.0. It
  shows the party, gets test Canton Coin (CC), sends CC, and creates and edits a [`Note`](../daml). It never holds a
  key.

## What was tested

- **Tested once on DevNet, with a real Privy app and participant (1.0.0):** a script used the page and the Gateway's
  windows to create two parties, get test CC, send CC, and create and edit a `Note`. The ledger confirmed every step.
  The login page was a stand-in, and nobody accepted the CC offer.
- **Tested with stand-ins for Privy and the ledger:** the Gateway that the script builds, with a config the
  script wrote from the LocalNet template. `npm run gateway:check` creates a party, then prepares, signs and executes a
  transaction through the Gateway's APIs. The stand-ins check every signature.
- **Tested once by script in Chromium, with the same stand-ins and a stand-in registry and Scan:** the page and the
  Gateway's own login, party and approval pages, for all four buttons.
- **Not tested:** a LocalNet participant, and a real login server on DevNet.

CI typechecks this example. It does not build the Gateway.

## Prerequisites

- Node 26 (the version in the Gateway's `.nvmrc`), [pnpm](https://pnpm.io/installation), git and Java.
- About 8 GB of free disk for the build: 4 GB in `.gateway`, 3 GB of Daml tools in `~/.dpm`, and pnpm's store.
- A Privy app, its app secret, and a P-256 authorization key ([Privy setup](../../docs/privy-setup.md)). Privy has no
  local stand-in, so you need these for LocalNet too. Use an app for testing.
- For LocalNet: Docker. For DevNet, from whoever runs your participant:
  - its Ledger JSON API URL, and the audience its tokens need;
  - a client ID and secret (client credentials) for a participant user with `ParticipantAdmin`;
  - a client ID for your users' login (authorization code with PKCE, no secret) that allows the redirect URL
    `http://localhost:3030/callback/`;
  - a participant user for each person who logs in, named by the `sub` of their token. The Gateway does not create it;
  - the addresses of a token registry and Scan that serve CC.

## Set up

From the repository root:

```sh
npm install --package-lock=false
cd examples/wallet-gateway-privy
npm install --package-lock=false
npm run gateway:build # into .gateway, which git ignores; takes some minutes
cp .env.example .env  # then fill it in
```

`gateway:build` fetches [canton-network/wallet](https://github.com/canton-network/wallet) at the commit in
`UPSTREAM_COMMIT`, applies the wiring patch, copies the driver in, and builds. Each run starts again from nothing.

To check your build without a ledger or Privy, run `npm run gateway:check`.

## Run on LocalNet

1. Start LocalNet with its shared secret. The values in `.env.example` match it:

   ```sh
   export CANTON_LOCALNET_AUTH_MODE=shared-secret
   npx --yes @fairmint/canton-dev-tools@0.2.1 start # the first run takes 10 to 15 minutes
   npx --yes @fairmint/canton-dev-tools@0.2.1 readiness
   ```

2. Upload the `Note` package. Build it with [`build.sh`](../daml/build.sh), or take `canton-privy-note-0.1.0.dar` from
   a GitHub release. The upload script is devnet-reference's, so install that first:

   ```sh
   npm --prefix ../devnet-reference install --package-lock=false
   npm run note:upload -- ../daml/.daml/dist/canton-privy-note-0.1.0.dar
   ```

3. Write `config.json`, then start the Gateway:

   ```sh
   npm run gateway:config -- localnet
   npm run gateway
   ```

   `gateway:config` creates the keys' Privy policy, or finds the one it made before, and reads the participant's ID.
   `config.json` names the variables that hold secrets, never the secrets.

4. In a second terminal, run `npm run dev` and open `http://localhost:5173`.
5. Press **Connect to the Gateway** and log in as `ledger-api-user` with the secret `unsafe`. If no window opens, allow
   popups for the page.
6. In the Gateway's window, press **New** and create a party with the signing provider **Privy**. Then press **Reload
   parties** on the page.
7. Get test CC, send some to another party, then create and edit a note. Approve each one in the Gateway's window. The
   log shows each transaction's update ID.

## Run on DevNet

Follow the LocalNet steps, with these differences:

- In `.env`, delete `LEDGER_USER_ID` and `LEDGER_SHARED_SECRET`, and set the DevNet values. Set `VITE_REGISTRY_URL` to the
  registry with its base path (Scan's `https://<scan host>/api/scan`), and `VITE_SCAN_URL` to Scan without a path.
- Skip step 1, and write the config with `npm run gateway:config -- devnet`.
- In step 5, you log in at your identity provider.

Keep the update IDs from the page's log: they are the proof of a DevNet run. This repository has no place for them yet.

## Notes

- A CC transfer to a party without a transfer preapproval is an offer. The receiver must accept it, which this page
  cannot do.
- The page waits five minutes for each approval. After that, or after any error that is not a definite refusal, it logs
  the outcome as unknown: the Gateway may still execute the transaction, so check **Activities** there before you send
  again.
- The Gateway allows this page's origin only (`allowedOrigins` in `config/`). Port 5173 is fixed for that reason.
- Vite's dev server proxies the registry and Scan, and removes the user's token from those requests. If you host the
  page elsewhere, do the same there.
- The Gateway keeps its state in `store.sqlite` and `signing-store.sqlite` here. Delete both to start again. The keys
  stay in Privy.
