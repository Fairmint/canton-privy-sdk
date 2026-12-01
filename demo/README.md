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
npm --prefix demo test
npm --prefix demo run build           # typecheck and static build
```

The static build runs the same simulated backend inside the page. Managed (server) wallets need the
local server.

## What the page shows

- A user wallet: sign in, create a party, connect a CIP-0103 provider, submit a command through the
  approval dialog. The "integrator code" panel shows the 1.0 API behind it.
- A managed (server) wallet and a local note, on the local server only.

## Real network evidence

The playground proves nothing about a live network. For updates verified on DevNet, see
[`docs/devnet-evidence.md`](../docs/devnet-evidence.md).
