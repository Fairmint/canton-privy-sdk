# canton-privy-sdk

TypeScript helpers for binding Privy-backed Ed25519 signing to prepared Canton operations.

The package has three supported entrypoints:

- `@fairmint/canton-privy-sdk` — shared request, receipt, key, validation, and error types
- `@fairmint/canton-privy-sdk/browser` — browser-approved Privy Solana signing
- `@fairmint/canton-privy-sdk/server` — linked-identity checks and policy-managed signing

See [`package.json`](package.json) and [`src/index.ts`](src/index.ts) for the exact public surface.

## Signing flow

1. The backend prepares a Canton payload (an external-party topology multi-hash, or an interactive-submission
   transaction hash) and wraps it with `createCantonPrivyOperationIssuer(...).issue(...)` from `/server`. The
   returned prepared operation carries an HMAC-signed `bindingToken` that also holds the backend's own state
   (for example the prepared transaction), so the backend can be stateless.
2. The browser validates the prepared operation, asks the user to approve it in Privy, and posts the signature:
   `createCantonPrivyBrowserClient(...).createParty(...)` for a party, `.submitTransaction(...)` for a transaction.
3. The backend calls `issuer.verifySubmission(...)`. It checks the token is its own, unexpired and unaltered, that the
   signature covers the exact payload it issued, and claims the operation in a replay store, so each operation is
   accepted once. Then it allocates the party or executes the transaction.

The state in a binding token is signed, not encrypted: never put secrets in it. The signature covers only the
payload, and re-issuing the same request and payload gives the same operation ID, so replay claims must not lapse when
a token expires: keep them permanently. The in-memory replay store does, but protects one process only; on several
instances use a shared store, or a ledger-side guard such as a command ID derived from the operation ID.

## Developer documentation

- [Project wiki](https://github.com/Fairmint/canton-privy-sdk/wiki) — integration flow, security
  boundary, exported API map, and testing guidance

The [demo](demo/) is a simulation of browser-approved and managed signing. It is not evidence of
production identity, policy, key-storage, persistence, or replay guarantees.

## Demo

The [demo](demo/) illustrates where browser and backend signing responsibilities split. It is a
simulation only — no real Privy account, Canton node, or backend is contacted, and every key and
record lives in memory.

- **Hosted:** <https://privy.canton.fairmint.com/> — a static, in-browser build that runs the whole
  simulation client-side with no server.
- **Local:** `npm --prefix demo run dev` after installing its dependencies. This runs the Node
  simulation server, which exposes the `/api/*` routes and performs Ed25519 verification server-side
  for the fullest local walkthrough.

Fairmint publishes a static GitHub Pages build of the in-browser simulation on every push to
`main`; to host your own copy, see [`.github/workflows/pages.yml`](.github/workflows/pages.yml) and
`DEMO_BASE_PATH`.

## Install

```bash
npm install @fairmint/canton-privy-sdk
```

## Repository checks

```bash
npm install --package-lock=false
npm run validate
npm run check:boundaries
npm run check:node-sdk-compat
npm run smoke:package
```

See [Demo](#demo) for the hosted simulation and local run instructions.
