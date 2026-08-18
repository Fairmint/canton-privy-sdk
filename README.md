# canton-privy-sdk

TypeScript helpers for binding Privy-backed Ed25519 signing to prepared Canton operations.

The package has three supported entrypoints:

- `@fairmint/canton-privy-sdk` — shared request, receipt, key, validation, and error types
- `@fairmint/canton-privy-sdk/browser` — browser-approved Privy Solana signing
- `@fairmint/canton-privy-sdk/server` — linked-identity checks and policy-managed signing

See [`package.json`](package.json) and [`src/index.ts`](src/index.ts) for the exact public surface.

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
npm install --package-lock=false --legacy-peer-deps
npm run validate
npm run check:boundaries
npm run check:node-sdk-compat
npm run smoke:package
```

See [Demo](#demo) for the hosted simulation and local run instructions.
