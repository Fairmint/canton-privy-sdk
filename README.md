# canton-privy-sdk

TypeScript helpers for binding Privy-backed Ed25519 signing to prepared Canton operations.

The package has three supported entrypoints:

- `@fairmint/canton-privy-sdk` — shared request, receipt, key, validation, and error types
- `@fairmint/canton-privy-sdk/browser` — browser-approved Privy Solana signing
- `@fairmint/canton-privy-sdk/server` — linked-identity checks and policy-managed signing

See [`package.json`](package.json) and [`src/index.ts`](src/index.ts) for the exact public surface.

## Developer documentation

- [Public wiki](https://github.com/Fairmint/canton-privy-sdk/wiki) — integration flow, security
  boundary, public API map, and testing guidance

Any hosted `*.vercel.app` URL for this repo is not a product surface; it redirects to the wiki. The
[demo](demo/) is a local simulation of browser-approved and managed signing. It is not evidence of
production identity, policy, key-storage, persistence, or replay guarantees.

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

Run the demo locally with `npm --prefix demo run dev` after installing its dependencies.
