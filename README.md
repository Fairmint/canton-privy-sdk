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

The [demo](demo/) is a simulation of browser-approved and managed signing. It is not evidence of
production identity, policy, key-storage, persistence, or replay guarantees.

## Demo

The [demo](demo/) illustrates where browser and backend signing responsibilities split. It is a
simulation only — no real Privy account, Canton node, or backend is contacted, and every key and
record lives in memory.

- **Hosted:** <https://privy.canton.fairmint.com/> — a static, in-browser build published by
  [`.github/workflows/pages.yml`](.github/workflows/pages.yml) on every push to `main`. It runs the
  whole simulation client-side with no server. Asset base is `/` (project custom domain at the
  subdomain root).
- **Local:** `npm --prefix demo run dev` after installing its dependencies. This runs the Node
  simulation server, which exposes the `/api/*` routes and performs Ed25519 verification server-side
  for the fullest local walkthrough.

### Custom domain (GitHub Pages)

Hosting is GitHub Pages (Actions workflow), not Cloudflare Pages. After the workflow has deployed
at least once:

1. **DNS (Route53):** create a CNAME `privy.canton.fairmint.com` → `fairmint.github.io`.
2. **Repo Pages custom domain** (overrides org `fairmint.co` inheritance):

```bash
gh api repos/Fairmint/canton-privy-sdk/pages -X PUT \
  -f cname='privy.canton.fairmint.com' \
  -F https_enforced=true
```

Build a static copy for another host with `DEMO_BASE_PATH` (defaults to `/` for the custom-domain
root; use a subpath only when publishing under a project URL without a custom domain):

```bash
DEMO_BASE_PATH=/ npm --prefix demo run build
```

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
