# Wallet Gateway Privy driver

A Wallet Gateway signing driver that keeps users' keys in Privy server wallets. For how it works and how to run it, see
the SDK's [Wallet Gateway page](../../docs/wallet-gateway.md).

- `core/signing-privy`: the driver, with its own [README](core/signing-privy/README.md).
- `wallet-gateway-wiring.patch`: how the driver is wired into the Wallet Gateway, with its tests and docs. No upstream
  pull request to Digital Asset's Wallet Gateway is open yet.
- `UPSTREAM_COMMIT`: the commit of [canton-network/wallet](https://github.com/canton-network/wallet) the patch applies to.
- `LICENSE`: the Apache License 2.0, for `core/signing-privy` and the patch.

`core/signing-privy` and the patch are Apache-2.0. They are derived from Digital Asset's Wallet Gateway code, and the
files keep its Apache-2.0 headers. The rest of this repository is MIT.

## Build a Wallet Gateway with the driver

[`examples/wallet-gateway-privy`](../../examples/wallet-gateway-privy) has a script that does this, and an app to try it
with.

## Before you open the upstream pull request

The patch goes stale when upstream changes the same lines, so regenerate it on upstream's current `main` first.

1. Apply the patch, copy `core/signing-privy` into upstream's `core/`, and run `pnpm install --no-frozen-lockfile`. The
   patch has no `pnpm-lock.yaml`, because that part goes stale within days. Commit the changed `pnpm-lock.yaml` upstream.
   Do not commit the `minimumReleaseAgeExclude` entry that pnpm adds to `pnpm-workspace.yaml` when the SDK's release is
   less than a day old. Wait until the release is older instead.
2. Run `pnpm generate:all`, then `pnpm nx affected -t build`.
3. Run the checks of upstream's `.github/workflows/build.yml`: `pnpm script:cleancoding`, `pnpm script:check-catalog`,
   `pnpm knip`, `pnpm nx sync:check`, `pnpm nx conformance:check`, `pnpm oxfmt --check`, `pnpm docs:sync check` and
   `pnpm nx affected -t typecheck lint test`. The tests need Playwright's Chromium. Then run
   `pnpm nx affected -t migrations:check-lock test:migrations`. The migration tests need Docker, and have not been run
   with this patch.
4. Run `pnpm docs:update-wg-config`, then `pnpm oxfmt`. The first exits 1 when it changed
   `docs/wallet-gateway/configuration/schema.md`. Commit that file.
5. Write the result back here: the patch without `pnpm-lock.yaml` and `core/signing-privy`, and the commit in
   `UPSTREAM_COMMIT`.
6. Run `gateway:build` and `gateway:check` of the [example](../../examples/wallet-gateway-privy/README.md). They build
   and drive the Gateway from the files here.

The `overrides` that the patch adds to `pnpm-workspace.yaml` are needed by the Gateway's `dev` script. That script sets
the `@canton-network/source` export condition. The published `@canton-network/core-ledger-proto` and
`@canton-network/core-tx-hashing` name a `src` folder under it that they do not ship, so the Gateway would not start.
