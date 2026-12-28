# Wallet Gateway Privy driver

A Wallet Gateway signing driver that keeps users' keys in Privy server wallets. For how it works and how to run it, see
the SDK's [Wallet Gateway page](../../docs/wallet-gateway.md).

`core/signing-privy` and the patch are a copy of
[canton-network/wallet pull request 3272](https://github.com/canton-network/wallet/pull/3272), which is not merged. The
copy is here so that [`examples/wallet-gateway-privy`](../../examples/wallet-gateway-privy) can build a Gateway with the driver, and so
that CI checks the driver against this repository's SDK source. Change the driver in the pull request first.

- `core/signing-privy`: the driver, with its own [README](core/signing-privy/README.md).
- `wallet-gateway-wiring.patch`: how the driver is wired into the Wallet Gateway, with its tests and docs.
- `UPSTREAM_COMMIT`: the commit of [canton-network/wallet](https://github.com/canton-network/wallet) the patch applies to.
- `LICENSE`: the Apache License 2.0, for `core/signing-privy` and the patch.

`core/signing-privy` and the patch are Apache-2.0. They are derived from Digital Asset's Wallet Gateway code, and the
files keep its Apache-2.0 headers. The rest of this repository is MIT.

## Update the copy

In a checkout of the pull request's branch, with its commit on top of upstream's `main`:

1. Copy `core/signing-privy` here.
2. Write the rest to the patch, without `pnpm-lock.yaml`, which goes stale within days:
   `git diff --binary <upstream commit> HEAD -- . ':!core/signing-privy' ':!pnpm-lock.yaml'`.
3. Put that upstream commit in `UPSTREAM_COMMIT`.
4. Run `npm run check:gateway-driver`, then `gateway:build` and `gateway:check` of the
   [example](../../examples/wallet-gateway-privy/README.md).

The versions in `package.json` are those of the `@canton-network` packages at that commit.
