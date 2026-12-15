# Wallet Gateway Privy driver

A Wallet Gateway signing driver that keeps users' keys in Privy server wallets. For how it works and how to run it, see
the SDK's [Wallet Gateway page](../../docs/wallet-gateway.md).

- `core/signing-privy`: the driver, with its own [README](core/signing-privy/README.md).
- `wallet-gateway-wiring.patch`: how the driver is wired into the Wallet Gateway. No upstream pull request to Digital
  Asset's Wallet Gateway is open yet.

`core/signing-privy` is Apache-2.0 (see its `LICENSE`), derived from Digital Asset's code. The rest of this repository
is MIT.
