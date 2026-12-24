# dapp-sdk with the Privy wallet

A Vite page that connects Canton's official [`@canton-network/dapp-sdk`](https://www.npmjs.com/package/@canton-network/dapp-sdk)
1.14.0 with the user's Privy `canton` embedded wallet as one of its wallets:

```ts
const adapter = createCantonPrivyProviderAdapter({ session, name: "Privy" });
await sdk.init({ additionalAdapters: [adapter] });
await sdk.connect(); // dapp-sdk's picker lists "Privy"
await sdk.prepareExecuteAndWait({ commands: [command], disclosedContracts });
```

It has been typechecked and not yet run end to end with a Privy login. If Privy is your only wallet, you need no picker:
[pass the provider to a `DappClient`](../../docs/cip-0103.md#one-wallet).

The user logs in with Privy (`@privy-io/react-auth`) and dapp-sdk connects through the adapter. Every signature is
approved in the page's own dialog (`createCantonPrivyConfirmQueue`), because Privy shows no approval for a raw-hash
signature.

The backend is [`examples/devnet-reference`](../devnet-reference). Vite's dev server proxies `/api` to it, so the page
posts to `/api/canton` same-origin with the Privy identity token in the `privy-id-token` header, and reads the binding
audience and network from `GET /api/config`.

## Run

1. Start `examples/devnet-reference` (see its README for the DevNet access it needs).
2. Copy `.env.example` to `.env` and fill it in: the Privy app id (the same app as the backend's, embedded `canton`
   wallets on, this page's origin allowed) and the backend's URL (`VITE_BACKEND_URL`, the proxy's target).
3. From the repository root:

   ```sh
   npm install --package-lock=false
   npm --prefix examples/dapp-sdk-browser install --package-lock=false
   npm --prefix examples/dapp-sdk-browser run dev
   ```

4. Log in, press **Connect with dapp-sdk**, pick **Privy**, then submit the commands in the text box. The log shows the
   transaction's `updateId`.

## Notes

- The page imports the SDK from this repository's `src/` (a `paths` alias in `tsconfig.json` and a Vite alias), so the
  repository root needs its own `npm install`. `npm --prefix examples/dapp-sdk-browser run typecheck` checks the page.
- The adapter takes the `createCantonPrivySession` session as it is: its `connect()` runs the login, wallet and party
  steps, and its `restore()` recovers a returning visit's party silently.
- The sample command creates a [`examples/daml`](../daml) `Note`. Put your party ID as `owner` (the backend's policy
  allows only your own), and
  [upload the Note DAR](../devnet-reference/README.md#non-cc-example) to the participant first.
