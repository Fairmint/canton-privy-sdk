# dapp-sdk with the Privy wallet

A Vite page that uses DA's [`@canton-network/dapp-sdk`](https://www.npmjs.com/package/@canton-network/dapp-sdk)
1.10.0 with the user's Privy `canton` embedded wallet as a dapp-sdk wallet:

```ts
const adapter = createCantonPrivyProviderAdapter({ session, name: "Privy" });
await sdk.init({ additionalAdapters: [adapter] });
await sdk.connect(); // dapp-sdk's picker lists "Privy"
await sdk.prepareExecuteAndWait({ commands: [command], disclosedContracts });
```

The user logs in with Privy (`@privy-io/react-auth`), dapp-sdk connects through the adapter, and every signature is
approved in the page's own dialog (`createCantonPrivyConfirmQueue`): Privy shows no approval for a raw-hash
signature. The backend is [`examples/devnet-reference`](../devnet-reference): the page posts to its `/api/canton`.

## Run

1. Start `examples/devnet-reference` (see its README for the DevNet access it needs).
2. Copy `.env.example` to `.env` and fill it in: the Privy app id (embedded `canton` wallets on, this page's origin
   allowed) and the backend's URL, audience and network id.
3. From the repository root:

   ```sh
   npm install --package-lock=false
   npm --prefix examples/dapp-sdk-browser install --package-lock=false
   npm --prefix examples/dapp-sdk-browser run dev
   ```

4. Log in, press **Connect with dapp-sdk**, pick **Privy**, then submit the commands in the text box. The log shows the
   transaction's `updateId`.

The page imports the SDK from this repository's `src/` (a `paths` alias in `tsconfig.json` and a Vite alias), so the
repository root needs its own `npm install`. `npm --prefix examples/dapp-sdk-browser run typecheck` checks the page.

`src/session-shim.ts` turns today's `createCantonPrivySession` into the `{ connect, restore, dispose }` session the
adapter takes (TODO(H4): removed once the session has those methods). The sample command is a placeholder until the
`examples/daml` Note package lands (TODO(H2)).
