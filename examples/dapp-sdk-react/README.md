# dapp-sdk-react with the Privy wallet

A Vite page on Canton's official React hooks,
[`@canton-network/dapp-sdk-react`](https://www.npmjs.com/package/@canton-network/dapp-sdk-react) 1.13.1, with the user's
Privy wallet as its only wallet. The wiring is one component in [`main.tsx`](src/main.tsx):

```tsx
const { session } = useCantonPrivy({ url: "/api/canton" });
const [sdk] = useState(() => new DappSDK()); // one per mount
const [options] = useState(() => ({
  defaultAdapters: [createCantonPrivyProviderAdapter({ session })],
  skipPicker: true,
}));
return (
  <DappProvider sdk={sdk} options={options}>
    {children}
  </DappProvider>
);
```

Below it, the page uses only `useConnection`, `useAccounts` and `usePrepareExecuteAndWait`, plus this SDK's approval
dialog: Privy shows none for a Canton signature.

## Run

1. Start [`examples/devnet-reference`](../devnet-reference/README.md), the backend, and
   [upload the Note DAR](../devnet-reference/README.md#non-cc-example) to its participant.
2. Copy `.env.example` to `.env` and set your Privy app's ID: the same app as the backend's.
3. From the repository root:

   ```sh
   npm install --package-lock=false
   npm run build
   npm --prefix examples/dapp-sdk-react install --package-lock=false
   npm --prefix examples/dapp-sdk-react run dev
   ```

4. Press **Connect with Privy**, log in, and approve the new party. Then press **Create a note** and approve it: the page
   shows the transaction's update ID.

It needs React 19. To offer several wallets, leave out `skipPicker`
([the picker](../../docs/cip-0103.md#in-dapp-sdks-wallet-picker)).
