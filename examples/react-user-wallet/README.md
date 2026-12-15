# React user wallet

The smallest React page for a user wallet: the user signs in with Privy and gets their own Canton wallet in the
browser, and the app's backend never holds the key. The page is one file, `src/main.tsx` (about 70 lines):
`@privy-io/react-auth`'s `PrivyProvider`, `useCantonPrivy` for login, wallet, party and CIP-0103 provider, and
`useConfirmQueue` for the approval dialog. Concepts: [`docs/integration-guide.md`](../../docs/integration-guide.md).

## Run it against a Privy dev app and a LocalNet backend

1. **Privy.** In the Privy dashboard, create a dev app. Allow `http://localhost:5173` as an origin. Copy the app id.
2. **Backend.** Run a backend that mounts `server.handle` of `@fairmint/canton-privy-sdk/server` for the same Privy app
   and your LocalNet ([`examples/devnet-reference`](../devnet-reference) is one). Serve it at
   `http://localhost:3000/api/canton`. It must allow CORS from the page's origin, or run behind a proxy that serves
   both.
3. **Build the SDK** at the repository root (the example links it from there):

   ```sh
   npm install --package-lock=false
   npm run build
   ```

4. **Start the page.**

   ```sh
   cd examples/react-user-wallet
   npm install --package-lock=false
   cp .env.example .env.local   # fill in VITE_PRIVY_APP_ID, and VITE_CANTON_URL if it is not the default above
   npm run dev
   ```

5. Open `http://localhost:5173`, press "Connect with Privy", sign in, then create a party. The approval dialog shows
   every line the user signs.

`vite.config.ts` dedupes `react` and `@privy-io/react-auth`. The linked SDK has its own copies, and two copies of
Privy do not share a context.

## Check it

`npm run examples:typecheck` at the repository root builds the package and typechecks this example against it. CI runs
it. `npm run build` here typechecks and bundles the page.
