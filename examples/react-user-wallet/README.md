# React user wallet

The smallest React page for a user wallet: the user signs in with Privy, gets their own Canton wallet and party, and
signs a first transaction. The backend never holds the key. The page is one file, `src/main.tsx`:
`@privy-io/react-auth`'s `PrivyProvider`, `useCantonPrivy` for login, wallet, party and CIP-0103 provider, and
`useConfirmQueue` for the approval dialog. How it works: [`docs/integration-guide.md`](../../docs/integration-guide.md).

It needs a backend with a Canton participant (a LocalNet on your machine will do). To see the flow without one, open the
[playground](../../demo/README.md).

## Run it

1. **Privy.** In the [Privy dashboard](https://dashboard.privy.io), create a dev app. Allow `http://localhost:5173` as an
   origin, and turn on **"Return user data in an identity token"** (User management, Authentication, Advanced): without it
   every request is refused with 401. Copy the app ID and the app secret.
2. **The SDK.** Install and build it at the repository root. The example links it from there:

   ```sh
   npm install --package-lock=false
   npm run build
   ```

3. **The backend.** Start [`examples/devnet-reference`](../devnet-reference/README.md#run-it) with the same Privy app. It
   listens on `http://localhost:8787`. Its README has the participant and LocalNet setup. Upload the `Note` package too
   ([Non-CC example](../devnet-reference/README.md#non-cc-example)): the page's one command creates a `Note`.
4. **The page.** Start this one, not that example's own page (`dev:page`), which uses the same port:

   ```sh
   cd examples/react-user-wallet
   npm install --package-lock=false
   cp .env.example .env.local   # fill in VITE_PRIVY_APP_ID
   npm run dev
   ```

5. Open `http://localhost:5173`. Press "Connect with Privy", sign in, and approve your new party. Then press "Create a
   note" and approve it. The page shows the transaction's update ID.

## Settings

| Variable            | Default                 | What                                                                                                                                                            |
| ------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `VITE_PRIVY_APP_ID` | none, required          | The Privy app's ID.                                                                                                                                             |
| `VITE_BACKEND_URL`  | `http://localhost:8787` | The backend. Vite's dev server proxies `/api` to it, so the browser makes no cross-origin call.                                                                 |
| `VITE_CANTON_URL`   | `/api/canton`           | The route itself. Set it only for a backend on another origin, which must then answer CORS preflights for `authorization`, `content-type` and `privy-id-token`. |

If the page shows `BACKEND_REFUSED`, its message names the HTTP status. A 401 is almost always the identity token setting
of step 1.

`vite.config.ts` dedupes `react` and `@privy-io/react-auth`. The linked SDK has its own copies, and two copies of Privy do
not share a context. An app that installs the published package does not need this.

## Check it

`npm run examples:typecheck` at the repository root builds the package and typechecks this example against it. CI runs
it. `npm run build` here typechecks and bundles the page.
