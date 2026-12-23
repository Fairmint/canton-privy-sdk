# canton-privy-sdk

Canton parties signed by Privy wallets. A user's embedded wallet, a server wallet or an organization's key quorum
becomes a [CIP-0103](https://github.com/global-synchronizer-foundation/cips/blob/main/cip-0103/cip-0103.md) provider
that any Canton dApp code can use.

**It fits** a team whose users log in with [Privy](https://www.privy.io) (or whose server uses Privy wallets) and whose
app acts on a Canton ledger. It works with any participant from
[Canton 3.5](docs/supported-versions.md), any Daml package and any CIP-56 token, and
needs no hosted service but Privy's. **It does not fit** users who bring their own Canton wallet: connect to that
wallet [through CIP-0103](docs/cip-0103.md) instead.

| You want to                                                    | Start here                                                                                                                                                     |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| See it work, with nothing to install                           | The [playground](https://privy.canton.fairmint.com) over a simulated ledger, or [with Privy simulated too](https://privy.canton.fairmint.com/?privy=simulated) |
| Learn the Canton and Privy words, or pick a wallet kind        | [Concepts](docs/concepts.md)                                                                                                                                   |
| Let each user hold a party and approve transactions            | [Flow 1: a user wallet](#flow-1-a-user-wallet)                                                                                                                 |
| Let your server act with no person involved: a treasury, a bot | [Flow 2: a server wallet](#flow-2-a-server-wallet)                                                                                                             |
| Have m of n people approve together                            | [Flow 3: organization approvals](#flow-3-organization-approvals)                                                                                               |
| Use Express, Fastify, React Native or no framework             | [Integration guide](docs/integration-guide.md)                                                                                                                 |

How it works:

- **One party per key.** A Privy `canton` wallet is Ed25519. Its address is the key's Canton fingerprint, so the party
  ID ends with the address Privy shows (`<hint>::1220…`). Privy raw-signs the hash and the SDK verifies every signature.
- **Your server is the backend.** It prepares each transaction on its participant, checks it against your policy,
  recomputes the hash and submits it. The browser never talks to the ledger.

## What you need

- **A Privy app** ([dashboard.privy.io](https://dashboard.privy.io)): embedded wallets on, your page's origin allowed,
  and **"Return user data in an identity token"** turned on (without it every request is refused with 401). Copy its
  app ID, app secret and verification key. Each setting: [docs/privy-setup.md](docs/privy-setup.md#checklist).
- **A Canton participant** (3.5 or later) with its Ledger JSON API URL, a participant user that may create parties
  ([rights](docs/integration-guide.md#what-you-need-from-canton)), and a way to get that user's access token. If you
  have none, run a LocalNet in Docker ([commands](examples/devnet-reference/README.md#localnet)). The SDK has no
  simulated one.
- **A server secret** that seals each prepared operation: `openssl rand -hex 32`.
- **Node.js 22.12 or later** on the server, and HTTPS (or `localhost`) in the browser.

## Install

```bash
# The server
npm install --save-exact @fairmint/canton-privy-sdk @privy-io/node
# The page
npm install --save-exact @fairmint/canton-privy-sdk @privy-io/react-auth react react-dom
```

**Both in one `package.json`** (a Next.js app): npm 11 refuses the two Privy packages together (`ERESOLVE`, over
`@solana/kit`). Add this to `package.json`, then install all of them. pnpm and npm 10 do not need it.

```json
{ "overrides": { "@privy-io/node": { "@solana/kit": ">=5.1.0" } } }
```

The package follows semantic versioning ([what 1.x keeps stable](docs/versioning.md)). It signs transactions, so pin an
exact version, and read the [changelog](CHANGELOG.md) before you upgrade. The package is ESM only. CommonJS code can `require()` it on
Node.js 22.12 or later. Every supported range: [docs/supported-versions.md](docs/supported-versions.md).

| Entry                                   | Use it for                                                            | Optional peers                  |
| --------------------------------------- | --------------------------------------------------------------------- | ------------------------------- |
| `@fairmint/canton-privy-sdk`            | Shared types, errors, signing-intent descriptions                     | none                            |
| `@fairmint/canton-privy-sdk/browser`    | User wallets without a framework; member approvals, grants, export    | none                            |
| `@fairmint/canton-privy-sdk/react`      | `useCantonPrivy` and `useConfirmQueue`                                | `react`, `@privy-io/react-auth` |
| `@fairmint/canton-privy-sdk/expo`       | The same hooks on React Native; `installCantonPrivyExpoCrypto`        | `react`, `@privy-io/expo`       |
| `@fairmint/canton-privy-sdk/server`     | `createCantonPrivyServer`: the backend, server wallets, organizations | none                            |
| `@fairmint/canton-privy-sdk/privy-node` | `verifyPrivyRequest`, `privyServerWallets`, webhooks, Privy setup     | `@privy-io/node`                |

## Flow 1: a user wallet

One server route, one React component, one transaction. The transaction creates a `Note`, a contract of the small public
Daml package in [examples/daml](examples/daml/README.md#build). [Upload](examples/daml/README.md#upload) that package to
your participant first (it takes a participant admin's token), or use a template of your own.

### The settings

```bash
# .env.local: keep it out of git
PRIVY_APP_ID=
NEXT_PUBLIC_PRIVY_APP_ID= # the same app ID, for the page
PRIVY_APP_SECRET=
PRIVY_JWT_VERIFICATION_KEY="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
LEDGER_API_URL=
LEDGER_USER_ID=
LEDGER_API_TOKEN=
CANTON_BINDING_SECRET= # openssl rand -hex 32
```

### The server

One route serves every user wallet. This is a Next.js route handler. Any framework that gives you a Fetch `Request`
works.

```ts
// app/api/canton/route.ts
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  createLedgerApiFetch,
  tokenStandardPolicy,
  type CantonPrivyServer,
  type CantonRule,
} from "@fairmint/canton-privy-sdk/server";
import {
  verifyPrivyRequest,
  type PrivyVerifiedCaller,
} from "@fairmint/canton-privy-sdk/privy-node";
import { PrivyClient } from "@privy-io/node";

/** The participant user's access token. It expires: the integration guide shows how to fetch fresh ones. */
const getLedgerToken = async () => process.env.LEDGER_API_TOKEN!;

/** Your own Daml commands. Anything without a rule is refused. */
const createNote: CantonRule = {
  templateId: "#canton-privy-note:Note:Note",
  create: true,
  // The note must belong to the caller's own party.
  allows: ({ account, argument }) =>
    (argument as { owner?: unknown }).owner === account.partyId,
};

function createServer() {
  const privy = new PrivyClient({
    appId: process.env.PRIVY_APP_ID!,
    appSecret: process.env.PRIVY_APP_SECRET!,
    jwtVerificationKey: process.env.PRIVY_JWT_VERIFICATION_KEY!, // Privy's dashboard: App settings
  });
  return createCantonPrivyServer<PrivyVerifiedCaller>({
    ledgerApi: createLedgerApiFetch({
      url: process.env.LEDGER_API_URL!,
      token: getLedgerToken,
    }),
    userId: process.env.LEDGER_USER_ID!, // the participant user that prepares and submits
    networkId: "canton:devnet", // your name for the network: canton:<name>
    audience: "my-app", // any stable name for this app and environment
    secret: process.env.CANTON_BINDING_SECRET!, // openssl rand -hex 32, the same on every instance
    authenticate: verifyPrivyRequest({ client: privy }),
    policy: {
      writes: () => true, // every signed-in user may write: put your own check here
      account: async (caller, claimed) => {
        // Throws unless the key is a wallet of the verified user. The SDK has checked that the party is that key's.
        assertPrivyIdentityLinkedCantonKey({
          verifiedIdentity: caller.identity,
          publicKeyDer: claimed.publicKeyDer,
        });
        return claimed;
      },
      commands: tokenStandardPolicy({ rules: [createNote] }), // token actions, and yours
    },
    // The real cause of every refusal. For your server's log only.
    onError: ({ status, message, cause }) =>
      console.error("canton", status, message, cause),
  });
}

// Created on the first request: Next.js also loads this module at build time, without your secrets.
let server: Promise<CantonPrivyServer<PrivyVerifiedCaller>> | undefined;
async function handle(request: Request): Promise<Response> {
  server ??= createServer().catch((error: unknown) => {
    server = undefined; // the next request tries again
    throw error;
  });
  return (await server).handle(request);
}
export { handle as GET, handle as POST };
```

- **Express, Fastify or `node:http`:** [mounting the route](docs/integration-guide.md#mounting-the-route). **A page on
  another origin:** [CORS](docs/integration-guide.md#a-frontend-on-another-origin).
- **A ledger token that renews itself:** [`ledgerToken`](docs/integration-guide.md#the-app-backend) in the guide.
- **Several instances** (serverless included): also pass a shared [`replayStore`](docs/replay-stores.md) and rate
  limiter.
- **Options and their defaults:** [docs/configuration.md](docs/configuration.md).
- **Another ledger client** changes only the `ledgerApi` line: [docs/ledger-clients.md](docs/ledger-clients.md).
- **Without `commands`**, the default policy allows the token-standard transfers, the DA Utility Registry (CNTN)
  actions and `lock.release` ([token standard](docs/token-standard.md)).

### The page

Call `useCantonPrivy` once, near the root and under Privy's `PrivyProvider`, and share the result. Each call is its own
session, and unmounting it disconnects the wallet.

```tsx
"use client"; // app/canton.tsx
import { createContext, useContext, useState, type ReactNode } from "react";
import {
  isCantonPrivyUserRejection,
  type CantonProviderError,
} from "@fairmint/canton-privy-sdk";
import {
  useCantonPrivy,
  useConfirmQueue,
  type UseCantonPrivyResult,
} from "@fairmint/canton-privy-sdk/react";
import { PrivyProvider } from "@privy-io/react-auth";

const Canton = createContext<UseCantonPrivyResult | null>(null);

/** Wrap your app in this, for example in app/layout.tsx. */
export function Providers({ children }: { children: ReactNode }) {
  return (
    <PrivyProvider appId={process.env.NEXT_PUBLIC_PRIVY_APP_ID!}>
      <CantonWallet>{children}</CantonWallet>
    </PrivyProvider>
  );
}

function CantonWallet({ children }: { children: ReactNode }) {
  const canton = useCantonPrivy({ url: "/api/canton" });
  return (
    <Canton.Provider value={canton}>
      {children}
      <ApprovalDialog />
    </Canton.Provider>
  );
}

/** The user's only consent: Privy shows nothing when it signs. Show every line in full. */
function ApprovalDialog() {
  const { current, approve, reject } = useConfirmQueue();
  if (!current) return null;
  return (
    <dialog open key={current.id}>
      <h2>{current.title}</h2>
      {current.lines.map(([label, value], i) => (
        <p key={i}>{`${label}: ${value}`}</p>
      ))}
      <button onClick={() => approve(current.id)}>Approve</button>
      <button onClick={() => reject(current.id)}>Reject</button>
    </dialog>
  );
}

/** Put this on any page inside Providers. */
export function NoteButton() {
  const canton = useContext(Canton);
  const [result, setResult] = useState("");
  if (!canton) return null;
  const { snapshot, connect, provider, error } = canton;

  if (!provider) {
    return (
      <>
        <button onClick={() => void connect()}>Connect</button>
        {error && <p role="alert">{`${error.code}: ${error.message}`}</p>}
      </>
    );
  }
  const createNote = async () => {
    try {
      const { tx } = await provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: [
            {
              CreateCommand: {
                templateId: "#canton-privy-note:Note:Note",
                createArguments: { owner: snapshot.partyId, text: "Hello" },
              },
            },
          ],
        },
      });
      setResult(`Executed: ${tx.payload.updateId}`);
    } catch (cause) {
      if (isCantonPrivyUserRejection(cause)) return; // the user said no
      const { message, outcome } = cause as CantonProviderError;
      // unknown: it may have executed. Look it up before anyone sends it again.
      setResult(`${message} (${outcome})`);
    }
  };
  return (
    <>
      <button onClick={() => void createNote()}>Create a note</button>
      <p>{result}</p>
    </>
  );
}
```

`connect()` logs the user in, creates their `canton` wallet if needed, and finds their party or creates one, which the
user approves in your dialog. It never rejects: a failure lands in `error`. `provider.request` does reject.

**Before you move anything of value**, handle an `outcome` of `unknown`: the transaction may have executed, and sending
it again can pay twice. [When the outcome is unknown](docs/integration-guide.md#when-the-outcome-is-unknown) has the
code.

**If your users can belong to organizations**, exclude the organizations' wallets on the server and in the page: Privy
lists them [among each member's own](docs/privy-setup.md#linked-wallets-are-not-always-the-users-own).

A runnable page: [examples/react-user-wallet](examples/react-user-wallet).
[Without React](docs/integration-guide.md#without-react), the same steps are plain functions from `/browser`.
[React Native](docs/integration-guide.md#react-native) uses the same hooks, from `/expo`.

## Flow 2: a server wallet

A server wallet is a `canton` wallet Privy holds for your server. No user is in the loop: your code approves each
signature.

1. Make an [authorization key](docs/privy-setup.md#the-app-secret-and-the-authorization-key) and a
   [Privy policy](docs/privy-setup.md#policies).
2. Give the server its `privy` option, and a `policy.account` that also admits your own server as a caller: Flow 1's
   admits signed-in users only.
3. Describe the wallet: `server.serverWallet({ resourceKey, policy, auth })`. `onboard` finds or creates it and its
   party, and is safe to repeat.
4. The wallet's `provider({ partyId })` is a CIP-0103 provider, as in Flow 1. A payout is not safe to repeat: give each
   its own `commandId`, and after an outcome of `unknown`
   [look it up](docs/integration-guide.md#when-the-outcome-is-unknown) first.

**The code for every step:** the [guide](docs/integration-guide.md#policy-managed-server-wallet).

- **Delegated wallets:** a user lets your server sign with their own wallet
  ([setup](docs/privy-setup.md#delegated-wallets)).
- **Another Canton client:** `treasury.signer()` and `createPrivyCantonSigner` (`/privy-node`) sign for DA's wallet-sdk
  or your own code ([example](examples/wallet-sdk-server-wallet)). `createCantonPrivyBrowserSigner` (`/browser`) does the
  same with a user's wallet. The [Wallet Gateway](docs/wallet-gateway.md) has its own driver.

## Flow 3: organization approvals

An organization wallet is a server wallet owned by a Privy key quorum: m of n members approve each signature. Privy
enforces who approves. Your command policy and each member's browser check what is signed.

1. **The server proposes** an action (`server.organization(spec).propose`) and stores the ticket it gets, plain JSON.
2. **Each member approves in their own browser.** The page reads the pending intent from Privy itself, never from your
   server, checks that the ticket matches it (`verifyCantonPrivyOrganizationTicket`), shows what it does, and signs the
   approval (`signCantonPrivyOrganizationApproval`). It relays the signature only, never the member's access token.
3. **The approval that meets the threshold executes it.** A Privy webhook and a sweep catch what no open page does.

The server also needs Flow 2's `privy` option, its `organization` option, `policy.organization.actor` (who may propose
and approve: nobody by default) and a durable `replayStore`.

- **The code for both sides:** the [guide](docs/integration-guide.md#organization-approvals), and a runnable
  [example](examples/organization-approvals).
- **Everything else** (lifetimes, signer changes, messages, webhooks): [docs/organizations.md](docs/organizations.md).

## Security model

Full model: [docs/signing-boundary.md](docs/signing-boundary.md). Report a vulnerability privately:
[SECURITY.md](SECURITY.md).

- **Deny by default.** Writes are off unless `policy.writes` returns exactly `true`, and the command policy allows only
  what it lists. A throw, or anything but an explicit allow, refuses.
- **Your dialog is the consent.** Privy's raw signing shows no prompt, so every user signature first passes your dialog
  with the exact prepared operation.
- **The backend decides and recomputes.** The browser proposes commands. The server checks and prepares them, recomputes
  the hash and verifies the signature against the party's key before it submits.
- **Each prepared operation expires and runs at most once.** It lives 5 minutes by default (a transaction 24 hours at
  most). Preparing the same payment again makes a new operation, which this does not cover.
- **Identity comes from headers, never the body.** `verifyPrivyRequest` checks Privy's tokens, and `policy.account`
  proves the caller holds the party's key.
- **No secrets in errors or logs.** Errors carry a safe context only, and the browser entries never load server code.

## Errors

Every failure is a `CantonPrivyError` with a stable `code`, an `outcome` (`not-submitted`, `rejected` or `unknown`)
and a `category`. A provider rejects with CIP-0103's `CantonProviderError` carrying the same. `-32002` means the
operation may have executed: [look it up](docs/integration-guide.md#when-the-outcome-is-unknown) before you send it
again. Every code: [docs/errors.md](docs/errors.md).

## Documentation and examples

Start at the [docs index](docs/README.md). The [integration guide](docs/integration-guide.md) covers every wallet
kind, the [examples](docs/README.md#examples) are runnable apps, and the [MainNet checklist](docs/mainnet-checklist.md)
covers going live.

What is tested: every push to `main` checks server wallets against a Privy dev app. Opt-in CI jobs run the server on a
Canton LocalNet with a local key. Token transfers and allocations are tested against captured commands, not on a ledger.
CI never uses a public Canton network ([live checks](CONTRIBUTING.md#live-checks)).

Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Changes: [CHANGELOG.md](CHANGELOG.md). License: [MIT](LICENSE), with
[third-party notices](THIRD_PARTY_NOTICES.md).
