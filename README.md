# canton-privy-sdk

Canton parties signed by Privy wallets. A user's embedded wallet, a server wallet or an organization's key quorum
becomes a [CIP-0103](https://github.com/global-synchronizer-foundation/cips/blob/main/cip-0103/cip-0103.md) provider
that any Canton dApp code can use.

**Who it is for:** a team whose users log in with [Privy](https://www.privy.io) (or whose server uses Privy wallets) and
whose app acts on a Canton ledger. It works with any Canton participant, any Daml package and any CIP-56 token. It
needs no hosted service but Privy's.

- **One party per key.** A Privy `canton` wallet is Ed25519. Its address is the key's Canton fingerprint, so the party
  ID ends with the address Privy shows (`<hint>::1220…`). Privy raw-signs the hash and the SDK verifies every signature.
- **Your server is the backend.** It prepares each transaction on its participant, checks it against your policy,
  recomputes the hash and submits it. The browser never talks to the ledger.
- **Any Ledger JSON API client.** The built-in fetch client, DA's wallet-sdk or your own.

New to Canton, or to Privy? [docs/concepts.md](docs/concepts.md) explains the words and helps you pick a wallet kind.

**Try it first.** The [playground](https://privy.canton.fairmint.com) runs this SDK against a simulated participant in
your browser ([source](demo/README.md)). Sign in to Privy with an email, or
[simulate Privy too](https://privy.canton.fairmint.com/?privy=simulated). It reaches no Canton network. Your own app
needs a participant: the SDK has no simulated one to install.

## What you need

- **A Privy app** ([dashboard.privy.io](https://dashboard.privy.io)): embedded wallets on, your page's origin allowed,
  and **"Return user data in an identity token"** turned on (without it every request is refused with 401). Copy its
  app ID, app secret and verification key. Each setting: [docs/privy-setup.md](docs/privy-setup.md#checklist).
- **A Canton participant** (3.5 or later) with its Ledger JSON API URL, a participant user that may create parties
  ([rights](examples/devnet-reference/README.md#devnet-access-list)), and a way to get that user's access token. If you
  have none, run a LocalNet in Docker ([commands](examples/devnet-reference/README.md#localnet)).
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

Pin an exact version and read the [changelog](CHANGELOG.md) before you upgrade: before 1.0 a minor version can break an
integration ([versioning](docs/versioning.md#before-10)). The package is ESM only. CommonJS code can `require()` it on
Node.js 22.12 or later. Supported Canton, Privy and Node.js ranges: [docs/supported-versions.md](docs/supported-versions.md).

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
works; for Express or Fastify, a front end on another origin, tokens and every option, see the
[integration guide](docs/integration-guide.md#the-app-backend).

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

/** The participant user's access token. Tokens expire: ask your identity provider for a fresh one here. */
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

- **Several instances** (serverless included): also pass a shared [`replayStore`](docs/replay-stores.md) and rate limiter.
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
user approves in your dialog. It never rejects: a failure lands in `error`. `provider.request` does reject
([errors](#errors)).

A runnable page: [examples/react-user-wallet](examples/react-user-wallet). React Native uses the same hooks from `/expo`
([guide](docs/integration-guide.md#react-native)).

### Browser quick start

Without React, wire the same steps yourself:

<!-- docs-typecheck: prelude
import type { CantonPrivyAppConfirm as Confirm, CantonPrivyUserWalletOptions as Options } from "@fairmint/canton-privy-sdk/browser";
declare const user: Options["user"], signRawHash: Options["signRawHash"], confirm: Confirm;
declare function getAccessToken(): Promise<string | null>; declare function getIdentityToken(): Promise<string | null>; -->

```ts
import {
  connectCantonPrivy,
  userWallet,
} from "@fairmint/canton-privy-sdk/browser";

// From Privy: user (usePrivy), signRawHash (useSignRawHash), the two tokens.
// confirm(intent) is your approval dialog. It resolves true to sign.
const canton = connectCantonPrivy({
  url: "/api/canton",
  getHeaders: async () => ({
    authorization: `Bearer ${await getAccessToken()}`,
    "privy-id-token": (await getIdentityToken()) ?? "",
  }),
});
const wallet = userWallet({ user, signRawHash, confirm });
const { partyId } = await canton.onboard(wallet); // finds the user's party, or creates it
const provider = await canton.connect(wallet, { partyId }); // a CIP-0103 provider
```

> **If your users can belong to organizations:** Privy lists an organization's wallet among each member's own wallets.
> Exclude it on the server and in the page:
> [linked wallets are not always the user's own](docs/privy-setup.md#linked-wallets-are-not-always-the-users-own).

## Flow 2: a server wallet

A server wallet is a `canton` wallet Privy holds for your server, under your policy and authorization key. No user is
in the loop: your policy approves each signature. First make an
[authorization key](docs/privy-setup.md#the-app-secret-and-the-authorization-key) and a
[Privy policy](docs/privy-setup.md#policies).

<!-- docs-typecheck: prelude
import type { CantonPrivyServerOptions } from "@fairmint/canton-privy-sdk/server";
import type { CantonPrivySigningIntent, Cip103Command } from "@fairmint/canton-privy-sdk";
declare const client: import("@privy-io/node").PrivyClient, payout: Cip103Command;
declare const options: CantonPrivyServerOptions<PrivyVerifiedCaller | { readonly subject: "treasury"; readonly publicKeyDer: string }>;
declare function isExpected(intent: CantonPrivySigningIntent): boolean; -->

```ts
import {
  privyServerWallets,
  type PrivyVerifiedCaller,
} from "@fairmint/canton-privy-sdk/privy-node";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
} from "@fairmint/canton-privy-sdk/server";

/** A signed-in user, or your server acting for its own wallet. */
type Caller =
  | PrivyVerifiedCaller
  | { readonly subject: "treasury"; readonly publicKeyDer: string };

const server = await createCantonPrivyServer<Caller>({
  ...options, // Flow 1's, with a policy.account that knows both callers:
  policy: {
    ...options.policy,
    account: async (caller, claimed) => {
      if ("publicKeyDer" in caller)
        return caller.publicKeyDer === claimed.publicKeyDer ? claimed : null;
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      return claimed;
    },
  },
  // client: Flow 1's PrivyClient. The key: base64 PKCS#8, or { sign(payload), publicKeyDer } for a KMS key.
  privy: privyServerWallets(client, {
    authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!,
  }),
});

const treasury = server.serverWallet({
  resourceKey: "treasury", // one Privy wallet per key
  policy: {
    id: "treasury-v1",
    privyPolicyIds: [process.env.PRIVY_POLICY_ID!],
    // Asked before every signature, the party's creation (intent.kind "party") included.
    authorize: async (intent) =>
      isExpected(intent)
        ? { allow: true, decisionId: crypto.randomUUID() }
        : { allow: false, reason: "Not an expected payout." },
  },
  // The caller policy.account sees: your server's own, never from request input.
  auth: (account) => ({
    subject: "treasury",
    publicKeyDer: account.publicKeyDer,
  }),
});

const { partyId } = await treasury.onboard({
  partyHint: "treasury",
  create: true,
});
const provider = await treasury.provider({ partyId });

await provider.request({
  method: "prepareExecuteAndWait",
  params: { commands: [payout] }, // policy.commands must allow it too
});
```

`onboard` finds or creates the wallet and its party, and is safe to repeat. A payout is not: after an outcome of
`unknown`, look it up before you send it again. What the SDK checks before each signature:
[Server wallets](docs/privy-setup.md#server-wallets). Every option:
[integration guide](docs/integration-guide.md#policy-managed-server-wallet).

- **Delegated wallets:** a user lets your server sign with their own wallet
  ([setup](docs/privy-setup.md#delegated-wallets)).
- **Standalone signers:** `treasury.signer()` and `createPrivyCantonSigner` (`/privy-node`) sign for any Canton client,
  with no backend route ([example](examples/wallet-sdk-server-wallet)). In the browser it is
  `createCantonPrivyBrowserSigner`. [Wallet Gateway](docs/wallet-gateway.md) has its own driver.

## Flow 3: organization approvals

An organization wallet is a server wallet owned by a Privy key quorum: m of n members approve each signature. Privy
enforces who approves. Your command policy and each member's browser check what is signed.

The server proposes an action. Apps name the action, never a template ID:

<!-- docs-typecheck: prelude
import type { CantonPrivyServer, CantonPrivyOrganizationTicket, CantonPrivyOrganizationWalletSpec, CantonTokenActionRequest } from "@fairmint/canton-privy-sdk/server";
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
declare const server: CantonPrivyServer<{ readonly userId: string }>;
declare const acme: { readonly wallet: CantonPrivyOrganizationWalletSpec; readonly partyId: string };
declare const caller: { readonly userId: string }, action: CantonTokenActionRequest;
declare const submission: { readonly commands: readonly [Cip103Command] };
declare const signature: string, timestamp: number;
declare function saveTicket(ticket: CantonPrivyOrganizationTicket): Promise<void>; -->

```ts
const org = server.organization({
  wallet: acme.wallet, // { resourceKey, keyQuorum, policy }
  partyId: acme.partyId,
  auth: caller, // from your verified session, never from the request body
});

// action: e.g. { type: "mintOffer.accept", contractId }; submission: the command your client built.
const ticket = await org.propose({ kind: "transaction", action, submission });
await saveTicket(ticket); // plain JSON; then show it to each member

// Later, with a member's { signature, timestamp } relayed from their browser. The approver is the verified
// caller, never a user ID from the request body.
await org.approve(ticket, { userId: caller.userId, signature, timestamp });
const status = await org.status(ticket); // state: pending, executed, rejected, expired or failed
```

Each member approves in their own browser. The page reads the pending intent from Privy itself, never from your server,
checks that the ticket matches it (`verifyCantonPrivyOrganizationTicket`), shows what it does, and signs the approval
(`signCantonPrivyOrganizationApproval`). Relay the signature only, never the member's access token.

- **Code for both sides:** [examples/organization-approvals](examples/organization-approvals), and the
  [member's browser](docs/integration-guide.md#members-browser) step by step.
- **You also need** the server's `organization` option, `policy.organization.actor` (who may propose and approve: nobody
  by default), a durable `replayStore`, and a Privy webhook with a sweep behind it.
- **Everything else** (lifetimes, signer changes, messages, how approvals are attributed):
  [docs/organizations.md](docs/organizations.md).

## Security model

Full model: [docs/signing-boundary.md](docs/signing-boundary.md).

- **Deny by default.** Writes are off unless `policy.writes` returns exactly `true`. The command policy allows only
  what it lists. A throw, or anything but an explicit allow, refuses.
- **Your dialog is the consent.** Every user signature first passes `confirm` with the exact prepared operation.
  Privy's raw signing shows no prompt.
- **The backend decides and recomputes.** The browser proposes commands. The server checks them, prepares them,
  recomputes the hash and verifies the signature against the party's key before it submits.
- **Each operation runs once and expires.** An HMAC binding token ties the prepared operation to the caller's party.
  It expires after 5 minutes by default (24 hours at most) and executes once: a replay claim plus the ledger's
  deduplication.
- **Identity comes from headers, never the body.** `verifyPrivyRequest` checks Privy's tokens, and `policy.account`
  proves the caller holds the party's key.
- **Organizations split who and what.** Privy's key quorum enforces who approves. The SDK's policy and each member's
  ticket check enforce what the hash means.
- **No secrets in errors or logs.** Errors carry a safe context only, and the browser entries never load server code.
  Report a vulnerability privately: [SECURITY.md](SECURITY.md).

## Errors

Every failure is a `CantonPrivyError` with a stable `code`, an `outcome` (`not-submitted`, `rejected` or `unknown`)
and a `category`. A provider rejects with CIP-0103's `CantonProviderError` carrying the same. `-32002` means the
operation may have executed: look it up before retrying. Every code: [docs/errors.md](docs/errors.md).

## Documentation and examples

Start at the [docs index](docs/README.md). The [integration guide](docs/integration-guide.md) covers every wallet
kind, and the [MainNet checklist](docs/mainnet-checklist.md) covers going live.

- [demo](demo): the playground's source. It is a simulation, not a template.
- [examples/react-user-wallet](examples/react-user-wallet): a React page with `@privy-io/react-auth` and `/react`.
- [examples/organization-approvals](examples/organization-approvals): a member page and its backend.
- [examples/devnet-reference](examples/devnet-reference): a DevNet backend, wired to DA's wallet-sdk or canton-node-sdk.
- [examples/wallet-sdk-server-wallet](examples/wallet-sdk-server-wallet): a server wallet signing for DA's wallet-sdk.
- [examples/dapp-sdk-browser](examples/dapp-sdk-browser): the user's wallet inside DA's dapp-sdk.
- [examples/conformance-python](examples/conformance-python): a Python backend stub that passes the conformance runner.

CI runs the SDK against a Privy dev app and a Canton LocalNet, never a public Canton network
([live checks](CONTRIBUTING.md#live-checks)).

Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Changes: [CHANGELOG.md](CHANGELOG.md). License: [MIT](LICENSE), with
[third-party notices](THIRD_PARTY_NOTICES.md).
