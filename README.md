# canton-privy-sdk

[![npm](https://img.shields.io/npm/v/@fairmint/canton-privy-sdk)](https://www.npmjs.com/package/@fairmint/canton-privy-sdk)
[![CI](https://github.com/Fairmint/canton-privy-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Fairmint/canton-privy-sdk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Canton parties signed by [Privy](https://www.privy.io) wallets.** Your users log in with Privy, get a party on a
[Canton](https://www.canton.network) ledger, and approve transactions in your own page. The wallet is a standard
[CIP-0103](https://github.com/global-synchronizer-foundation/cips/blob/main/cip-0103/cip-0103.md) provider, so Canton's
official [`dapp-sdk`](https://www.npmjs.com/package/@canton-network/dapp-sdk) and
[`wallet-sdk`](https://www.npmjs.com/package/@canton-network/wallet-sdk) work with it as they are.

[Quickstart](#quickstart) · [Choose a wallet](#choose-a-wallet) · [Documentation](docs/README.md) ·
[Examples](examples/README.md) · [Playground](https://privy.canton.fairmint.com/?privy=simulated) ·
[For coding agents](AGENTS.md)

![The page sends commands to your server, which checks them and has the Canton participant prepare a transaction. The user approves it in your dialog, their Privy wallet signs its hash, and your server verifies the signature and submits it.](docs/images/signing-flow.svg)

- **One party per key.** The party's key is the user's Privy `canton` wallet. The participant hosts the party and cannot
  sign for it.
- **Your server decides.** It checks each command against your policy, recomputes the hash that gets signed, and submits
  a transaction at most once. The browser never talks to the ledger.
- **Your dialog is the consent.** Privy shows nothing when it signs a Canton hash, so your page shows every line first.

**Use it** when your users log in with Privy, or your server holds Privy wallets, and your app acts on a Canton ledger.
It works with any participant on [Canton 3.5 or later](docs/supported-versions.md), any Daml package and any CIP-56
token. **Use something else** when users bring their own Canton wallet: [connect to it with
`dapp-sdk`](docs/cip-0103.md).

## Quickstart

One server route, one page, one transaction. The code is for Next.js; [other
frameworks](docs/integration-guide.md#mounting-the-route) change only how the route is mounted. To look around first,
open the [playground](https://privy.canton.fairmint.com/?privy=simulated): it simulates Privy and the ledger, and needs
no account.

**You need** Node.js 22.12 or later, a [Privy app](docs/privy-setup.md#checklist) and a Canton participant. For a
participant on your own machine, [start a LocalNet](examples/devnet-reference/README.md#localnet) in Docker.

### 1. Install

```bash
npm install --save-exact @fairmint/canton-privy-sdk \
  @privy-io/node @canton-network/wallet-sdk @canton-network/core-wallet-auth \
  @privy-io/react-auth @canton-network/dapp-sdk react react-dom
```

<details>
<summary><b>npm 11 stops with <code>ERESOLVE</code>?</b> Add this override first.</summary>

Privy's two packages ask for different versions of `@solana/kit`, an optional dependency this SDK does not use. Add this
to `package.json` and install again. pnpm and npm 10 do not need it.

```json
{ "overrides": { "@privy-io/node": { "@solana/kit": ">=5.1.0" } } }
```

</details>

<details>
<summary><b>Fill in <code>.env.local</code></b>, and keep it out of git.</summary>

```bash
# Privy's dashboard (docs/privy-setup.md). Also turn on "Return user data in an identity token" there:
# without it every request is refused with 401.
NEXT_PUBLIC_PRIVY_APP_ID=
PRIVY_APP_SECRET=
PRIVY_JWT_VERIFICATION_KEY="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"

# From whoever runs your participant: its Ledger JSON API, a participant user, and that user's OIDC client.
LEDGER_API_URL=
LEDGER_USER_ID=
LEDGER_OIDC_CONFIG_URL= # ends in /.well-known/openid-configuration
LEDGER_CLIENT_ID=
LEDGER_CLIENT_SECRET=
LEDGER_AUDIENCE=

# Seals each prepared transaction. The same on every instance.
CANTON_BINDING_SECRET= # openssl rand -hex 32
```

The participant user needs [these rights](docs/integration-guide.md#what-you-need-from-canton).

</details>

### 2. Add the server route

`LedgerProvider` from Canton's `wallet-sdk` reaches the participant. The policy says who may sign what.

```ts
// app/api/canton/route.ts
import { AuthTokenProvider } from "@canton-network/core-wallet-auth";
import { LedgerProvider } from "@canton-network/wallet-sdk";
import {
  verifyPrivyRequest,
  type PrivyVerifiedCaller,
} from "@fairmint/canton-privy-sdk/privy-node";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  tokenStandardPolicy,
  type CantonRule,
} from "@fairmint/canton-privy-sdk/server";
import { PrivyClient } from "@privy-io/node";

/** Your own Daml commands, one rule each. A command without a rule is refused. */
const createNote: CantonRule = {
  templateId: "#canton-privy-note:Note:Note",
  create: true,
  allows: ({ account, argument }) =>
    (argument as { owner?: unknown }).owner === account.partyId,
};

function createServer() {
  const privy = new PrivyClient({
    appId: process.env.NEXT_PUBLIC_PRIVY_APP_ID!,
    appSecret: process.env.PRIVY_APP_SECRET!,
    jwtVerificationKey: process.env.PRIVY_JWT_VERIFICATION_KEY!,
  });
  return createCantonPrivyServer<PrivyVerifiedCaller>({
    ledgerApi: new LedgerProvider({
      baseUrl: process.env.LEDGER_API_URL!,
      accessTokenProvider: new AuthTokenProvider({
        method: "client_credentials",
        configUrl: process.env.LEDGER_OIDC_CONFIG_URL!,
        credentials: {
          clientId: process.env.LEDGER_CLIENT_ID!,
          clientSecret: process.env.LEDGER_CLIENT_SECRET!,
          audience: process.env.LEDGER_AUDIENCE!,
          scope: undefined,
        },
      }),
    }),
    userId: process.env.LEDGER_USER_ID!,
    networkId: "canton:devnet", // a label for the page: canton:<name>
    audience: "my-app", // any stable name for this app and environment
    secret: process.env.CANTON_BINDING_SECRET!,
    authenticate: verifyPrivyRequest({ client: privy }),
    policy: {
      writes: () => true, // may this user write at all? Put your own check here.
      account: async (caller, claimed) => {
        // Throws unless the key is a wallet of the verified user.
        assertPrivyIdentityLinkedCantonKey({
          verifiedIdentity: caller.identity,
          publicKeyDer: claimed.publicKeyDer,
        });
        return claimed;
      },
      commands: tokenStandardPolicy({ rules: [createNote] }), // token actions, and yours
    },
    onError: (event) => console.error("canton", event), // server logs only
  });
}

// Created on the first request, so a build needs no secrets.
let server: ReturnType<typeof createServer> | undefined;
async function handle(request: Request): Promise<Response> {
  server ??= createServer().catch((error: unknown) => {
    server = undefined; // the next request tries again
    throw error;
  });
  return (await server).handle(request);
}
export { handle as GET, handle as POST };
```

`Note` is a small example contract. Download its DAR from the [latest
release](https://github.com/Fairmint/canton-privy-sdk/releases/latest) and [upload
it](examples/daml/README.md#upload) to your participant, or use a template of your own.

### 3. Add the page

`useCantonPrivy` gives you the user's wallet as a `provider`. Hand it to `dapp-sdk`'s `DappClient`.

```tsx
// app/canton.tsx: wrap your layout in <Providers>, and put <NoteButton /> on any page inside it
"use client";
import {
  CantonProviderError,
  isCantonPrivyUserRejection,
} from "@fairmint/canton-privy-sdk";
import {
  useCantonPrivy,
  useConfirmQueue,
  type UseCantonPrivyResult,
} from "@fairmint/canton-privy-sdk/react";
import { PrivyProvider } from "@privy-io/react-auth";
import { createContext, useContext, useState, type ReactNode } from "react";

const Canton = createContext<UseCantonPrivyResult | null>(null);

export function Providers({ children }: { children: ReactNode }) {
  return (
    <PrivyProvider appId={process.env.NEXT_PUBLIC_PRIVY_APP_ID!}>
      <CantonWallet>{children}</CantonWallet>
    </PrivyProvider>
  );
}

/** One wallet session for the whole app. */
function CantonWallet({ children }: { children: ReactNode }) {
  const canton = useCantonPrivy({ url: "/api/canton" });
  return (
    <Canton.Provider value={canton}>
      {children}
      <ApprovalDialog />
    </Canton.Provider>
  );
}

/** The user's only consent. Show every line in full. */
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
  const [message, setMessage] = useState("");
  const [unknown, setUnknown] = useState(false);
  if (!canton) return null;
  const { provider, snapshot, connect, error } = canton;

  if (!provider) {
    return (
      <>
        <button onClick={() => void connect()}>Connect</button>
        {error && <p role="alert">{`${error.code}: ${error.message}`}</p>}
      </>
    );
  }

  const createNote = async () => {
    // Loaded on click: dapp-sdk needs a browser, and Next.js also renders this file on the server.
    const { DappClient } = await import("@canton-network/dapp-sdk");
    const dapp = new DappClient(provider);
    try {
      const { tx } = await dapp.prepareExecuteAndWait({
        commands: [
          {
            CreateCommand: {
              templateId: "#canton-privy-note:Note:Note",
              createArguments: { owner: snapshot.partyId, text: "Hello" },
            },
          },
        ],
      });
      setMessage(`Executed: ${tx.payload.updateId}`);
    } catch (cause) {
      if (isCantonPrivyUserRejection(cause)) return; // the user said no
      // It may have executed: no second try until you have looked it up (docs/outcomes.md).
      if (cause instanceof CantonProviderError && cause.outcome === "unknown")
        setUnknown(true);
      setMessage((cause as Error).message);
    }
  };
  return (
    <>
      <button disabled={unknown} onClick={() => void createNote()}>
        Create a note
      </button>
      <p>{message}</p>
    </>
  );
}
```

### 4. Run it

Press **Connect**. The user logs in, gets a `canton` wallet, and approves their new party in your dialog. A returning
user's party is found without a signature. Press **Create a note**, approve it, and the page shows the transaction's
update ID.

> [!IMPORTANT]
> **Before you move anything of value,** handle an unknown outcome. If a connection drops after the user signed, the
> transaction may have executed, and sending it again can pay twice. [Outcomes](docs/outcomes.md) has the code.

**Next:** [send and receive tokens](docs/token-transfers.md), with balances. The [integration guide](docs/integration-guide.md) covers every step in depth, and the [MainNet
checklist](docs/mainnet-checklist.md) covers going live. A complete Vite app is in
[`examples/react-user-wallet`](examples/react-user-wallet/README.md).

<details>
<summary><b>Other clients, frameworks and runtimes</b></summary>

- **Another ledger client** changes only the `ledgerApi` line: the built-in `createLedgerApiFetch`, with no extra
  dependency, or [`canton-node-sdk`](docs/ledger-clients.md#canton-node-sdk).
- **`dapp-sdk`'s React hooks** (`@canton-network/dapp-sdk-react`): pass them the hook's
  [`session`](docs/cip-0103.md#with-dapp-sdk-react).
- **Several wallets in one app:** offer Privy [in `dapp-sdk`'s wallet picker](docs/cip-0103.md#in-dapp-sdks-wallet-picker).
- **No `dapp-sdk`:** `provider.request({ method: "prepareExecuteAndWait", params: { commands } })` does the same.
- **[Express, Fastify, Hono or `node:http`](docs/integration-guide.md#mounting-the-route)**, or [a page on another
  origin](docs/integration-guide.md#a-frontend-on-another-origin).
- **[Without React](docs/integration-guide.md#without-react)**, or [React Native](docs/integration-guide.md#react-native).
- **Several server instances**, serverless included: share a [replay store](docs/replay-stores.md) and a rate limiter.

</details>

## Choose a wallet

One server can serve all of these.

| Who approves each signature                   | Wallet           | Start at                                                                                                           |
| --------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------ |
| The user, in your page                        | **User**         | The quickstart above                                                                                               |
| Your code: a treasury, a bot, a payout job    | **Server**       | [Server wallet](docs/integration-guide.md#policy-managed-server-wallet)                                            |
| Your code, for a user who agreed to it once   | **Delegated**    | [Delegated wallets](docs/privy-setup.md#delegated-wallets)                                                         |
| Several people: 2 of 3 directors              | **Organization** | [Organization approvals](docs/integration-guide.md#organization-approvals)                                         |
| Your code, in a backend built on `wallet-sdk` | **Signer only**  | [`createPrivyCantonSigner`](examples/wallet-sdk-server-wallet/README.md), an external signer with no route or page |

Not sure? [Concepts](docs/concepts.md) explains the words and has a decision chart.

## Package entries

| Import from `@fairmint/canton-privy-sdk` | Use it for                                                           | Peer packages                   |
| ---------------------------------------- | -------------------------------------------------------------------- | ------------------------------- |
| `/server`                                | `createCantonPrivyServer`: the route, server wallets, organizations  | none                            |
| `/privy-node`                            | `verifyPrivyRequest`, `privyServerWallets`, signers, webhooks        | `@privy-io/node`                |
| `/react`                                 | `useCantonPrivy` and `useConfirmQueue`                               | `react`, `@privy-io/react-auth` |
| `/expo`                                  | The same hooks on React Native                                       | `react`, `@privy-io/expo`       |
| `/browser`                               | The same without a framework; `dapp-sdk`'s adapter; member approvals | none                            |
| the root                                 | Shared types, errors, and descriptions of what a signature does      | none                            |

ESM only; CommonJS code can `require()` it on Node.js 22.12 or later. The package follows [semantic
versioning](docs/versioning.md). It signs transactions, so pin an exact version and read the [changelog](CHANGELOG.md)
before you upgrade.

## Security

- **Nothing is allowed by default.** A write needs `policy.writes` to answer exactly `true`, and a command needs a rule.
- **You trust your own server and participant.** The signature covers what the participant prepared, and the SDK checks the
  hash, the party and the times, not the transaction's effects. Set amount limits in your
  [policy](docs/token-standard.md#app-rules).
- **The server trusts no claim from the browser.** Identity comes from Privy's verified tokens, and the key must be a
  wallet of that user.
- **A signature authorizes one transaction, once, for a short time:** 5 minutes by default.
- **Every failure says whether it may have reached the ledger.** Branch on the error's `outcome`: `not-submitted`,
  `rejected` or `unknown` ([errors](docs/errors.md)).

There has been no outside security audit. The full model is in [Signing boundary](docs/signing-boundary.md). Report a vulnerability [privately](SECURITY.md).

<details>
<summary><b>What is tested, and what is not</b></summary>

- **Every push to `main`:** server wallets and key quorums against a real Privy app, and the whole flow against an
  in-memory participant.
- **On demand:** user wallets and a member's browser against real Privy, and the server on a Canton LocalNet.
- **Not on a ledger in CI:** token transfers and allocations are tested against commands captured from Canton's own
  SDKs. CI never uses a public Canton network.
- **Not tested for real:** React Native on a device, webhooks sent by Privy itself, and parties hosted on [several
  participants](docs/production.md#parties-on-several-participants) of a live network.

How to run each check: [live checks](CONTRIBUTING.md#live-checks).

</details>

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has setup and checks. License: [MIT](LICENSE), with [third-party
notices](THIRD_PARTY_NOTICES.md).
