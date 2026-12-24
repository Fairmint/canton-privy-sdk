# Integration guide

How to add Canton signing to an app that already logs users in with Privy. The [quickstart](../README.md#quickstart) is
the short version. This page is every step, with the choices you have at each.

| Step | What you build                                                                                           |
| ---- | -------------------------------------------------------------------------------------------------------- |
| 1    | [The app backend](#the-app-backend), and [its route](#mounting-the-route) in your framework              |
| 2    | [A user wallet](#browser-approved-user-wallet): the user approves each transaction in your page          |
| 3    | [Outcomes](outcomes.md): what to do when a transaction may have executed. Before anything of value moves |
| 4    | [A server wallet](#policy-managed-server-wallet), if your code approves with no user involved            |
| 5    | [Organization approvals](#organization-approvals), if several people approve together                    |
| 6    | [Production settings](production.md): party limits, deadlines, rate limits, secret rotation              |

New to Canton or Privy words: [Concepts](concepts.md). Every option and default: [Configuration](configuration.md).

## Before you start

- **A Privy app** with `canton` embedded wallets on, your origin allowed, and "Return user data in an identity token"
  on. Server wallets and organizations also need a P-256 authorization key. The
  [checklist](privy-setup.md#checklist) has every setting.
- **A participant** ([below](#what-you-need-from-canton)).
- **Canton Coin** for flows that move it: [DevNet funding](devnet-funding.md).
- **The packages:** [install](../README.md#1-install), with the override shown there for npm 11.

### What you need from Canton

The server talks to one participant: your own validator's, a hosting provider's, or
[LocalNet](../examples/devnet-reference/README.md#localnet) on your machine. From whoever runs it, get:

| You need                 | Goes in           | Notes                                                               |
| ------------------------ | ----------------- | ------------------------------------------------------------------- |
| The Ledger JSON API URL  | the ledger client | It decides the network                                              |
| A participant user       | `userId`          | With the rights below                                               |
| That user's access token | the ledger client | Usually through OIDC client credentials                             |
| The network's name       | `networkId`       | `canton:devnet`, `canton:testnet` or `canton:mainnet`. A label only |

**The participant user's rights.** It prepares and executes, so it needs `CanActAs` for every party it acts for. Creating
a party through the SDK grants it that right for the new party. To find and create parties, it also needs
`ParticipantAdmin` or identity-provider admin. If an identity-provider admin is refused
`GET /v2/parties/participant-id`, it needs `ParticipantAdmin`.

## How the pieces fit

```mermaid
sequenceDiagram
    autonumber
    participant P as Page (SDK provider)
    participant W as Privy wallet
    participant S as Your server (SDK)
    participant L as Participant
    P->>S: prepare: the commands
    Note over S: Who is calling? Is the key theirs?<br/>Does the policy allow the commands?
    S->>L: interactive-submission/prepare
    L-->>S: prepared transaction
    Note over S: Recompute the hash. Check the party,<br/>the command ID and the times.
    S-->>P: prepared operation and binding token
    Note over P: Your dialog shows it. The user approves.
    P->>W: sign the hash
    W-->>P: signature, verified in the page
    P->>S: execute: token and signature
    Note over S: Check the token, the signature and the<br/>policy again. Claim the operation once.
    S->>L: interactive-submission/executeAndWait
    L-->>S: update ID
    S-->>P: update ID
```

The browser never holds a Canton client or a server secret. The backend never holds a user's key. A signature
authorizes one prepared operation and nothing else.

## The app backend

Every wallet kind goes through one server on one route. `GET` answers its config and `POST` carries the
`canton-privy-rpc` operations ([wire spec](wire-spec.md)).

<!-- docs-typecheck: prelude
declare function mayWrite(userId: string): Promise<boolean>;
-->

```ts
// server/canton.ts
import { AuthTokenProvider } from "@canton-network/core-wallet-auth";
import { LedgerProvider } from "@canton-network/wallet-sdk";
import { PrivyClient } from "@privy-io/node";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  tokenStandardPolicy,
  type CantonPrivyServer,
} from "@fairmint/canton-privy-sdk/server";
import {
  verifyPrivyRequest,
  type PrivyVerifiedCaller,
} from "@fairmint/canton-privy-sdk/privy-node";

let server: Promise<CantonPrivyServer<PrivyVerifiedCaller>> | undefined;

/** Created on the first request, not at import, so a build needs no secrets. A failed start is tried again. */
export function cantonServer() {
  server ??= createServer().catch((error: unknown) => {
    server = undefined;
    throw error;
  });
  return server;
}

/** The route: GET and POST. */
export async function handleCanton(request: Request): Promise<Response> {
  return (await cantonServer()).handle(request);
}

let ledger: LedgerProvider | undefined;

/** Canton's own client. It fetches the participant user's token, and a new one before it expires. */
export function ledgerApi() {
  ledger ??= new LedgerProvider({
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
  });
  return ledger;
}

function createServer() {
  const privy = new PrivyClient({
    appId: process.env.PRIVY_APP_ID!,
    appSecret: process.env.PRIVY_APP_SECRET!,
    jwtVerificationKey: process.env.PRIVY_JWT_VERIFICATION_KEY!,
  });
  return createCantonPrivyServer<PrivyVerifiedCaller>({
    ledgerApi: ledgerApi(),
    userId: process.env.LEDGER_USER_ID!,
    secret: process.env.CANTON_BINDING_SECRET!, // openssl rand -hex 32; the same on every instance
    audience: "https://app.example.com",
    networkId: "canton:devnet",
    authenticate: verifyPrivyRequest({ client: privy }),
    policy: {
      writes: (caller) => mayWrite(caller.subject), // your rule: a feature flag, a KYC state
      account: async (caller, claimed) => {
        assertPrivyIdentityLinkedCantonKey({
          verifiedIdentity: caller.identity,
          publicKeyDer: claimed.publicKeyDer,
        });
        return claimed;
      },
      commands: tokenStandardPolicy(),
    },
    onError: (event) => console.error("canton", event), // server logs only
  });
}
```

The hooks that decide who may do what:

- **`authenticate`** answers the caller every policy hook receives: `{ subject, identity }`. `subject` is the Privy user
  ID without its `did:privy:` prefix, so compare it with IDs stored the same way.
- **`policy.writes`** decides who may write at all. Anything but `true` refuses.
- **`policy.account`** proves the caller owns the key they claim: it must be a `canton` wallet linked to their verified
  Privy identity. Never take a party ID from a request without this check.
- **`policy.commands`** decides what may be prepared. `tokenStandardPolicy()` allows the
  [default token actions](token-standard.md#packs-and-defaults) with their argument checks. Add [your own Daml
  choices](token-standard.md#app-rules) as `tokenStandardPolicy({ rules })`, or [another token
  registry](token-standard.md#other-registries), and [test the result](token-standard.md#testing-your-policy).

Three settings to get right the first time:

- **`ledgerApi`** takes any client with the same `request` method: `wallet-sdk`'s `LedgerProvider` as above, the built-in
  `createLedgerApiFetch`, or canton-node-sdk ([Ledger clients](ledger-clients.md)).
- **`audience`** is any stable string for this app and environment. Do not change it later: operations in flight are then
  refused.
- **Several instances**, serverless included, need a shared [`replayStore`](replay-stores.md) and a shared
  `limits.limiter`. The defaults cover one process.

## Mounting the route

`server.handle` takes a Fetch `Request` and answers a `Response`. Mount it for `GET` and `POST`.

### Next.js (App Router)

<!-- docs-typecheck: skip imports the reader's own module -->

```ts
// app/api/canton/route.ts
import { handleCanton } from "@/server/canton";

export const GET = handleCanton;
export const POST = handleCanton;
```

### Hono

<!-- docs-typecheck: skip hono is not a dependency of this package -->

```ts
import { Hono } from "hono";
import { handleCanton } from "./canton.js";

const app = new Hono();
app.all("/api/canton", (c) => handleCanton(c.req.raw));
```

### Express, Fastify and node:http

These hand you a Node request, which `handle` refuses. Convert it with this function, which streams the body, keeps
repeated headers, and aborts the request's reads when the client disconnects:

```ts
// server/fetch-request.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";

export function fetchRequest(
  req: IncomingMessage,
  res: ServerResponse,
): Request {
  const method = req.method ?? "GET";
  const hasBody = method !== "GET" && method !== "HEAD";
  if (hasBody && req.readableDidRead) {
    throw new Error("A body parser read the body: mount this route before it.");
  }
  const headers = new Headers();
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    headers.append(req.rawHeaders[i]!, req.rawHeaders[i + 1]!);
  }
  const disconnected = new AbortController();
  res.once("close", () => disconnected.abort());
  // The origin is a placeholder: the SDK reads the method, headers and body, not the URL.
  return new Request(new URL(req.url ?? "/", "http://localhost"), {
    method,
    headers,
    signal: disconnected.signal,
    ...(hasBody
      ? { body: Readable.toWeb(req) as ReadableStream, duplex: "half" }
      : {}),
  });
}
```

It is for HTTP/1.1. Mount the route before any body parser (`express.json()`, or the one a framework built on Express
adds by default): the parser consumes the body, and the function then throws.

<details>
<summary><b>Express</b> 4 and 5</summary>

<!-- docs-typecheck: prelude
import type { IncomingMessage, ServerResponse } from "node:http";
declare function handleCanton(request: Request): Promise<Response>;
declare function fetchRequest(req: IncomingMessage, res: ServerResponse): Request;
type Handler = (req: IncomingMessage, res: ServerResponse, next: (error?: unknown) => void) => void;
declare const app: { all(path: string, handler: Handler): void; use(handler: Handler): void };
declare const express: { json(): Handler };
-->

```ts
app.all("/api/canton", (req, res, next) => {
  handleCanton(fetchRequest(req, res))
    .then(async (response) => {
      res.writeHead(response.status, Object.fromEntries(response.headers));
      res.end(await response.text());
    })
    .catch(next);
});
app.use(express.json()); // after the route
```

</details>

<details>
<summary><b>Fastify</b> 5, in its own plugin so that only this route skips Fastify's body parser</summary>

<!-- docs-typecheck: prelude
import type { IncomingMessage, ServerResponse } from "node:http";
declare function handleCanton(request: Request): Promise<Response>;
declare function fetchRequest(req: IncomingMessage, res: ServerResponse): Request;
interface Reply { raw: ServerResponse; code(status: number): Reply; headers(headers: Record<string, string>): Reply; send(body: string): Reply }
interface Route {
  removeAllContentTypeParsers(): void;
  addContentTypeParser(type: string, parser: (request: unknown, body: unknown, done: (error: Error | null) => void) => void): void;
  route(options: { method: string[]; url: string; handler(request: { raw: IncomingMessage }, reply: Reply): Promise<Reply> }): void;
}
declare const app: { register(plugin: (route: Route) => Promise<void>): Promise<void> };
-->

```ts
await app.register(async (route) => {
  route.removeAllContentTypeParsers();
  route.addContentTypeParser("*", (_request, _body, done) => done(null));
  route.route({
    method: ["GET", "POST"],
    url: "/api/canton",
    handler: async (request, reply) => {
      const response = await handleCanton(fetchRequest(request.raw, reply.raw));
      return reply
        .code(response.status)
        .headers(Object.fromEntries(response.headers))
        .send(await response.text());
    },
  });
});
```

</details>

<details>
<summary><b>node:http</b></summary>

<!-- docs-typecheck: prelude
import type { IncomingMessage, ServerResponse } from "node:http";
declare function handleCanton(request: Request): Promise<Response>;
declare function fetchRequest(req: IncomingMessage, res: ServerResponse): Request;
-->

```ts
import { createServer } from "node:http";

createServer(async (req, res) => {
  try {
    if (req.url?.split("?")[0] !== "/api/canton") {
      res.writeHead(404).end();
      return;
    }
    const response = await handleCanton(fetchRequest(req, res));
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(await response.text());
  } catch (error) {
    // Catches fetchRequest too: it throws for a method such as TRACE, which would otherwise stop the process.
    console.error(error);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  }
}).listen(8787);
```

</details>

### A frontend on another origin

If the page and the route are on different origins, the browser asks first with `OPTIONS`. `handle` answers that with
405 and never sends CORS headers, so your app does. Wrap the route and mount `handleCantonFromPage`, for `OPTIONS` too
(in Next.js, `export const OPTIONS = handleCantonFromPage`; in Fastify, add it to `method`):

<details>
<summary><b>The wrapper</b></summary>

<!-- docs-typecheck: prelude
declare function handleCanton(request: Request): Promise<Response>;
-->

```ts
const PAGE_ORIGINS = new Set(["https://app.example.com"]); // exact origins, never "*" or the caller's own

export async function handleCantonFromPage(
  request: Request,
): Promise<Response> {
  const preflight = request.method === "OPTIONS";
  const response = preflight
    ? new Response(null, { status: 204 })
    : await handleCanton(request);
  const headers = new Headers(response.headers);
  headers.append("vary", "Origin");
  const origin = request.headers.get("origin");
  if (origin !== null && PAGE_ORIGINS.has(origin)) {
    headers.set("access-control-allow-origin", origin);
    headers.set("access-control-expose-headers", "retry-after");
    if (preflight) {
      headers.set("access-control-allow-methods", "GET, POST");
      headers.set(
        "access-control-allow-headers",
        "authorization, privy-id-token, content-type",
      );
      headers.set("access-control-max-age", "600");
    }
  }
  return new Response(response.body, { status: response.status, headers });
}
```

</details>

- In the page, `url` is then the route's full URL, such as `https://api.example.com/api/canton`.
- Your framework's CORS plugin works too, with the same values.
- The allowed headers must include every header your `getHeaders` sends. These are the default ones.
- CORS is not access control: `authenticate` and `policy` still decide every call.
- In development, a dev-server proxy for `/api` avoids it.

## Browser-approved user wallet

The user's key is their Privy `canton` embedded wallet. Your page shows each prepared transaction in your own approval
dialog. Privy signs only after the user approves there.

### With React

The [quickstart's page](../README.md#3-add-the-page) is the whole wiring: `useCantonPrivy` once near the app's root and
under Privy's `PrivyProvider`, shared through a context, with one approval dialog beside it.

- **One call is one session.** Unmounting it disconnects the wallet. A transaction already sent then ends as
  [outcome unknown](outcomes.md).
- **`connect()`** logs the user in if needed, creates their `canton` wallet if they have none, finds or creates their
  party, and resolves `provider`. A returning user's party is recovered without a signature.
- **Set a deadline:** `useCantonPrivy({ url: "/api/canton", timeoutMs: 120_000 })`. There is none by default.
- **To disconnect,** call `provider.request({ method: "disconnect" })`. `snapshot.phase` stays `ready`, and `connect()`
  connects the same provider again.

#### When connect fails

`connect` never rejects: the failure lands in `error`.

- Privy not ready within 30 seconds: `PRIVY_UNAVAILABLE`, retryable. Check `PrivyProvider`, the app ID and the allowed
  origins.
- The user closes Privy's login: `PRIVY_IDENTITY_REQUIRED` at once. A login that never finishes ends the same way after
  5 minutes.
- No `canton` wallet appears within 30 seconds: `NO_CANTON_WALLET`.
- Calls to `url` have no deadline unless you set `timeoutMs`. A read or prepare that times out submitted nothing. An
  execute that times out is outcome unknown.
- A logout or another user ends a waiting `connect` without an `error`: the failure is not the next user's.

#### The approval dialog

The dialog is the only consent, so:

- Render it whenever the wallet can sign. Nothing else shows a request.
- Show every line in full. Never shorten an amount or a party ID.
- Key it by `current.id` and answer with that id, so a click aimed at a closed request never answers the next one.
- Requests are shown one at a time, in order; up to 8 wait. After each, `current` is `null` for 600 ms before the next
  opens, so a double click does not approve it.
- A transaction request closes when the operation expires (`ttlMs`), as `SIGNING_REQUEST_EXPIRED`, not submitted. A
  message request does not expire.
- Token actions are described in the SDK's words, and your own Daml choices as raw JSON. Pass `describers` for your own
  words, and `knownContracts` so that an accept or reject shows what it acts on
  ([token-standard.md](token-standard.md#describing-app-choices)):

  <!-- docs-typecheck: prelude
  import { useCantonPrivy } from "@fairmint/canton-privy-sdk/react";
  import type { CantonChoiceDescriber, CantonKnownContracts } from "@fairmint/canton-privy-sdk";
  declare const myDescribers: readonly CantonChoiceDescriber[], loadedContracts: CantonKnownContracts;
  -->

  ```ts
  const canton = useCantonPrivy({
    url: "/api/canton",
    describers: myDescribers,
    knownContracts: () => loadedContracts,
  });
  ```

- `current.intent` is the signing intent behind the text, for a dialog with your own layout. It is absent for a request
  made with the queue's `ask`.

The hook covers the user's own wallet only. Granting your server a signer
([privy-setup.md](privy-setup.md#delegated-wallets)) and approving for an organization
([Member's browser](#members-browser)) are plain functions from `/browser`.

What a Canton Coin transfer's prompt says, and what no prompt shows, is in
[signing-boundary.md](signing-boundary.md#what-the-user-sees).

#### Returning users

The hook remembers the user's party in this browser. If your server also stores it, pass it, so that a new browser finds
the same one:

<!-- docs-typecheck: prelude
import { useCantonPrivy } from "@fairmint/canton-privy-sdk/react";
declare const me: { partyId: string | null };
-->

```ts
const canton = useCantonPrivy({
  url: "/api/canton",
  partyPolicy: { storedPartyId: me.partyId },
});
```

Render the component only once your server has answered. A party already in use is kept, so a value that arrives after
the browser's own was recovered changes nothing; `onboard({ partyHint })` switches to it. A stored party of another key
is ignored.

#### Members' own wallets

Privy lists an organization's wallet among each member's linked accounts, like the member's own. If your app has
organization wallets, tell the hook which they are. `null` means not known yet:

<!-- docs-typecheck: prelude
import { useCantonPrivy } from "@fairmint/canton-privy-sdk/react";
declare const organizationWallets: readonly string[] | undefined;
-->

```ts
// organizationWallets: from your server, undefined until it has answered.
const canton = useCantonPrivy({
  url: "/api/canton",
  excludedWalletAddresses: organizationWallets ?? null,
});
```

Your server answers the addresses of the organization wallets this user is a member of, from your own records. While it
is `null`, `connect()` waits, with no limit, and nothing is created or signed. If the list cannot be loaded, keep
`null` and show your own error. Never fall back to `[]`: the user could then sign with the organization's wallet. On the
server, set [`personalWalletsOnly`](configuration.md#verifyprivyrequest).

### Without React

The same functions work with any framework, or none:

<!-- docs-typecheck: prelude
import type { CantonPrivyUserWalletOptions as Options } from "@fairmint/canton-privy-sdk/browser";
declare const user: Options["user"], signRawHash: Options["signRawHash"];
declare function getAccessToken(): Promise<string | null>;
declare function getIdentityToken(): Promise<string | null>;
declare function cachedIdentityToken(): string | null;
declare function renderDialog(request: unknown): void; -->

```ts
import {
  connectCantonPrivy,
  createCantonPrivyConfirmQueue,
  createPrivyIdentityTokenReader,
  userWallet,
} from "@fairmint/canton-privy-sdk/browser";

const identityToken = createPrivyIdentityTokenReader({
  current: () => cachedIdentityToken(), // useIdentityToken().identityToken, or null
  fetch: getIdentityToken,
  userId: () => user?.id ?? null,
});
const queue = createCantonPrivyConfirmQueue();
queue.subscribe(() => renderDialog(queue.getSnapshot())); // buttons call queue.settle(id, approved)

const canton = connectCantonPrivy({
  url: "/api/canton",
  timeoutMs: 120_000,
  getHeaders: async () => ({
    authorization: `Bearer ${(await getAccessToken()) ?? ""}`,
    "privy-id-token": (await identityToken()) ?? "",
  }),
});
const wallet = userWallet({ user, signRawHash, confirm: queue.confirm });
const { partyId } = await canton.onboard(wallet);
const provider = await canton.connect(wallet, { partyId });
```

- `user`, the tokens and `signRawHash` come from Privy: `user`, `getAccessToken` and `getIdentityToken` from
  `@privy-io/react-auth`, and `signRawHash` from `useSignRawHash()` in its `extended-chains` entry.
- `getIdentityToken` fetches the user from Privy on every call, and Privy soon answers 429. The reader uses the cached
  token when there is one. When the user changes, call `identityToken.userChanged(user?.id ?? null)`.
- `userWallet` throws `NO_CANTON_WALLET` when the user has no `canton` wallet. Create one first with Privy's
  `createWallet({ chainType: "canton" })`.
- `onboard` recovers the user's party, or creates one (one approval, one signature). `connect` signs nothing.
- Your own `confirm(intent, { signal })` can replace the queue. It resolves `true` to approve. Close the dialog when
  `signal` aborts: the operation expired or the provider disconnected, and a late answer signs nothing.
- `createCantonPrivySession` is the state machine behind the hook, for a framework that wants the same steps
  ([configuration.md](configuration.md#createcantonprivysession)).

#### React Native

Use `/expo`: the same hooks over `@privy-io/expo`. It is tested with simulated Privy hooks and a simulated crypto object,
not on a device: run your flow on one first. Pass `storage: AsyncStorage` to remember the party. Once, at the
top of the app's entry file, before anything signs or verifies:

1. `TextEncoder` and `TextDecoder`: Hermes has them since React Native 0.74. On an older engine, load a polyfill such
   as `fast-text-encoding` first.
2. `crypto.getRandomValues`: import `react-native-get-random-values` first. Privy's Expo SDK needs it too.
3. Call `installCantonPrivyExpoCrypto()` from `@fairmint/canton-privy-sdk/expo`. It adds SHA-256
   `crypto.subtle.digest` when it is missing (prepared-transaction hashing needs it) and never replaces an existing
   one. Ed25519 verification needs no polyfill: canton-protocol falls back to `@noble/curves`.

### Using the provider

The provider is a CIP-0103 provider: send it what a dApp sends any Canton wallet. With Canton's `dapp-sdk`, wrap it in a
`DappClient`, which adds typed methods and events:

<!-- docs-typecheck: prelude
import type { Cip103Command, Cip103DisclosedContract } from "@fairmint/canton-privy-sdk";
import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";
declare const provider: Cip103Provider, transferCommand: Cip103Command, disclosedContracts: Cip103DisclosedContract[], paymentId: string; -->

```ts
// In a page that is also rendered on a server, import dapp-sdk on demand: it needs a browser.
const { DappClient } = await import("@canton-network/dapp-sdk");

const dapp = new DappClient(provider);
const { tx } = await dapp.prepareExecuteAndWait({
  commandId: paymentId,
  commands: [transferCommand],
  disclosedContracts,
});
```

`provider.request({ method: "prepareExecuteAndWait", params })` does the same without `dapp-sdk`.

`commandId` is your own ID for this action, 1 to 255 characters. Keep the same one if you ever send the action again
([why](outcomes.md)). Left out, the SDK makes a random one.

Build `transferCommand` with any builder:

- **`@canton-network/wallet-sdk`**, on your server: `sdk.token.v1.transfer.create(...)` and its siblings return
  `[command, disclosedContracts]`. It reads the participant with its own user, which a page has no access to. The route
  and the page code: [Send and receive tokens](token-transfers.md).
- **`buildCntnRegistryCommand`** (root entry, browser-safe, no I/O), for the DA Utility Registry's mint offers, burns and
  preapprovals, over the registry's [choice context](token-standard.md#fetching-a-registrys-choice-context).
- **canton-node-sdk**'s token wallet, which runs in the page over this provider.
- **`@fairmint/canton-protocol/token-standard`**, which works without this SDK.

One transaction carries 1 to 32 commands. The SDK sets `actAs` to the user's party and `readAs` to `[]`. The browser
cannot change either.

## Handling outcomes

Every error carries an `outcome`: `not-submitted`, `rejected` or `unknown`. Only the first two mean this send did not
execute. [Outcomes](outcomes.md) has the code for the page.

### When the outcome is unknown

The transaction may have executed: a connection dropped, or the page closed, after the user approved. Sending the payment
again can pay twice, and nothing in the SDK stops it. Save one row per payment before anyone can sign, and let the ledger
close it: [Never pay twice](outcomes.md#never-pay-twice).

## Policy-managed server wallet

A server wallet is a Privy `canton` wallet held for your server. Your policy approves each signature and no user sees
a prompt. Use it for unattended flows: an issuer's treasury, scheduled payouts, a bot.

**The server.** Two things change in `createServer` ([the app backend](#the-app-backend)): the `privy` option, and
`policy.account`, which is asked for the wallet too and must admit your own server as a caller. The one above refuses it
with `POLICY_DENIED`, because your server has no Privy identity. Use `Caller` wherever that file says
`PrivyVerifiedCaller`:

<!-- docs-typecheck: prelude
import type { CantonPrivyServerOptions } from "@fairmint/canton-privy-sdk/server";
declare const options: CantonPrivyServerOptions<Caller>;
declare const privy: import("@privy-io/node").PrivyClient; -->

```ts
// server/canton.ts
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
} from "@fairmint/canton-privy-sdk/server";
import {
  privyServerWallets,
  type PrivyVerifiedCaller,
} from "@fairmint/canton-privy-sdk/privy-node";

/** A signed-in user, or your server acting for its own wallet. */
export type Caller =
  | PrivyVerifiedCaller
  | { readonly subject: "treasury-job"; readonly publicKeyDer: string };

const server = createCantonPrivyServer<Caller>({
  ...options, // the options of the app backend, but for these two
  policy: {
    ...options.policy,
    account: async (caller, claimed) => {
      if ("publicKeyDer" in caller) {
        return caller.publicKeyDer === claimed.publicKeyDer ? claimed : null;
      }
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      return claimed;
    },
  },
  // privy: the PrivyClient. The key: base64 PKCS#8, or { sign(payload), publicKeyDer } for a KMS key.
  privy: privyServerWallets(privy, {
    authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!,
  }),
});
```

**The wallet:**

<!-- docs-typecheck: prelude
import type { PrivyVerifiedCaller } from "@fairmint/canton-privy-sdk/privy-node";
import type { CantonPrivyServer } from "@fairmint/canton-privy-sdk/server";
import type { CantonPrivySigningIntent, Cip103Command } from "@fairmint/canton-privy-sdk";
type Caller = PrivyVerifiedCaller | { readonly subject: "treasury-job"; readonly publicKeyDer: string };
declare function cantonServer(): Promise<CantonPrivyServer<Caller>>;
declare const payoutId: string, payout: Cip103Command, payees: ReadonlySet<string>; -->

```ts
import { parseCantonTokenCommand } from "@fairmint/canton-privy-sdk";

/** The money check: one transfer of Canton Coin, from this wallet, to a known payee, up to a limit. */
function isTreasuryPayout(intent: CantonPrivySigningIntent): boolean {
  if (intent.kind !== "transaction" || intent.commands.length !== 1)
    return false;
  const command = parseCantonTokenCommand(intent.commands[0]);
  return (
    command?.action === "transfer" &&
    command.sender === intent.partyId &&
    payees.has(command.receiver) && // your own list of party IDs
    command.instrumentId.id === "Amulet" &&
    command.instrumentId.admin === process.env.AMULET_ADMIN && // the network's DSO party
    Number(command.amount) > 0 &&
    Number(command.amount) <= 1000
  );
}

const server = await cantonServer();
const treasury = server.serverWallet({
  resourceKey: "treasury",
  policy: {
    id: "treasury-v1",
    privyPolicyIds: [process.env.PRIVY_POLICY_ID!],
    // Asked before every signature. The first one creates the wallet's party.
    authorize: async (intent) =>
      intent.kind === "party" || isTreasuryPayout(intent)
        ? { allow: true, decisionId: crypto.randomUUID() }
        : { allow: false, reason: "Not a treasury payout." },
  },
  // The caller policy.account sees: your own server, never from request input.
  auth: (account) => ({
    subject: "treasury-job",
    publicKeyDer: account.publicKeyDer,
  }),
});

// Safe to repeat: create: true makes the wallet only when there is none.
const { partyId } = await treasury.onboard({
  partyHint: "treasury",
  create: true,
});
const provider = await treasury.provider({ partyId });
await provider.request({
  method: "prepareExecuteAndWait",
  params: { commandId: payoutId, commands: [payout] },
});
```

A payout is not safe to repeat. Pass a stored `commandId`, the same on every run: without one, a job that runs again
after a crash pays twice. Record it in `authorize`, and after any failure read its row, not the error
([Outcomes](outcomes.md#never-pay-twice)).

- `resourceKey` is your stable name for the wallet. The SDK derives the Privy wallet's external ID from it, so the
  same key always finds the same wallet. You never derive the ID yourself.
- The wallet's `policy` is asked with the same signing intent a user's dialog would show, before every signature, after
  the server's own `policy.commands`. It is deny by default.
- **For `provider()`, the intent holds the commands your code sent.** The participant is trusted to prepare a transaction
  that does just that. `signer()` and organizations read the commands back from the prepared transaction instead.
- The provider calls the server in process, so it passes the same prepare, verify and execute checks as a browser. Only
  `policy.writes` is not asked ([who is asked, in order](privy-setup.md#server-wallets)).
- Your authorization key owns the Privy wallet. `privyPolicyIds` are exactly the Privy policies the wallet carries
  ([`createPrivyCantonPolicy`](privy-setup.md#policies)), a second guard Privy enforces on `canton` raw signing.
- Before every signature the SDK checks that the wallet is [exactly the one described](privy-setup.md#server-wallets).
  Without `create`, a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`, never replaced.
- `treasury.signer()` is the same wallet as a standalone `CantonExternalSigner` for Canton's `wallet-sdk` or node-sdk, behind
  the server's policy too ([example](../examples/wallet-sdk-server-wallet/)).
- A user's own wallet that the user delegated to your server is `server.serverWallet({ kind: "delegated", ... })`
  ([privy-setup.md](privy-setup.md#delegated-wallets)).

## Organization approvals

An organization wallet is a server wallet owned by a Privy key quorum: m of n people (and optionally your app's key)
must approve each signature. The backend proposes, and each member's browser checks the proposal, then approves it.
Proposals, signers and lifecycle are in [Organizations](organizations.md).

```mermaid
sequenceDiagram
    participant S as Your server
    participant V as Privy
    participant M as Each member's page
    participant L as Participant
    S->>L: prepare
    S->>V: propose: an intent to sign the hash
    S-->>M: ticket
    M->>V: read the intent with the member's own token
    Note over M: Recompute the hash from the ticket,<br/>show what it does
    M->>S: approve: a signature for this one intent
    S->>V: relay it
    Note over V: Threshold met: Privy signs
    V-->>S: signature
    S->>L: execute, once
```

### Backend

<!-- docs-typecheck: prelude
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
import type { CantonPrivyServer, CantonPrivyOrganizationTicket, CantonPrivyOrganizationWalletSpec } from "@fairmint/canton-privy-sdk/server";
declare const server: CantonPrivyServer<{ readonly userId: string }>;
declare const wallet: CantonPrivyOrganizationWalletSpec, partyId: string, userId: string, contractId: string;
declare const acceptCommand: Cip103Command;
declare function saveTicket(ticket: CantonPrivyOrganizationTicket): Promise<void>; -->

```ts
const org = server.organization({
  wallet, // { resourceKey, keyQuorum, policy }: keyQuorum is your current record of the signers
  partyId,
  auth: { userId }, // the caller acting now, from your verified session, never from the request body
});

// Propose: the app builds the command; the SDK checks it is the declared action for this party.
const ticket = await org.propose({
  kind: "transaction",
  action: { type: "mintOffer.accept", contractId },
  submission: { commands: [acceptCommand] },
});
await saveTicket(ticket); // your database: plain JSON, no secret

// Later, after members approved at Privy (or from your webhook route: org.resumeByIntent):
const status = await org.status(ticket);
// { state: "pending", approvals, required, expiresAtMs } | { state: "executed", kind, ... }
// | { state: "rejected" | "expired" | "failed", code }
```

- An organization accepts only the token actions you declare (default: every CNTN action).
- A transaction proposal lives at most 24 hours. A party or signers proposal lives at most 72 hours, Privy's intent cap.
- The approval that meets the threshold executes the transaction. Privy counts approvals, and the SDK checks them
  again against the current signers before it executes.
- Only the call that executes a transaction gets its `updateId`: a later `status` throws `LEDGER_OUTCOME_UNKNOWN`. Store
  every final answer, and wire [a webhook and a sweep](organizations.md#webhooks-and-the-sweep).
- Share one durable `replayStore` across every instance.

### Member's browser

The member must see what they approve. The browser reads the Privy intent from Privy itself, never from your server,
which built the proposal and is the party being checked. It uses the member's own access token, which retrieves only
intents that user created, must approve or has signed. It checks the ticket against that intent, and signs your
server's approval request only if it is that intent's request over the verified hash:

<!-- docs-typecheck: prelude
import type { PrivyAuthorizationRequest } from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
import type { useAuthorizationSignature } from "@privy-io/react-auth";
declare const ticket: CantonPrivyOrganizationTicket, ticketId: string, walletId: string, partyId: string, accessToken: string, appId: string;
declare const approvalRequest: PrivyAuthorizationRequest, user: { readonly id: string };
declare const generateAuthorizationSignature: ReturnType<typeof useAuthorizationSignature>["generateAuthorizationSignature"]; -->

```ts
import {
  readCantonPrivyOrganizationIntent,
  verifyCantonPrivyOrganizationTicket,
  signCantonPrivyOrganizationApproval,
} from "@fairmint/canton-privy-sdk/browser";

const fromPrivy = await readCantonPrivyOrganizationIntent({
  intentId: ticket.intentId,
  appId, // your Privy app ID
  accessToken, // the member's own, from usePrivy().getAccessToken()
});
const check = await verifyCantonPrivyOrganizationTicket({
  ticket,
  intent: fromPrivy.intent,
  walletId,
  partyId,
});
// show check.description to the member; on approve:
const approval = await signCantonPrivyOrganizationApproval({
  request: approvalRequest, // from org.approvalRequest(ticket), via your API: refused unless it is check's intent and hash
  verified: check,
  intentRequest: fromPrivy.intentRequest, // refused unless the server's request has exactly this URL, body and expiry
  appId, // your Privy app ID: refused unless the request names it
  userId: user.id, // usePrivy().user: the signed-in member
  generateAuthorizationSignature, // Privy's useAuthorizationSignature
});
// approval is { userId, signature, timestamp }: relay it, never the member's access token.
await fetch("/api/org/approve", {
  method: "POST",
  body: JSON.stringify({ ticketId, approval }),
});
```

- `verifyCantonPrivyOrganizationTicket` recomputes the transaction's hash from its bytes and refuses a ticket whose
  hash, party, wallet or intent differ from what the member is about to sign. It makes no network call, so it is only
  as good as the `intent` you pass: read it from Privy in the member's browser.
- For your own Daml choices, pass it the same `describers` as your approval queue. They read the commands from the
  hashed transaction, never the ticket's copy ([approving by signature](organizations.md#approving-by-signature)).
- `signCantonPrivyOrganizationApproval` refuses an approval request whose intent ID, method, URL, body, expiry header
  or app ID differ from that intent's request and your app, and one past its deadline.
- The [organization-approvals example](../examples/organization-approvals/browser/) also checks the request's payload
  bytes against its input before signing.

One signer works but is discouraged: if that person loses their Privy login, the organization loses its party. Prefer
a backup signer ([organizations.md](organizations.md), [recovery.md](recovery.md)).

## Production settings

These moved to [Production settings](production.md):

- <a id="one-party-per-user"></a>[One party per user](production.md#one-party-per-user)
- <a id="a-participant-with-many-parties"></a>[A participant with many parties](production.md#a-participant-with-many-parties)
- <a id="parties-on-several-participants"></a>[Parties on several participants](production.md#parties-on-several-participants)
- <a id="deadlines"></a>[Deadlines](production.md#deadlines)
- <a id="rate-limits"></a>[Rate limits](production.md#rate-limits)
- <a id="rotate-the-binding-secret"></a>[Rotate the binding secret](production.md#rotate-the-binding-secret)
- <a id="change-the-hashing-scheme"></a>[Change the hashing scheme](production.md#change-the-hashing-scheme)

## Prepare and execute, step by step

Every wallet kind runs the same two calls against the backend.

**Prepare** (`prepare` on the wire):

1. The server authenticates the caller and asks `policy.writes`, then `policy.account`.
2. `policy.commands` checks the commands (1 to 32, prepared in order as one transaction; an organization's action
   proposal carries exactly one, its raw submission 1 to 32) and disclosed contracts. A refusal never reaches the ledger.
3. The server asks the participant to prepare, with `actAs` the caller's party and `readAs` `[]`.
4. It recomputes the prepared transaction's hash from its bytes and refuses a mismatch. It checks the party, command ID,
   synchronizer and times, and under V4 refuses an external call the `externalCalls` option does not allow.
5. It returns the prepared operation and a binding token: an HMAC over the operation, valid 5 minutes by default.

**Approve and sign** (in the browser, or the server wallet's policy):

1. The approver sees the operation, described from the prepared transaction.
2. Privy signs the hash. The provider verifies the signature against the party's key before sending it.

**Execute** (`execute` on the wire):

1. The server checks the binding token's MAC, its audience, party, key and expiry.
2. It verifies the signature over the hash the token carries.
3. It checks the transaction again (its external calls under the `externalCalls` option in force now included) and
   asks the command policy again with the commands prepare kept, so a rule that changed since prepare decides. Then
   it claims the operation once. A second execute of the same operation is refused as a replay.
4. It asks the participant to execute those exact bytes, deduplicated for the backend's `ttlMs` or the operation's
   lifetime, whichever is longer, plus 5 minutes (see the
   [wire spec's Times table](wire-spec.md#times-expiry-clock-skew-and-deduplication)).
5. It returns the update ID.

Every rule, field and error code is in [wire-spec.md](wire-spec.md). What a signature does and does not authorize is
in [signing-boundary.md](signing-boundary.md).

## Next

- [MainNet checklist](mainnet-checklist.md): what changes when you leave DevNet.
- [Examples](../examples/README.md): runnable versions of each flow.
- [CIP-0103](cip-0103.md): `dapp-sdk`'s wallet picker, and this SDK next to other Canton wallets.
