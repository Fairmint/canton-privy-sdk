# Integration guide

How to add Canton signing to an app that already logs users in with Privy. Build the backend first, then add the
wallet kinds you need:

1. [The app backend](#the-app-backend), and [mounting its route](#mounting-the-route) in your framework.
2. [Browser-approved user wallet](#browser-approved-user-wallet): the user approves each transaction in your page.
3. [Handling outcomes](#handling-outcomes), and what to do
   [when the outcome is unknown](#when-the-outcome-is-unknown). Do this before you move anything of value.
4. [Policy-managed server wallet](#policy-managed-server-wallet): your server's policy approves; no user in the loop.
5. [Organization approvals](#organization-approvals): several people approve through a Privy key quorum.

[Recipes](#recipes) covers party limits, deadlines, secret rotation and more. Options and their defaults are in
[configuration.md](configuration.md). New to Canton or Privy terms: [concepts.md](concepts.md).

## Before you start

- **A Privy app** with `canton` embedded wallets on, your origin allowed, and "Return user data in an identity token"
  on. Server wallets and organizations also need a P-256 authorization key. The
  [checklist](privy-setup.md#checklist) has every setting.
- **A participant** (below).
- **Canton Coin** for flows that move CC: [devnet-funding.md](devnet-funding.md).
- **The packages:** [Install](../README.md#install). `@privy-io/node` and `@privy-io/react-auth` in one `package.json`
  need the override shown there with npm 11.

### What you need from Canton

The server talks to one participant: your own validator's, a hosting provider's, or
[LocalNet](../examples/devnet-reference/README.md#localnet) on your machine. From whoever runs it, get:

- **The Ledger JSON API URL**, for `createLedgerApiFetch`'s `url`.
- **A participant user**, for `userId`. It prepares and executes, so it needs `CanActAs` for every party it acts for.
  Creating a party through the SDK grants it that right for the new party. To find and create parties, it also needs
  `ParticipantAdmin` or identity-provider admin. If an identity-provider admin is refused
  `GET /v2/parties/participant-id`, it needs `ParticipantAdmin`.
- **An access token for that user**, for `token`: usually OIDC client credentials, as below.
- **The network's name**, for `networkId`: `canton:devnet`, `canton:testnet` or `canton:mainnet`. It is a label only.

## How the pieces fit

```text
Browser (Privy login)                App server (/api/canton)                 Participant
---------------------                ------------------------                 -----------
provider.request(prepareExecute) ->  prepare: policy, then Ledger API    ->   /v2/interactive-submission/prepare
                                 <-  prepared operation + binding token
app's dialog shows it; user approves
Privy signRawHash(hash)
signature verified in the browser
                                 ->  execute: token, signature, replay   ->   /v2/interactive-submission/executeAndWait
                                 <-  update ID
```

The browser never holds a Canton client or a server secret. The backend never holds a user's key. A signature
authorizes one prepared operation and nothing else.

## The app backend

Every wallet kind goes through one server on one route. `GET` answers its config and `POST` carries the
`canton-privy-rpc` operations ([wire-spec.md](wire-spec.md)).

<!-- docs-typecheck: prelude
declare function mayWrite(userId: string): Promise<boolean>;
-->

```ts
// server/canton.ts
import { PrivyClient } from "@privy-io/node";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  createLedgerApiFetch,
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

export function ledgerApi() {
  return createLedgerApiFetch({
    url: process.env.LEDGER_API_URL!,
    token: ledgerToken,
  });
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

let cached: { token: string; expiresAt: number } | undefined;

/** The participant user's token, through OIDC client credentials. Kept until a minute before it expires. */
async function ledgerToken(): Promise<string> {
  if (cached && Date.now() < cached.expiresAt - 60_000) return cached.token;
  const response = await fetch(process.env.LEDGER_TOKEN_URL!, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: process.env.LEDGER_CLIENT_ID!,
      client_secret: process.env.LEDGER_CLIENT_SECRET!,
      audience: process.env.LEDGER_AUDIENCE!,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`Token endpoint: ${response.status}.`);
  const answer = (await response.json()) as {
    access_token: string;
    expires_in: number;
  };
  cached = {
    token: answer.access_token,
    expiresAt: Date.now() + answer.expires_in * 1_000,
  };
  return cached.token;
}
```

- `ledgerApi`: any client with the same `request` method works, such as DA's `LedgerProvider`
  ([ledger-clients.md](ledger-clients.md)).
- `audience` is any stable string for this app and environment. Do not change it later: operations in flight are then
  refused.
- `authenticate` answers the caller every policy hook receives: `{ subject, identity }`. `subject` is the Privy user ID
  without its `did:privy:` prefix, so compare it with IDs stored the same way.
- `policy.writes` decides who may write at all. Anything but `true` refuses.
- `policy.account` proves the caller owns the key they claim: it must be a `canton` wallet linked to their verified
  Privy identity. Never take a party ID from a request without this check.
- `policy.commands` decides what may be prepared. `tokenStandardPolicy()` allows the token actions in
  `DEFAULT_TOKEN_ACTIONS` with their argument checks: CIP-56 transfers, the actions of the DA Utility Registry (CNTN)
  and `lock.release`. Add [your own Daml choices](token-standard.md#app-rules) as `tokenStandardPolicy({ rules })`, or
  [another token registry](token-standard.md#other-registries), and [test the
  result](token-standard.md#testing-your-policy).
- **Several instances?** Pass a shared `replayStore` ([replay-stores.md](replay-stores.md)) and a shared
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

**Express** 4 and 5:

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

**Fastify** 5, in its own plugin so that only this route skips Fastify's body parser:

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

**node:http**:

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

### A frontend on another origin

If the page and the route are on different origins, the browser asks first with `OPTIONS`. `handle` answers that with
405 and never sends CORS headers, so your app does. Wrap the route and mount `handleCantonFromPage`, for `OPTIONS` too
(in Next.js, `export const OPTIONS = handleCantonFromPage`; in Fastify, add it to `method`):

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

- In the page, `url` is then the route's full URL, such as `https://api.example.com/api/canton`.
- Your framework's CORS plugin works too, with the same values.
- The allowed headers must include every header your `getHeaders` sends. These are the default ones.
- CORS is not access control: `authenticate` and `policy` still decide every call.
- In development, a dev-server proxy for `/api` avoids it.

## Browser-approved user wallet

The user's key is their Privy `canton` embedded wallet. Your page shows each prepared transaction in your own approval
dialog. Privy signs only after the user approves there.

### With React

Call `useCantonPrivy` once, near the app's root and under Privy's `PrivyProvider`, and share it through a context. Each
call is its own session, and unmounting it disconnects the wallet: a transaction already sent then ends as
[outcome unknown](#when-the-outcome-is-unknown).

```tsx
"use client";
import { createContext, useContext, type ReactNode } from "react";
import {
  useCantonPrivy,
  useConfirmQueue,
  type UseCantonPrivyResult,
} from "@fairmint/canton-privy-sdk/react";

const Canton = createContext<UseCantonPrivyResult | null>(null);

export function CantonProvider({ children }: { children: ReactNode }) {
  const canton = useCantonPrivy({ url: "/api/canton", timeoutMs: 120_000 });
  return (
    <Canton.Provider value={canton}>
      {children}
      <ApprovalDialog />
    </Canton.Provider>
  );
}

export function useCanton(): UseCantonPrivyResult {
  const canton = useContext(Canton);
  if (canton === null) throw new Error("Render this under CantonProvider.");
  return canton;
}

export function ConnectButton() {
  const { snapshot, connect, error } = useCanton();
  if (snapshot.phase === "ready") return <p>Party: {snapshot.partyId}</p>;
  return (
    <>
      <button onClick={() => void connect()}>Connect Canton wallet</button>
      {error && <p role="alert">{error.message}</p>}
    </>
  );
}

function ApprovalDialog() {
  const { current, approve, reject } = useConfirmQueue();
  if (current === null) return null;
  return (
    <dialog open key={current.id}>
      <h2>{current.title}</h2>
      <dl>
        {current.lines.map(([label, value], i) => (
          <div key={i}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <button onClick={() => reject(current.id)}>Reject</button>
      <button onClick={() => approve(current.id)}>Approve</button>
    </dialog>
  );
}
```

`connect()` logs the user in if needed, creates their `canton` wallet if they have none, finds or creates their party,
and resolves `provider`. A returning user's party is recovered without a signature.

To disconnect, call `provider.request({ method: "disconnect" })`. `snapshot.phase` stays `ready`, and `connect()`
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
declare function renderDialog(request: unknown): void; -->

```ts
import {
  connectCantonPrivy,
  createCantonPrivyConfirmQueue,
  userWallet,
} from "@fairmint/canton-privy-sdk/browser";

const queue = createCantonPrivyConfirmQueue();
queue.subscribe(() => renderDialog(queue.getSnapshot())); // buttons call queue.settle(id, approved)

const canton = connectCantonPrivy({
  url: "/api/canton",
  timeoutMs: 120_000,
  getHeaders: async () => ({
    authorization: `Bearer ${(await getAccessToken()) ?? ""}`,
    "privy-id-token": (await getIdentityToken()) ?? "",
  }),
});
const wallet = userWallet({ user, signRawHash, confirm: queue.confirm });
const { partyId } = await canton.onboard(wallet);
const provider = await canton.connect(wallet, { partyId });
```

- `user`, the tokens and `signRawHash` come from Privy: `user`, `getAccessToken` and `getIdentityToken` from
  `@privy-io/react-auth`, and `signRawHash` from `useSignRawHash()` in its `extended-chains` entry.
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

The provider is a CIP-0103 provider. Send it what a dApp sends any CIP-0103 wallet:

<!-- docs-typecheck: prelude
import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";
declare const provider: Cip103Provider, transferCommand: Record<string, unknown>, paymentId: string; -->

```ts
const result = await provider.request({
  method: "prepareExecuteAndWait",
  params: { commandId: paymentId, commands: [transferCommand] },
});
```

`commandId` is your own ID for this action, 1 to 255 characters. Keep the same one if you ever send the action again
([why](#when-the-outcome-is-unknown)). Left out, the SDK makes a random one.

Build `transferCommand` with any builder:

- `@canton-network/wallet-sdk`'s token-standard helpers,
- node-sdk's token wallet, for the CNTN registry actions,
- `buildCntnRegistryCommand` (root entry, browser-safe, no I/O), for the same actions, over the registry's choice
  context ([token-standard.md](token-standard.md#fetching-a-registrys-choice-context)), or
- canton-protocol's builder from `@fairmint/canton-protocol/token-standard`, which works without this SDK.

One transaction carries 1 to 32 commands. The SDK sets `actAs` to the user's party and `readAs` to `[]`. The browser
cannot change either.

## Handling outcomes

Every error carries an `outcome` ([errors.md](errors.md)):

- `not-submitted`: this call submitted nothing. Preparing again is safe, unless an earlier send of the same payment is
  still `unknown`.
- `rejected`: the ledger refused this submission, and it did not execute. The same exception applies: an earlier send
  that did execute may be the cause, having spent the contracts.
- `unknown`: the ledger may have executed it. Never send it again before you looked it up.

<!-- docs-typecheck: prelude
import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";
declare const provider: Cip103Provider, transferCommand: Record<string, unknown>, paymentId: string;
declare function showDone(): void;
declare function showPending(paymentId: string): void; -->

```ts
import {
  CantonProviderError,
  isCantonPrivyUserRejection,
} from "@fairmint/canton-privy-sdk";

try {
  await provider.request({
    method: "prepareExecuteAndWait",
    params: { commandId: paymentId, commands: [transferCommand] },
  });
  showDone();
} catch (error) {
  if (isCantonPrivyUserRejection(error)) {
    // The user said no. Not a failure.
  } else if (
    error instanceof CantonProviderError &&
    error.outcome !== "unknown"
  ) {
    throw error; // This send did not execute: show it, and let the user try again.
  } else {
    showPending(paymentId); // Your server finds out (below). Offer no "try again" yet.
  }
}
```

### When the outcome is unknown

An execute whose answer was lost, or that the participant could not settle in time, ends as -32002: the transaction may
have executed. The same is true when the page closes after the user approved. Sending the payment again then can pay
twice, and nothing in the SDK stops it: preparing the same `commandId` again makes a new operation, and the ledger
refuses a repeated `commandId` for a short time only (10 minutes with the default `ttlMs`).

So keep one row per payment, saved before anyone can sign, and let the ledger close it. Give each payment its own
`commandId`, and never a second one. Store it with your order, together with the contracts the payment spends (a
transfer's `inputHoldingCids`): you need both to send it again and to settle it by hand. The row then says what you may
do:

| The payment's row | Means                              | What to do                                                                                                             |
| ----------------- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Has an `updateId` | It executed.                       | Check what the transaction did (below), then deliver.                                                                  |
| Open              | Unknown.                           | Send nothing, look again. Alert when it stays open minutes past `expiresAt`. Never delete it because the lookup fails. |
| None              | Nothing sent under it can execute. | It may be sent, or sent again: the same `commandId` and the same input contracts.                                      |

**The code** is [`examples/outcome-lookup`](../examples/outcome-lookup/): copy `attempts.ts` and `postgres.ts`, and create
the table. Then connect them:

<!-- docs-typecheck: prelude
import type { CantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import type { CantonLedgerApi, CantonPrivyOrganization, CantonPrivyOrganizationTicket, PrivyServerWalletPolicy } from "@fairmint/canton-privy-sdk/server";
import { recordAttempt, recordPrepared, settleAttempt } from "../../examples/outcome-lookup/attempts.js";
import { postgresAttempts, type PostgresQueryable } from "../../examples/outcome-lookup/postgres.js";
declare const pool: PostgresQueryable, org: CantonPrivyOrganization;
declare const proposal: Extract<Parameters<CantonPrivyOrganization["propose"]>[0], { kind: "transaction" }>;
declare function handleCanton(request: Request): Promise<Response>;
declare function ledgerApi(): CantonLedgerApi;
declare function isTreasuryPayout(intent: CantonPrivySigningIntent): boolean;
declare function saveTicket(ticket: CantonPrivyOrganizationTicket): Promise<void>;
-->

```ts
const attempts = postgresAttempts(pool);

// User wallets: mount this instead of handleCanton. Without a saved row, the page gets nothing to sign.
export async function handleCantonRecorded(request: Request) {
  return recordPrepared(await handleCanton(request), ledgerApi(), attempts);
}

// Server wallets: in the wallet's policy. A throw refuses the signature.
export const authorize: PrivyServerWalletPolicy["authorize"] = async (
  intent,
) => {
  if (intent.kind !== "party" && !isTreasuryPayout(intent)) {
    return { allow: false, reason: "Not a treasury payout." };
  }
  if (intent.kind === "transaction") {
    await recordAttempt(ledgerApi(), attempts, intent.prepared);
  }
  return { allow: true, decisionId: crypto.randomUUID() };
};

// Organizations: before you save the ticket or show it to a member.
const ticket = await org.propose(proposal);
if (ticket.kind === "transaction") {
  await recordAttempt(ledgerApi(), attempts, ticket.prepared);
}
await saveTicket(ticket);

// A job, every minute, and when the page asks. One lookup that fails never stops the others: its row stays open.
export async function settleOpenAttempts() {
  for (const attempt of await attempts.open()) {
    await settleAttempt(ledgerApi(), attempts, attempt).catch(console.error);
  }
}
```

How it decides:

- **It executed** when the party's transactions since the row was saved include its `commandId`.
- **It never will** when it is not among them and the participant has processed its synchronizer past `expiresAt`. The
  participant says so in an `OffsetCheckpoint`. Your server's clock does not count: the participant may be behind.
- **Anything else is unknown**, and the row stays open. On a participant without traffic it can stay open for hours: any
  transaction it processes after `expiresAt` lets the job close it.
- **When the user asks to sign again**, the row is looked up first. A user who declined may sign again at once: should
  both be sent, the ledger refuses the second as a duplicate. After `expiresAt`, only a final answer allows a new
  signature. Under hashing scheme V2 (not the default), and for a standalone signer, only a final answer ever does: the
  first could execute when the ledger no longer sees a duplicate. The ledger looks for duplicates of one participant
  user, so every server that sends a payment must have the same `userId`.

These rules follow Canton's documentation and source. An opt-in CI job runs them against a LocalNet participant (step 7
of [`localnet-smoke.ts`](../examples/devnet-reference/scripts/localnet-smoke.ts)), not on DevNet or MainNet. Before you
rely on them, check on your participant that the row of a declined payment goes away soon after its `expiresAt`.

What it cannot do for you:

- **`executed` proves that a transaction ran, not that you were paid.** The page chooses the `commandId` and the commands.
  Check the amount and the receiver in the ledger's own data: the transaction by its `updateId`, or what your own party
  received.
- **A new `commandId` is a new payment.** The ledger cannot tell that it repeats the first. Every `org.propose` makes a
  new one: propose the same action again only when the first ticket's row is gone, or `org.status` answered `rejected`,
  `expired` or `failed`. Reusing the input contracts (a transfer's `inputHoldingCids`) is a second guard: the first
  transaction spent them if it executed.
- **Read from the participant that executed.** Offsets are its own. Before you replace it or restore it from a backup,
  settle every open row. After a crash there is no "before": stop the job, refuse every payment, and settle the open rows
  by hand. A restored participant may have forgotten the first payment, so neither the lookup nor the ledger's refusal of
  duplicates protects you.
- **To settle a row by hand**, as you also must when the participant pruned past its start, find out whether the payment
  executed. Ask the receiver, or look on a participant that has the history for the transaction that spent the payment's
  input contracts. If it executed, set the row's `update_id`. Delete the row only when another payment spent them, or
  when they are still active on a participant that has processed a transaction later than `expiresAt`. If the payment
  spends no contract, look for what it would have created, on a participant that hosts the receiver, has the history
  since the row was saved, and has processed a transaction later than `expiresAt`. Delete the row only when it is not
  there.
- **To cancel a payment**, first make your server refuse its `commandId`, then wait until its row is gone. A page left
  open can still send it.
- **`DUPLICATE_COMMAND`** as `cantonErrorId` means an earlier one was accepted, and `SUBMISSION_ALREADY_IN_FLIGHT` that one
  is on its way: the job finds it.

Creating a party is safe to repeat: the same key and hint give the same party, so call `connect` or `onboard` again.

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
declare const payoutId: string, payout: Cip103Command;
declare function isTreasuryPayout(intent: CantonPrivySigningIntent): boolean; -->

```ts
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
([when the outcome is unknown](#when-the-outcome-is-unknown)).

- `resourceKey` is your stable name for the wallet. The SDK derives the Privy wallet's external ID from it, so the
  same key always finds the same wallet. You never derive the ID yourself.
- The wallet's `policy` is asked with the same signing intent a user's dialog would show, before every signature, after
  the server's own `policy.commands`. It is deny by default.
- The provider calls the server in process, so it passes the same prepare, verify and execute checks as a browser. Only
  `policy.writes` is not asked ([who is asked, in order](privy-setup.md#server-wallets)).
- Your authorization key owns the Privy wallet. `privyPolicyIds` are exactly the Privy policies the wallet carries
  ([`createPrivyCantonPolicy`](privy-setup.md#policies)), a second guard Privy enforces on `canton` raw signing.
- Before every signature the SDK checks that the wallet is [exactly the one described](privy-setup.md#server-wallets).
  Without `create`, a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`, never replaced.
- `treasury.signer()` is the same wallet as a standalone `CantonExternalSigner` for DA's wallet SDK or node-sdk, behind
  the server's policy too ([example](../examples/wallet-sdk-server-wallet/)).
- A user's own wallet that the user delegated to your server is `server.serverWallet({ kind: "delegated", ... })`
  ([privy-setup.md](privy-setup.md#delegated-wallets)).

## Organization approvals

An organization wallet is a server wallet owned by a Privy key quorum: m of n people (and optionally your app's key)
must approve each signature. The backend proposes, and each member's browser checks the proposal, then approves it.
Proposals, signers and lifecycle are in [organizations.md](organizations.md).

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
intents that user created, must approve or has signed. It checks the ticket against that intent, and signs your server's approval request only if it is that
intent's request over the verified hash:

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

## Recipes

### One party per user

A key can have many parties, and each costs traffic. `policy.party.allow` defaults to allowing every caller who passes
`writes`, so set a limit. Keep one row per user, unique on the user ID, and reserve it before the ledger call:

<!-- docs-typecheck: prelude
import type { PrivyVerifiedCaller } from "@fairmint/canton-privy-sdk/privy-node";
declare const parties: {
  find(userId: string): Promise<string | undefined>;
  claim(userId: string, partyId: string): Promise<string>;
};
-->

```ts
import {
  CantonPrivyPartyRefusedError,
  type CantonPrivyPolicy,
} from "@fairmint/canton-privy-sdk/server";

// policy: { writes, account, commands, party }
const party: CantonPrivyPolicy<PrivyVerifiedCaller>["party"] = {
  // Early: refuses before the user is asked to sign.
  allow: async ({ caller, account }) => {
    const stored = await parties.find(caller.subject);
    return stored === undefined || stored === account.partyId;
  },
  // Binding: claim inserts the row unless the user has one, and returns the row's party.
  allocate: async ({ caller, partyId, allocate }) => {
    if ((await parties.claim(caller.subject, partyId)) !== partyId) {
      throw new CantonPrivyPartyRefusedError("You already have a party.", {
        reason: "already-has-party",
      });
    }
    await allocate();
  },
  // Also records a party the user created before you kept this table.
  onAllocated: async ({ caller, partyId }) => {
    await parties.claim(caller.subject, partyId);
  },
};
```

- `allow` alone is not a limit: two requests at once both pass it. The unique row is.
- Keep the row when `allocate()` fails: the party may exist, and a retry gives the same party ID.
- For a limit of n, claim one of n numbered rows per user.
- To limit who may create a party at all, check your own rule in `allow` too, such as a KYC state.
- Give the stored party to the page as `partyPolicy.storedPartyId` ([returning users](#returning-users)).

### A participant with many parties

`onboard` and `connect` look for the user's party in the participant's whole party list, because the participant cannot
search by key. The defaults read 10,000 parties in at most 10 seconds. Past either bound the list is incomplete, and
both may refuse with `STATE_CONFLICT`, unless you pass a `partyHint`, rather than create a second party.

- Raise the bounds with [`partyListing`](configuration.md#partylisting). The user waits for the listing.
- Or store each user's party and pass it (`partyPolicy.storedPartyId`, or `onboard({ partyHint })`): the SDK then looks
  up that party alone.

### Parties on several participants

By default a party is hosted on your server's participant alone. `partyHosting` creates it on several, so that other
operators also see, or must also confirm, the party's transactions.

This option has not been tested on a live network with several hosts. Run the whole path on DevNet before you rely on it.

<!-- docs-typecheck: prelude
declare const OWN_PARTICIPANT: string;
declare const SECOND_PARTICIPANT: string;
declare const THIRD_PARTICIPANT: string;
-->

```ts
import type { CantonPartyHosting } from "@fairmint/canton-privy-sdk";

// createCantonPrivyServer({ ..., partyHosting })
const partyHosting: CantonPartyHosting = {
  // The complete list, your own participant included. Each is a full UID: name::1220…
  participants: [
    { participantUid: OWN_PARTICIPANT, permission: "CONFIRMATION" },
    { participantUid: SECOND_PARTICIPANT, permission: "CONFIRMATION" },
    { participantUid: THIRD_PARTICIPANT, permission: "OBSERVATION" },
  ],
  confirmationThreshold: 2,
};
```

- `confirmationThreshold` has no default. At 1, any one confirming host can confirm for the party alone. At the number of
  confirming hosts, every one of them must be up for the party to transact.
- The user sees every host and the threshold before signing. The backend refuses a topology that differs from the option
  in any host, permission or threshold.
- One topology transaction fits about 30 hosts with names of a usual length, and about 10 with the longest ones.

**The other hosts accept the party themselves.** Signing is the user's part. Each other operator then accepts the same
party on their own participant. This SDK never contacts another participant, and does not tell the operators. Your
server gets what they need here:

```ts
import type { PrivyVerifiedCaller } from "@fairmint/canton-privy-sdk/privy-node";
import {
  CantonPrivyPartyOutcomeUnknownError,
  type CantonPrivyPolicy,
  type CantonPrivySignedPartyTopology,
} from "@fairmint/canton-privy-sdk/server";

declare function tellOperators(
  partyId: string,
  topology: CantonPrivySignedPartyTopology,
): Promise<void>; // yours

// policy: { writes, account, commands, party }
const party: CantonPrivyPolicy<PrivyVerifiedCaller>["party"] = {
  allocate: async ({ partyId, allocate }) => {
    try {
      const allocation = await allocate();
      if (allocation.outcome === "pending") {
        await tellOperators(partyId, allocation.signedTopology);
      }
    } catch (error) {
      // Your participant may have accepted it. An organization's hook does not run again for this proposal.
      if (error instanceof CantonPrivyPartyOutcomeUnknownError) {
        await tellOperators(partyId, error.signedTopology);
      }
      throw error;
    }
  },
};
```

Each operator submits the same signed topology to their own participant, with their own credentials:
`POST /v2/parties/external/allocate` (`allocateExternalParty` in `@fairmint/canton-node-sdk`), with

- `synchronizer`: `synchronizerId`
- `onboardingTransactions`: one `{ transaction }` for each of `topologyTransactions`
- `multiHashSignatures`: one `{ format: "SIGNATURE_FORMAT_RAW", signature: signatureBase64, signedBy:
publicKeyFingerprint, signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519" }`

It holds no secret and names every host, so an operator can check the party, hosts and threshold before submitting it.
An operator who has only the party ID can instead authorize the pending proposal from the Canton console.

**Until they have, connecting fails with a pending error.** Its `code` is `LEDGER_OUTCOME_UNKNOWN` (`rpcCode` -32002), and
its `safeContext.partyPending` is `true`:

> The party is signed and waiting for its other hosts to accept. Connect again once they have.

Nothing was lost. `policy.party.onAllocated` does not run yet, so do not treat the user as connected. A row you
reserved in `policy.party.allocate` stays. Connect again with the same `partyHint`: the part before `::` in the error's `safeContext.partyId`. Once the last host has
accepted, that finds the party, `onAllocated` runs with outcome `recovered`, and nothing is signed again. A user who
connects earlier is asked to sign the same party again, which is harmless
(`demo/scripts/localnet-party-hosting.ts` runs all of this on two LocalNet participants). Without the hint, and without the party in `partyPolicy.storedPartyId`, connecting creates a second
party under the default name.

- **Transactions go through one participant.** Your server's participant prepares and executes all of them, also when it
  only observes the party. The other hosts confirm or observe. They are not a fallback when yours is down.
- **Do not change `partyHosting` while a party is pending.** Its operation is refused, an organization's open proposal
  can end as `failed` (propose it again), and connecting again would create
  the same party with other hosts. Changing the option never changes a party that exists.
- **Update every page before you set the option.** A page built with an earlier version refuses the party, because it does
  not know the `hosting` field.
- **Your own `CantonPartyPort`** receives `hosting` in `generateTopology` and `allocate`. Answer `pending` from
  `allocate` until the party exists on your participant.
- **Organizations** pin the same list in the member's browser: pass `partyHosting` to
  `verifyCantonPrivyOrganizationTicket` instead of `participantUid`. The call that submits the party gets the
  pending error: the approval that meets the threshold, `status()` or `resumeByIntent()`. Until the other hosts accept, `status()` throws `-32002` without `partyPending`, and
  `resumeByIntent()` answers `claimed`. After that it returns
  the party as `recovered`.

### Deadlines

Set these yourself. Only the user's approval has a default:

- **Page to server:** `timeoutMs` on `useCantonPrivy` or `connectCantonPrivy`.
- **Server to participant:** [a `fetch` with a deadline](ledger-clients.md#deadlines).
- **The user's approval:** `ttlMs` on the server, 5 minutes by default. To raise it, set `maxPreparedTtlMs` in the page
  to at least the same (`useCantonPrivy`, `createCantonPrivySession`, or `onboard` and `connect`). Otherwise the page
  refuses every operation before it asks the user.

A deadline that ends an execute already sent leaves the outcome [unknown](#when-the-outcome-is-unknown), so keep it well
above your participant's usual time.

### Rate limits

By default each caller has 120 reads and 10 transactions a minute. `writesPerMinute` is two budgets of that size, one
for preparing and one for submitting, so preparing never uses up what is left for submitting. Past a budget the server
answers 429 with `Retry-After`; the error has `retryAfterMs`.

- The default limiter counts in one process. For several instances, pass a shared `limits.limiter`: an object with
  `consume({ key, kind, limit, windowMs })` that answers whether the call is allowed.
- `GET` is not limited, and `authenticate` runs before the limit. Put an IP or edge limit in front.

### Rotate the binding secret

Rotate without refusing operations in flight:

1. On every instance, add the new secret to `previousSecrets`.
2. On every instance, make the new one `secret` and move the old one to `previousSecrets`.
3. Once the longest operation lifetime has passed, remove the old one. That is `ttlMs`, or with organizations up to 24
   hours for a transaction and 72 hours for a party.

Finish each step everywhere before the next. A **leaked** secret can forge operations: never list it, replace it at
once.

After a secret is gone, an operation prepared under it is refused as not submitted, even one that already ran. So look
the outcome up before you prepare it again.

### Change the hashing scheme

The server refuses to execute an operation prepared under another `hashingSchemeVersion`. The error's message says so
when the replay store can show it never ran ([`shared: true`](replay-stores.md#when-to-set-shared-true)); otherwise the
outcome is `unknown`.
Handle it by its `outcome`, as any other. Before you change it:

- Check that the synchronizer's protocol version supports the new scheme
  ([supported-versions.md](supported-versions.md#protocol-version)).
- Finish or reject open organization proposals: they can no longer execute.
- Change every instance at once. While two run different schemes, some executes are refused.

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

## Choosing this SDK or a CIP-0103 wallet

Use this SDK when your users already log in with Privy and their key should be a Privy key. Use a CIP-0103 wallet
when users bring their own wallet. Because this SDK's provider speaks CIP-0103, the same dApp code works with both.
Do not mix two signing surfaces on one action. See [cip-0103.md](cip-0103.md).

## Next

- [MainNet checklist](mainnet-checklist.md): what changes when you leave DevNet.
- [Examples](../examples/): runnable versions of each flow.
- [Supported versions](supported-versions.md).
