# Integration guide

This guide adds Canton signing to an app that already logs users in with Privy. It covers three wallets and the
backend they share:

1. [The app backend](#the-app-backend): one route that prepares and executes on your participant.
2. [Browser-approved user wallet](#browser-approved-user-wallet): the user approves each transaction in your page.
3. [Policy-managed server wallet](#policy-managed-server-wallet): your server's policy approves; no user in the loop.
4. [Organization approvals](#organization-approvals): several people approve through a Privy key quorum.

Then [prepare and execute](#prepare-and-execute-step-by-step) explains what happens on each call, and
[handling outcomes](#handling-outcomes) what to do when one fails.

The code below uses `@privy-io/node` on the server and `@privy-io/react-auth` in the browser. You bring your own
Ledger API client, or use the built-in fetch transport.

## Before you start

- **A Privy app** with `canton` embedded wallets turned on and your origin allowed. Server wallets and organizations
  also need a P-256 authorization key registered with Privy. [privy-setup.md](privy-setup.md) lists every setting.
- **A participant** on DevNet (or LocalNet) with a participant user that may act for the parties it hosts, and its
  Ledger JSON API URL and a token for it.
- **Canton Coin** for the flows that move CC. [devnet-funding.md](devnet-funding.md) shows how to get it on DevNet.
- **Node 22.12 or newer** for the server. The package is ESM only.

```bash
npm install @fairmint/canton-privy-sdk @privy-io/node @privy-io/react-auth react
```

## How the pieces fit

```text
Browser (Privy login)                App server (/api/canton)                 Participant
---------------------                ------------------------                 -----------
provider.request(prepareExecute) ->  prepare: policy, then Ledger API    ->   /v2/interactive-submission/prepare
                                 <-  prepared operation + binding token
app's dialog shows it; user approves
Privy signRawHash(hash)
signature verified in the browser
                                 ->  execute: token, signature, replay   ->   /v2/interactive-submission/execute
                                 <-  update ID
```

The browser never holds a Canton client or a server secret. The backend never holds a user's key. A signature
authorizes one prepared operation and nothing else.

## The app backend

Every wallet kind goes through one server, created once and mounted on one route. It serves `GET` (its config) and
`POST` (the `canton-privy-rpc` operations in [wire-spec.md](wire-spec.md)).

<!-- docs-typecheck: prelude
import type { AccessTokenProvider } from "@canton-network/core-wallet-auth";
declare const accessTokenProvider: AccessTokenProvider;
declare function isAllowedToTrade(subject: string): boolean;
-->

```ts
// server/canton.ts
import { PrivyClient } from "@privy-io/node";
import { LedgerProvider } from "@canton-network/wallet-sdk";
import {
  createCantonPrivyServer,
  tokenStandardPolicy,
  assertPrivyIdentityLinkedCantonKey,
} from "@fairmint/canton-privy-sdk/server";
import {
  verifyPrivyRequest,
  type PrivyVerifiedCaller,
} from "@fairmint/canton-privy-sdk/privy-node";

const privy = new PrivyClient({
  appId: process.env.PRIVY_APP_ID!,
  appSecret: process.env.PRIVY_APP_SECRET!,
});

export const server = await createCantonPrivyServer<PrivyVerifiedCaller>({
  ledgerApi: new LedgerProvider({
    baseUrl: process.env.LEDGER_API_URL!,
    accessTokenProvider,
  }),
  userId: process.env.PARTICIPANT_USER_ID!,
  secret: process.env.CANTON_PRIVY_SECRET!, // 32+ random bytes, the same on every instance
  audience: "https://app.example.com",
  networkId: "canton:devnet",
  // The caller every policy hook receives: { subject (the Privy user ID, the rate-limit key), identity }.
  authenticate: verifyPrivyRequest({ client: privy }),
  policy: {
    writes: (caller) => isAllowedToTrade(caller.subject),
    account: async (caller, claimed) => {
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      return { partyId: claimed.partyId, publicKeyDer: claimed.publicKeyDer };
    },
    commands: tokenStandardPolicy(),
  },
});

// Any framework that gives you a Fetch API Request:
export const POST = (request: Request) => server.handle(request);
export const GET = (request: Request) => server.handle(request);
```

What each option does:

- `ledgerApi` is how the server reaches the participant. Here it is DA's `LedgerProvider` from
  `@canton-network/wallet-sdk`. `createLedgerApiFetch({ url, token })` from `/server` is the zero-dependency
  alternative, and canton-node-sdk fits through a small adapter (`examples/devnet-reference/node-sdk-transport.ts`).
  Switching clients changes only this line. See [ledger-clients.md](ledger-clients.md).
- `userId` is the participant user that prepares and executes: it needs `actAs` for the parties the app hosts, and
  each party the server allocates grants it `CanActAs`.
- `authenticate` turns the request into a caller, or `null` (401). `verifyPrivyRequest` (`/privy-node`) verifies
  Privy's access token (`Authorization: Bearer`) and identity token (`privy-id-token`), as `useCantonPrivy` sends
  them, and requires both to name one user. The caller is `{ subject, identity }`: the identity carries the user's
  linked `canton` wallets (listed from Privy when the token lists none). Tokens are never logged or put in an error.
- `policy.writes` decides who may write at all. It is deny by default: anything but `true` refuses.
- `policy.account` proves the caller owns the key they claim: the key must be a `canton` wallet linked to their
  verified Privy identity. Add your own check that the party is theirs.
- `policy.commands` decides what may be prepared. `tokenStandardPolicy()` allows the token-standard and CNTN registry
  actions with their argument checks. Add your own Daml choices with `allowChoices` ([token-standard.md](token-standard.md)).
  It is also the default when `policy.commands` is omitted: the actions in `DEFAULT_TOKEN_ACTIONS` (the CNTN actions
  and `lock.release`). Any other command needs an explicit rule. Name its template by package name,
  `#package-name:Module:Entity`, never by package id: a package id changes with every version of the package. Rules
  take the package-name form only; where the SDK accepts a package id (a disclosed contract a registry names that
  way), it must be a real one, 64 lowercase hex characters, and is matched on `Module:Entity` alone
  ([token-standard.md](token-standard.md#actions)).
- `privy` (Privy's server-wallet API) is needed only for server wallets and organizations; see below.

For more than one server instance, also pass a shared `replayStore` ([replay-stores.md](replay-stores.md)).

Under `hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4"` a transaction may make external calls, which the approval
shows ([supported-versions.md](supported-versions.md#v4-and-external-calls)). `policy.commands` runs before the
participant prepares, so it cannot see them; `externalCalls` limits them after: `"refuse"`, or
`{ allowExtensions: ["my-extension"] }` to allow only those extensions. Omitted, every call is allowed and shown.

## Browser-approved user wallet

The user's key is their Privy `canton` embedded wallet. Your page shows each prepared transaction in your own approval
dialog. Privy signs only after the user approves there.

### With React

```tsx
import {
  useCantonPrivy,
  useConfirmQueue,
} from "@fairmint/canton-privy-sdk/react";

function CantonWallet() {
  const { snapshot, connect, provider, error } = useCantonPrivy({
    url: "/api/canton",
  });
  const approval = useConfirmQueue();
  const request = approval.current;

  return (
    <>
      <button onClick={connect}>Connect Canton wallet</button>
      {snapshot.phase === "ready" && <p>Party: {snapshot.partyId}</p>}
      {error && <p role="alert">{error.message}</p>}
      {request && (
        <dialog open key={request.id}>
          <h2>{request.title}</h2>
          <dl>
            {request.lines.map(([label, value], i) => (
              <div key={i}>
                <dt>{label}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
          <button onClick={() => approval.reject(request.id)}>Reject</button>
          <button onClick={() => approval.approve(request.id)}>Approve</button>
        </dialog>
      )}
    </>
  );
}
```

Render it under Privy's `PrivyProvider`. `connect()` logs the user in if needed, creates their `canton` wallet if they
have none, finds or creates their party, and resolves `provider`. A returning user's party is recovered without a
signature. `connect` never rejects: a failure lands in `error`. Its waits are bounded: closing Privy's login modal ends
it at once with `PRIVY_IDENTITY_REQUIRED` (the hook listens to `useLogin`'s `onError`); an app's own `login` promise
that never settles ends after 5 minutes, or 10 seconds after it settles without a session; after a logout or user switch, while Privy still lists only the previous user's wallet, it creates the
new user's wallet when it can, else waits up to 30 seconds for the list before `NO_CANTON_WALLET`.

The dialog is the only consent. Show every line in full; never shorten an amount or a party ID. Key it by `request.id`
and answer with that id (`approve(request.id)`): an id that is no longer the open request's does nothing, so a click
aimed at a request that closed never answers the one that replaced it. The text comes from the
SDK's describer, `describeCantonPrivySigningIntent`, called without app describers: a token action is shown in the
SDK's words and your own choices as raw JSON. To show any command in your own words (your choices, or a token action:
an app describer takes precedence over the SDK's description), pass your own `confirm` that renders `describeCantonPrivySigningIntent(intent, { describers })`
([token-standard.md](token-standard.md#describing-app-choices)). A transaction of 2 to 8 commands shows one section per
command, in order (`Command i of n`); more than 8 is refused, never submitted. A Canton Coin transfer's whole prompt,
and what it does not show, is in [signing-boundary.md](signing-boundary.md#what-the-user-sees).

The hook covers the user's own wallet only. Granting your server a signer (`grantCantonPrivyServerSigner`, with Privy's
`useSigners().addSigners`) and a member's organization approval (`signCantonPrivyOrganizationApproval`, with Privy's
`useAuthorizationSignature`) are plain functions from `/browser`: call them from your component with Privy's hooks
([Policy-managed server wallet](#policy-managed-server-wallet), [Member's browser](#members-browser)). The hook does not wrap them because they
need Privy hooks the user wallet does not, and its result is the same for React and Expo.

### Without React

<!-- docs-typecheck: prelude
import type { CantonPrivyAppConfirm as Confirm, CantonPrivyUserWalletOptions as Options } from "@fairmint/canton-privy-sdk/browser";
declare const user: Options["user"], signRawHash: Options["signRawHash"], confirm: Confirm;
declare function getHeaders(): Promise<Record<string, string>>; -->

```ts
import {
  connectCantonPrivy,
  userWallet,
} from "@fairmint/canton-privy-sdk/browser";

const canton = connectCantonPrivy({ url: "/api/canton", getHeaders });
const wallet = userWallet({ user, signRawHash, confirm });
const { partyId } = await canton.onboard(wallet);
const provider = await canton.connect(wallet, { partyId });
```

- `getHeaders` returns Privy's access token and identity token as the headers `verifyPrivyRequest` reads.
- `connectCantonPrivy` reads the route's `GET` once: protocol version, audience, network and whether it creates
  parties. You never pass them by hand.
- `user` is `usePrivy().user`; `signRawHash` is `useSignRawHash().signRawHash` from Privy's `extended-chains` entry.
- `confirm(intent, { signal })` is your dialog. It resolves `true` to approve. `createCantonPrivyConfirmQueue()` gives a
  framework-free queue to drive it.
- `userWallet` throws `NO_CANTON_WALLET` when the user has no `canton` wallet. Create one with Privy's
  `useCreateWallet()` and `{ chainType: "canton" }` first.
- `onboard` recovers the user's existing party, or creates one (one approval, one topology signature).

For React Native, use `/expo`: the same hooks over `@privy-io/expo`. Call `installCantonPrivyExpoCrypto()` once at
startup, and pass `storage: AsyncStorage` to remember the party.

The minimum React Native setup, once, at the top of the app's entry file, before anything signs or verifies:

1. `TextEncoder` and `TextDecoder`. Hermes has them since React Native 0.74. On an older engine, load a polyfill such
   as `fast-text-encoding` first.
2. `crypto.getRandomValues`. Import `react-native-get-random-values` first. Privy's Expo SDK needs it too.
3. Call `installCantonPrivyExpoCrypto()` from `@fairmint/canton-privy-sdk/expo`. It adds SHA-256
   `crypto.subtle.digest` when it is missing (prepared-transaction hashing needs it), and never replaces an existing
   one. Ed25519 verification needs no polyfill: canton-protocol falls back to `@noble/curves`.

### Using the provider

The provider is a CIP-0103 provider. Send it what a dApp sends any CIP-0103 wallet:

<!-- docs-typecheck: prelude
import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";
declare const provider: Cip103Provider, transferCommand: Record<string, unknown>; -->

```ts
const result = await provider.request({
  method: "prepareExecuteAndWait",
  params: { commands: [transferCommand] },
});
```

Build `transferCommand` with any builder: `@canton-network/wallet-sdk`'s token-standard helpers, or
node-sdk's token wallet for the CNTN registry actions, or `buildCntnRegistryCommand` (root entry, browser-safe, no I/O)
over the registry's choice context (see [token-standard.md](token-standard.md#fetching-a-registrys-choice-context);
canton-protocol's builder from `@fairmint/canton-protocol/token-standard`, which also works without this SDK). The SDK sets `actAs` to the user's party and `readAs` to
`[]`; the browser cannot change either.

## Policy-managed server wallet

A server wallet is a Privy `canton` wallet held for your server. Your policy approves each signature; no user sees a
prompt. Use it for unattended flows: an issuer's treasury, scheduled payouts, a bot.

<!-- docs-typecheck: prelude
import type { CantonPrivyServer } from "@fairmint/canton-privy-sdk/server";
import type { CantonPrivySigningIntent, Cip103Command } from "@fairmint/canton-privy-sdk";
declare const server: CantonPrivyServer<{ readonly subject: string; readonly publicKeyDer?: string }>;
declare const payout: Cip103Command;
declare function isTreasuryPayout(intent: CantonPrivySigningIntent): boolean; -->

```ts
const treasury = server.serverWallet({
  resourceKey: "treasury",
  policy: {
    id: "treasury-v1",
    privyPolicyIds: [process.env.PRIVY_TREASURY_POLICY_ID!],
    authorize: async (intent) =>
      isTreasuryPayout(intent)
        ? { allow: true, decisionId: crypto.randomUUID() }
        : { allow: false, reason: "Not a treasury payout." },
  },
  // What your server policy sees for this wallet: the app's own caller, never request input.
  auth: (account) => ({
    subject: "treasury-job",
    publicKeyDer: account.publicKeyDer,
  }),
});

// Once, and safe to repeat: create: true only for a new wallet's lifecycle.
const { partyId } = await treasury.onboard({
  partyHint: "treasury",
  create: true,
});
const provider = await treasury.provider({ partyId });
await provider.request({
  method: "prepareExecuteAndWait",
  params: { commands: [payout] },
});
```

- `resourceKey` is your stable name for the wallet. The SDK derives the Privy wallet's external ID from it, so the
  same key always finds the same wallet. You never derive it yourself.
- The wallet's `policy` is asked with the same signing intent a user's dialog would show, before every signature. It
  runs after the server's own `policy.commands`. Deny by default.
- The provider calls the server in process, so it passes the same prepare, verify and execute checks as a browser.
- The Privy wallet is owned by your authorization key (the server's `privy` option:
  `privyServerWallets(client, { authorizationKey })` from `/privy-node`). `privyPolicyIds` are exactly the Privy
  policies the wallet carries (`createPrivyCantonPolicy`), a second guard Privy enforces on canton raw signing
  ([privy-setup.md](privy-setup.md)).
- The wallet is checked exactly before every signature: its address is its key's fingerprint, the app's key alone owns
  it, its policies and additional signers are the spec's. Without `create`, a missing wallet is
  `MANAGED_WALLET_REQUIRES_RECOVERY`, never replaced.
- `treasury.signer()` is the same wallet as a standalone `CantonExternalSigner` for DA's wallet SDK or node-sdk, behind
  the server's policy too ([example](../examples/wallet-sdk-server-wallet/)). A user's own wallet the user delegated to
  your server (`grantCantonPrivyServerSigner` in the browser) is `server.serverWallet({ kind: "delegated", userId,
address, signer, policy, auth })` ([privy-setup.md](privy-setup.md#delegated-wallets)).

## Organization approvals

An organization wallet is a server wallet owned by a Privy key quorum: m of n people (and optionally your app's key)
must approve each signature. The backend proposes; each member's browser checks the proposal, then approves it.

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
- The approval that meets the threshold executes the transaction. Privy counts approvals; the SDK checks them again
  against the current signers before it executes.
- Use one durable `replayStore` shared by every instance.

### Member's browser

The member must see what they approve. The browser reads the Privy intent from Privy itself, with the member's own
access token (`GET https://api.privy.io/v1/intents/<id>`; a user's token retrieves only intents that user created, must approve, or
has signed; read live from a browser page, CORS included, on 10 December 2026), never from
your server, which built the proposal and is the party being checked. It checks the ticket against
that intent, and signs your server's approval request only if it is that intent's request over the verified hash:

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganizationIntent, CantonPrivyOrganizationIntentRequest, PrivyAuthorizationRequest } from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
import type { useAuthorizationSignature } from "@privy-io/react-auth";
declare const ticket: CantonPrivyOrganizationTicket, ticketId: string, walletId: string, partyId: string, accessToken: string, appId: string;
declare const approvalRequest: PrivyAuthorizationRequest, user: { readonly id: string };
declare const generateAuthorizationSignature: ReturnType<typeof useAuthorizationSignature>["generateAuthorizationSignature"];
declare function readIntentFromPrivy(intentId: string, accessToken: string): Promise<{ intent: CantonPrivyOrganizationIntent; request: CantonPrivyOrganizationIntentRequest }>; -->

```ts
import {
  verifyCantonPrivyOrganizationTicket,
  signCantonPrivyOrganizationApproval,
} from "@fairmint/canton-privy-sdk/browser";

// The intent as Privy holds it, read with the member's token: { intentId, walletId: resource_id, hashHex } and its
// request_details (method, URL, body) with its custom expiry.
const fromPrivy = await readIntentFromPrivy(ticket.intentId, accessToken);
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
  intentRequest: fromPrivy.request, // refused unless the server's request has exactly this URL, body and expiry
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

`verifyCantonPrivyOrganizationTicket` recomputes the transaction's hash from its bytes and refuses a ticket whose hash,
party, wallet or intent differ from what the member is about to sign. It makes no network call, so it is only as good
as the `intent` you pass: read it from Privy in the member's browser. `signCantonPrivyOrganizationApproval` then
refuses an approval request whose intent ID, method, URL, body, expiry header or app ID differ from that intent's
request and your app, and one past its deadline. The
[organization-approvals example](../examples/organization-approvals/browser/) also checks the request's payload bytes
against its input before signing.

One signer works but is discouraged: if that person loses their Privy login, the organization loses its party. Prefer
a backup signer. Lifecycle, signer changes and recovery are in [organizations.md](organizations.md).

## Prepare and execute, step by step

Every wallet kind runs the same two calls against the backend.

**Prepare** (`prepare` on the wire):

1. The server authenticates the caller and asks `policy.writes`, then `policy.account`.
2. `policy.commands` checks the commands (1 to 8, prepared in order as one transaction; an organization's action
   proposal carries exactly one, its raw submission 1 to 8) and disclosed contracts. A refusal never reaches the ledger.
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
3. It checks the transaction again (its external calls under the `externalCalls` option in force now included), then
   claims the operation once. A second execute of the same operation is refused as a replay.
4. It asks the participant to execute those exact bytes, deduplicated for the backend's `ttlMs` or the operation's
   lifetime, whichever is longer, plus 5 minutes (see the
   [wire spec's Times table](wire-spec.md#times-expiry-clock-skew-and-deduplication)).
5. It returns the update ID.

Every rule, field and error code is in [wire-spec.md](wire-spec.md). What a signature does and does not authorize is
in [signing-boundary.md](signing-boundary.md).

## Handling outcomes

Every error carries an `outcome` ([errors.md](errors.md)):

- `not-submitted`: nothing reached the ledger. Preparing again is safe.
- `rejected`: the ledger refused it. Nothing executed.
- `unknown`: the ledger may have executed it. Do not resubmit automatically. Look up the outcome first.

The user declining is `isCantonPrivyUserRejection(error)`: a provider rejects with CIP-0103 code `4001`, onboarding
with `USER_REJECTED`. Treat it as a normal answer, not a failure.

## Choosing this SDK or a CIP-0103 wallet

Use this SDK when your users already log in with Privy and their key should be a Privy key. Use a CIP-0103 wallet
when users bring their own wallet. Because this SDK's provider speaks CIP-0103, the same dApp code works with both.
Do not mix two signing surfaces on one action. See [cip-0103.md](cip-0103.md).

## Next

- [MainNet checklist](mainnet-checklist.md): what changes when you leave DevNet.
- [Examples](../examples/): runnable versions of each flow.
- [Supported versions](supported-versions.md).
