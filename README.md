# canton-privy-sdk

Canton parties signed by Privy wallets. A user's embedded wallet, a server wallet or an organization's key quorum
becomes a [CIP-0103](https://github.com/global-synchronizer-foundation/cips/blob/main/cip-0103/cip-0103.md) provider
that any Canton dApp code can use.

- **One party per key.** A Privy `canton` wallet is Ed25519. Its address is the key's Canton fingerprint, so the party
  ID ends with the address Privy shows (`<hint>::1220…`). Privy raw-signs the hash and the SDK verifies every signature.
- **Your server is the backend.** It prepares each transaction on its participant, checks it against your policy,
  recomputes the hash and submits it. The browser never talks to the ledger.
- **Any Ledger JSON API client.** DA's wallet-sdk, the built-in fetch client or your own.

## Install

```bash
npm install @fairmint/canton-privy-sdk
```

The package is ESM only (no `require`). It needs Node.js 22.12 or later on the server and HTTPS in the browser.
Supported Canton, Privy and Node.js ranges: [docs/supported-versions.md](docs/supported-versions.md).

| Entry                                   | Use it for                                                            | Optional peers                  |
| --------------------------------------- | --------------------------------------------------------------------- | ------------------------------- |
| `@fairmint/canton-privy-sdk`            | Shared types, errors, signing-intent descriptions                     | none                            |
| `@fairmint/canton-privy-sdk/browser`    | User wallets without a framework; member approvals, grants, export    | none                            |
| `@fairmint/canton-privy-sdk/react`      | `useCantonPrivy` and `useConfirmQueue`                                | `react`, `@privy-io/react-auth` |
| `@fairmint/canton-privy-sdk/expo`       | The same hooks on React Native; `installCantonPrivyExpoCrypto`        | `react`, `@privy-io/expo`       |
| `@fairmint/canton-privy-sdk/server`     | `createCantonPrivyServer`: the backend, server wallets, organizations | none                            |
| `@fairmint/canton-privy-sdk/privy-node` | `verifyPrivyRequest`, `privyServerWallets`, webhooks, Privy setup     | `@privy-io/node`                |

## Browser quick start

The user signs in with Privy and has a `canton` embedded wallet. Connect to your backend route, onboard, get a
provider:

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
const { partyId } = await canton.onboard(wallet);
const provider = await canton.connect(wallet, { partyId }); // a CIP-0103 provider
```

`connectCantonPrivy` reads the route's config once, so you never pass audience or network by hand. `onboard` recovers
an existing party without signing. Otherwise the user approves the new party's topology in your dialog.

> **"Linked" does not mean "the user's own".** Privy lists an organization's `canton` wallet among the linked accounts
> of every member of its key quorum, with the same fields as their own embedded wallet (`wallet_index: 0`,
> `user_can_sign: true`), and a member signs with it alone when the quorum's threshold is 1. Classify each linked wallet
> on your backend (the user's own has no policy, no external id and a quorum of only that user:
> `classifyPrivyCantonWallet`, `/privy-node`) and pass the others as `excludedWalletAddresses` to `useCantonPrivy` (or
> the session's `update()`), `userWallet` and `assertPrivyIdentityLinkedCantonKey`. The browser exclusions
> are always needed: `verifyPrivyRequest`'s `personalWalletsOnly` replaces only the server-side filtering (see
> [The server](#the-server)).

## Flow 1: a user wallet in React

`/react` wires Privy's own hooks for you. Render it under Privy's `PrivyProvider`:

```tsx
import {
  useCantonPrivy,
  useConfirmQueue,
} from "@fairmint/canton-privy-sdk/react";

export function CantonWallet() {
  const { snapshot, connect, provider, error } = useCantonPrivy({
    url: "/api/canton",
  });
  const { current: request, approve, reject } = useConfirmQueue();

  if (request) {
    return (
      <dialog open key={request.id}>
        {request.lines.map(([label, value], i) => (
          <p key={i}>{`${label}: ${value}`}</p>
        ))}
        <button onClick={() => approve(request.id)}>Approve</button>
        <button onClick={() => reject(request.id)}>Reject</button>
      </dialog>
    );
  }
  if (provider) return <p>Connected as {snapshot.partyId}</p>;
  return (
    <button onClick={() => void connect()}>
      {error ? `Retry (${error.code})` : "Connect"}
    </button>
  );
}
```

`connect()` logs in, creates the `canton` wallet if needed and recovers or creates the party. It never rejects: a
failure lands in `error`. Your dialog is the only consent, because Privy's `signRawHash` shows no UI. Show every line.

Expo uses the same hooks from `/expo`, after `installCantonPrivyExpoCrypto()`. Every wallet kind, React Native
included, is in the [integration guide](docs/integration-guide.md). Runnable page:
[examples/react-user-wallet](examples/react-user-wallet).

## The server

One route serves every user wallet. The same object runs server wallets and organizations in process. This is the
wiring of [examples/devnet-reference](examples/devnet-reference):

<!-- docs-typecheck: prelude
import type { AccessTokenProvider } from "@canton-network/core-wallet-auth";
declare const appId: string, appSecret: string, baseUrl: string, participantUserId: string;
declare const accessTokenProvider: AccessTokenProvider;
declare function isAllowedToTrade(caller: { readonly subject: string }): boolean; -->

```ts
import { LedgerProvider } from "@canton-network/wallet-sdk";
import { PrivyClient } from "@privy-io/node";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
} from "@fairmint/canton-privy-sdk/server";
import { verifyPrivyRequest } from "@fairmint/canton-privy-sdk/privy-node";

const privy = new PrivyClient({ appId, appSecret }); // keep logLevel below "debug"

export const server = await createCantonPrivyServer({
  ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider }),
  userId: participantUserId, // the participant user that prepares and submits
  audience: "my-app",
  networkId: "canton:devnet",
  secret: process.env.CANTON_BINDING_SECRET!, // 32+ random bytes, same on every instance
  // Verifies Privy's access and identity tokens (both must name one user, else 401). The caller is { subject, identity }.
  authenticate: verifyPrivyRequest({ client: privy }),
  policy: {
    writes: (caller) => isAllowedToTrade(caller),
    account: async (caller, claimed) => {
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      return claimed;
    },
  },
});

// Mount it on one route for GET and POST (here Next.js app/api/canton/route.ts).
export const GET = (request: Request) => server.handle(request);
export const POST = GET;
```

Server wallets and organizations also need the `privy` option (Flow 2). `onError` receives the real cause of every
refusal for your logs. The browser never sees it. The default command policy, `tokenStandardPolicy()`, allows only
the token-standard and CNTN actions. Anything else needs a rule in `policy.commands`.

- **Ledger clients.** Switching clients changes only the `ledgerApi` line: DA's `LedgerProvider`, the built-in
  `createLedgerApiFetch({ url, token })` or your own. See [docs/ledger-clients.md](docs/ledger-clients.md).
- **Organization wallets on the user route.** With the default `personalWalletsOnly: false`, a member whose signature
  alone satisfies an organization's quorum can act for its party through this route. Set
  `verifyPrivyRequest({ client, personalWalletsOnly: true })` to keep only the user's own wallets, or pass the
  organization wallets as `excludedWalletAddresses` to `assertPrivyIdentityLinkedCantonKey` (or classify the matched
  wallet, whose `walletId` it returns). Classifying costs Privy calls per wallet (4 at a time, each verdict kept a
  minute), and a Privy outage while classifying is answered 503, not 401.

## Flow 2: a server wallet

A server wallet is a `canton` wallet Privy holds for your server, under your policy and authorization key. No user is
in the loop: your policy approves each signature. Setup: [docs/privy-setup.md](docs/privy-setup.md).

<!-- docs-typecheck: prelude
import type { CantonPrivyServerOptions } from "@fairmint/canton-privy-sdk/server";
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
declare const appId: string, appSecret: string, options: CantonPrivyServerOptions<{ readonly subject: string; readonly publicKeyDer?: string }>;
declare const treasuryPolicy: { readonly id: string; readonly privyPolicyIds: readonly [string]; readonly authorize: (intent: import("@fairmint/canton-privy-sdk").CantonPrivySigningIntent) => Promise<{ allow: true; decisionId: string } | { allow: false; reason: string }> };
declare const payout: Cip103Command; -->

```ts
import { PrivyClient } from "@privy-io/node";
import { privyServerWallets } from "@fairmint/canton-privy-sdk/privy-node";
import { createCantonPrivyServer } from "@fairmint/canton-privy-sdk/server";

// The app's P-256 authorization key: base64 PKCS#8, or { sign(payload), publicKeyDer } for a KMS key.
const privy = privyServerWallets(new PrivyClient({ appId, appSecret }), {
  authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!,
});
const server = await createCantonPrivyServer({ ...options, privy });

const treasury = server.serverWallet({
  resourceKey: "treasury", // one Privy wallet per key
  policy: treasuryPolicy, // { id, privyPolicyIds, authorize }: asked before every signature
  // The caller your server policy sees: the app's own, never from request input.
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
  params: { commands: [payout] },
});
```

- **Checked before every signature.** The wallet must be a Privy `canton` wallet whose address is its key's
  fingerprint (`WALLET_PUBLIC_KEY_MISMATCH`), owned by the app's key alone, with exactly the configured Privy policies
  and additional signers (`WALLET_OWNERSHIP_MISMATCH`, `WALLET_POLICY_MISMATCH`). A wallet that is archived, exported,
  imported or derived is refused, never replaced. Without `create`, a missing wallet is
  `MANAGED_WALLET_REQUIRES_RECOVERY`.
- **Policy order.** `onboard` and `provider` run in process, so `policy.writes` is not asked. `account`, `party` and
  `commands` are (with the spec's `auth` as the caller), then the wallet's `authorize`, then Privy's raw sign, then the SDK verifies the signature. A denial
  is `MANAGED_POLICY_DENIED`, or `PRIVY_POLICY_DENIED` when Privy's own policy refuses. Never 4001.
- **Delegated wallets.** A user lets your server sign with their own wallet (`grantCantonPrivyServerSigner` in the
  browser, then `server.serverWallet({ kind: "delegated", … })`, checked the same way; `revokeCantonPrivyServerSigner`
  removes the grant): [docs/privy-setup.md](docs/privy-setup.md#delegated-wallets).
- **Standalone signers.** The same wallets work as a `CantonExternalSigner` for any Canton client, with no backend
  route: `treasury.signer()` (behind the server's policy), `createPrivyCantonSigner` (`/privy-node`),
  `createCantonPrivyBrowserSigner` (`/browser`, every signature through `confirm`) and `privySigningDriverMethods`
  ([Wallet Gateway](docs/wallet-gateway.md)). Each recomputes the hash from the prepared bytes, checks it acts as
  exactly the signer's party, reads 1 to 8 commands (an unreadable transaction is `UNSUPPORTED_TRANSACTION`, never
  blind-signed), asks the policy and verifies the signature.
- **Key export and archive** are security events and last resorts. `createPrivyCantonPolicy` always denies
  `exportPrivateKey`. Export (`exportCantonPrivyKey` in the browser after `confirm`, `exportPrivyCantonKey` on the
  server, HPKE-encrypted) and `archivePrivyCantonWallet`: [Recovery](docs/recovery.md#exporting-a-key).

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

Each member's browser checks the ticket against the intent it reads from Privy, then signs only the approval:

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganizationIntent, CantonPrivyOrganizationIntentRequest, PrivyAuthorizationRequest } from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
import type { useAuthorizationSignature } from "@privy-io/react-auth";
declare const ticket: CantonPrivyOrganizationTicket, walletId: string, partyId: string, accessToken: string, appId: string;
declare const request: PrivyAuthorizationRequest, user: { readonly id: string };
declare const generateAuthorizationSignature: ReturnType<typeof useAuthorizationSignature>["generateAuthorizationSignature"];
declare function readIntentFromPrivy(intentId: string, accessToken: string): Promise<{ intent: CantonPrivyOrganizationIntent; request: CantonPrivyOrganizationIntentRequest }>;
declare function showPrompt(description: import("@fairmint/canton-privy-sdk").CantonPrivyIntentDescription): void; -->

```ts
import {
  signCantonPrivyOrganizationApproval,
  verifyCantonPrivyOrganizationTicket,
} from "@fairmint/canton-privy-sdk/browser";

// The intent from Privy itself (GET /v1/intents/<id> with the member's token), never from your server.
const fromPrivy = await readIntentFromPrivy(ticket.intentId, accessToken);
const checked = await verifyCantonPrivyOrganizationTicket({
  ticket, // from your server: untrusted
  intent: fromPrivy.intent, // { intentId, walletId, hashHex }
  walletId,
  partyId,
});
showPrompt(checked.description); // what the hash means, recomputed locally
const { signature, timestamp } = await signCantonPrivyOrganizationApproval({
  request, // org.approvalRequest(ticket), from your server: refused unless it is that intent's
  verified: checked,
  intentRequest: fromPrivy.request, // the intent's method, URL, body and expiry, as Privy returned them
  appId, // your Privy app ID
  userId: user.id, // usePrivy().user: the signed-in member
  generateAuthorizationSignature, // Privy's useAuthorizationSignature
});
```

Relay `{ signature, timestamp }` only, never the member's access token: a token lets its holder raw-sign with all of
that member's Canton wallets. Name the approver from the member's verified session (`verifyPrivyRequest`'s
`subject`), never from the request body: the actor hook judges that user ID. Privy counts a signature before anyone can
attribute it, so the SDK checks afterwards: if Privy counted another member, the approval is refused with
`APPROVAL_ATTRIBUTION_MISMATCH`, a pending intent is rejected, and a transaction or party never executes through the SDK. A final signature
that would meet a signers or wallet/policy change's threshold must be a token or the app's key, or it is refused
(`INVALID_SIGNING_REQUEST`): [how approvals are attributed](docs/organizations.md#how-approvals-are-attributed).

- **Who may do what.** `policy.organization.actor` decides, deny by default, who may propose, approve or reject, and
  change signers, the wallet or its policies. It receives canonical user IDs (no `did:privy:`; compare with
  `canonicalPrivyUserId`). A hook that does not branch on `kind` also allows signers and wallet changes.
- **What can be proposed.** A raw transaction takes 1 to 8 commands of your own templates. A token action is exactly
  one command, checked to be that action for the organization's party (`SUBMISSION_MISMATCH`). The default actions
  are the CNTN ones and `lock.release` ([token standard](docs/token-standard.md)). Messages of 64 to 8,192 bytes can be signed too
  ([Messages](docs/organizations.md#messages)).
- **Webhook and sweep.** Wire a Privy webhook route (`verifyPrivyWebhook`, then `org.resumeByIntent`) and a sweep over
  `org.listIntents`, because Privy sends no event when an intent expires. Both are idempotent: a proposal executes
  once.
- **Lifetimes.** Party, signers and message proposals live at most 72 hours (Privy's intent cap). Transactions live at
  most 24 hours.

Setup, quorums, approvals and recovery: [docs/organizations.md](docs/organizations.md). Privy dashboard and keys:
[docs/privy-setup.md](docs/privy-setup.md). Member page and backend: [example](examples/organization-approvals).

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

## Playground and live checks

- [**Playground**](https://privy.canton.fairmint.com): the SDK's real backend and provider against a simulated
  participant. It reaches no Canton network, so it proves nothing about one. Run it locally:
  [demo/README.md](demo/README.md).
- **Live checks**: CI runs the SDK against a Privy dev app and a Canton LocalNet. Nothing here reaches a real Canton
  network. How to run them: [CONTRIBUTING.md](CONTRIBUTING.md#live-checks).

## Documentation and examples

Start at the [docs index](docs/README.md). The [integration guide](docs/integration-guide.md) covers every wallet
kind, and the [MainNet checklist](docs/mainnet-checklist.md) covers going live.

- [examples/react-user-wallet](examples/react-user-wallet): a React page with `@privy-io/react-auth` and `/react`.
- [examples/organization-approvals](examples/organization-approvals): a member page and its backend.
- [examples/devnet-reference](examples/devnet-reference): a DevNet backend, wired to DA's wallet-sdk or canton-node-sdk.
- [examples/wallet-sdk-server-wallet](examples/wallet-sdk-server-wallet): a server wallet signing for DA's wallet-sdk.
- [examples/conformance-python](examples/conformance-python): a Python backend stub that passes the conformance runner.

Setup and checks: [CONTRIBUTING.md](CONTRIBUTING.md). Changes: [CHANGELOG.md](CHANGELOG.md). License: [MIT](LICENSE).
