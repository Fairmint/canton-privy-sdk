# canton-privy-sdk

Canton parties signed by Privy wallets. A user's embedded wallet, a server wallet and an organization's key quorum
each become a [CIP-0103](https://github.com/global-synchronizer-foundation/cips/blob/main/cip-0103/cip-0103.md)
provider that any Canton dApp code can use.

- **One party per key.** A Privy `canton` wallet is Ed25519. Its address is the key's Canton fingerprint, so the party
  ID ends with the address Privy shows (`<hint>::1220…`). Privy raw-signs the hash; the SDK verifies every signature.
- **The app's server is the backend.** It prepares each transaction on its participant, checks it against its
  policy, recomputes the hash and submits the signed transaction. The browser never talks to the ledger.
- **No Canton client required.** The server takes any Ledger JSON API client: DA's wallet-sdk, the built-in fetch
  client or your own.

## Install

```bash
npm install @fairmint/canton-privy-sdk
```

The package is **ESM only**: every entry has an `import` condition and no `require` one. Use `import` or a bundler.
It needs Node.js 22.12 or later on the server and a secure context (HTTPS) in the browser. Supported ranges (Canton,
Privy SDKs, Node.js): [docs/supported-versions.md](docs/supported-versions.md).

| Entry                                   | Use it for                                                            | Optional peers                  |
| --------------------------------------- | --------------------------------------------------------------------- | ------------------------------- |
| `@fairmint/canton-privy-sdk`            | Shared types, errors, signing-intent descriptions                     | none                            |
| `@fairmint/canton-privy-sdk/browser`    | User wallets without a framework; member approvals, grants, export    | none                            |
| `@fairmint/canton-privy-sdk/react`      | `useCantonPrivy` and `useConfirmQueue`                                | `react`, `@privy-io/react-auth` |
| `@fairmint/canton-privy-sdk/expo`       | The same hooks on React Native; `installCantonPrivyExpoCrypto`        | `react`, `@privy-io/expo`       |
| `@fairmint/canton-privy-sdk/server`     | `createCantonPrivyServer`: the backend, server wallets, organizations | none                            |
| `@fairmint/canton-privy-sdk/privy-node` | `verifyPrivyRequest`, `privyServerWallets`, webhooks, Privy setup     | `@privy-io/node`                |

## Browser quick start

The user signs in with Privy and has a `canton` embedded wallet. Connect to your backend route, find the wallet, get
the party, and you have a provider:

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

`connectCantonPrivy` reads the route's config `GET` once, so you never pass audience or network by hand. `onboard`
recovers an existing party without signing; otherwise the user approves a new party's topology in your dialog.

> **A user's linked `canton` wallets include organization wallets.** Privy lists every `canton` wallet owned by a key
> quorum the user is a member of in that user's `linked_accounts`, with the same fields as the user's own embedded
> wallet (`wallet_index: 0`, `user_can_sign: true`), and the user can sign with it alone when the quorum's threshold
> is 1. Never treat "linked" as "the user's own". Have your backend classify each linked wallet (no policy, no
> external id, owned by a quorum of only that user: `classifyPrivyCantonWallet` in `/privy-node`) and pass the others
> as `excludedWalletAddresses` to `useCantonPrivy` (or the session's `update()`), `userWallet` and
> `assertPrivyIdentityLinkedCantonKey`.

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

`connect()` logs in, creates the `canton` wallet if needed, recovers or creates the party, and never rejects (a
failure lands in `error`). The dialog is the only consent: Privy's `signRawHash` shows no UI, so show every line in
full. Expo: the same hooks from `/expo`, after `installCantonPrivyExpoCrypto()` (React Native setup in the
[integration guide](docs/integration-guide.md)). Runnable page: [examples/react-user-wallet](examples/react-user-wallet).

## The server

One route serves every user wallet, and the same object runs server wallets and organizations in process. This is
the same wiring as [examples/devnet-reference](examples/devnet-reference):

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
  // Privy's access token (Authorization: Bearer) and identity token (privy-id-token), as useCantonPrivy sends them:
  // both verified and naming one user, else 401. The caller is { subject, identity }.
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

`createLedgerApiFetch({ url, token })` from `/server` is the zero-dependency alternative to DA's `LedgerProvider`.
Switching clients changes only the `ledgerApi` line: `examples/devnet-reference` runs the same server with
wallet-sdk or canton-node-sdk, and CI checks that the two calls differ in that line alone. Server wallets and
organizations also need the `privy` option (Flow 2). `onError` receives the real cause of every refusal, for your
logs; the browser never sees it. The default command policy, `tokenStandardPolicy()`, allows only
the token-standard and CNTN actions; anything else needs a rule in `policy.commands`.

The same applies on the server: `assertPrivyIdentityLinkedCantonKey` accepts any linked `canton` wallet, an
organization's included, unless you pass the organization wallets as `excludedWalletAddresses` (or classify the
matched wallet, whose `walletId` it returns, with `classifyPrivyCantonWallet`). Your app chooses
`personalWalletsOnly`. With the default, `false`, Privy lists an organization's key-quorum wallet among each member's
linked accounts, so a member whose signature alone satisfies that quorum can act for the organization's party
through this user route. `verifyPrivyRequest({ client, personalWalletsOnly: true })` keeps only the user's own wallets
in `identity.cantonWallets`; it costs Privy calls per wallet (4 at a time, each verdict kept a minute), and a Privy
outage while classifying is answered 503, not 401.

### Ledger clients

| Client          | `ledgerApi` value                                                                                                      | Extra dependency             |
| --------------- | ---------------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| DA wallet-sdk   | `new LedgerProvider({ baseUrl, accessTokenProvider })`                                                                 | `@canton-network/wallet-sdk` |
| Built-in fetch  | `createLedgerApiFetch({ url, token })`                                                                                 | none                         |
| canton-node-sdk | an adapter over its `LedgerJsonApiClient` ([`node-sdk-transport.ts`](examples/devnet-reference/node-sdk-transport.ts)) | `@fairmint/canton-node-sdk`  |
| Your own        | any object with `request({ method: "ledgerApi", … })`                                                                  | none                         |

Details, retries and error mapping: [docs/ledger-clients.md](docs/ledger-clients.md).

## Flow 2: a server wallet

A server wallet is a `canton` wallet Privy holds for your server, under your policy and authorization key. No user is
in the loop: the wallet's policy approves each signature. Setup: [docs/privy-setup.md](docs/privy-setup.md).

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

// The app's P-256 authorization key, passed once: base64 PKCS#8, or { sign(payload), publicKeyDer } for a KMS key.
const privy = privyServerWallets(new PrivyClient({ appId, appSecret }), {
  authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!,
});
const server = await createCantonPrivyServer({ ...options, privy });

const treasury = server.serverWallet({
  resourceKey: "treasury", // one Privy wallet per key; the SDK derives its external id
  policy: treasuryPolicy, // { id, privyPolicyIds, authorize }: asked with the signing intent before every signature
  // The caller your server policy sees for this wallet: the app's own, never from request input.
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

- The wallet is checked exactly before every signature: a Privy `canton` wallet whose address is its key's fingerprint
  (`WALLET_PUBLIC_KEY_MISMATCH`), owned by the app's key alone, with exactly the configured Privy policies and
  additional signers (`WALLET_OWNERSHIP_MISMATCH`, `WALLET_POLICY_MISMATCH`). An archived, exported, imported or
  derived wallet is refused, never replaced. Without `create`, a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`.
- `onboard` and `provider` act in process: the server's `policy.writes` is not asked; its `account`, `party` and
  `commands` are, as the spec's `auth`. Then the wallet's `authorize`, then Privy's raw sign, and the signature is
  verified against the wallet's key before it is used. A denial is `MANAGED_POLICY_DENIED`; Privy's own policy refusing
  is `PRIVY_POLICY_DENIED`. Neither is ever 4001.
- **Delegated wallets.** A user lets your server sign with their own wallet: `grantCantonPrivyServerSigner` in the
  browser (after your `confirm`), then `server.serverWallet({ kind: "delegated", userId, address, signer, policy, auth
})`, checked exactly the same way. `revokeCantonPrivyServerSigner` removes the grant;
  `pregenerateCantonPrivyUserWallet({ delegatedSigner })` (`/privy-node`) creates a user's wallet with it in place.
- **Standalone signers.** The same wallets as a `CantonExternalSigner` for any Canton client, with no backend route:
  `treasury.signer()` (behind the server's policy), `createPrivyCantonSigner` (`/privy-node`),
  `createCantonPrivyBrowserSigner` (`/browser`, every signature through `confirm`) and `privySigningDriverMethods`
  (`/privy-node`, the Wallet Gateway signing driver). Each recomputes the hash from the prepared bytes, checks it acts
  as exactly the signer's party, reads 1 to 8 commands (a transaction it cannot read is `UNSUPPORTED_TRANSACTION`, never
  blind-signed), asks the policy and verifies the signature.
- **Key export and archive** are security events and the last resort: `createPrivyCantonPolicy` always denies
  `exportPrivateKey`. `exportCantonPrivyKey` (`/browser`) opens Privy's export modal after `confirm`;
  `exportPrivyCantonKey` (`/privy-node`) returns a server wallet's key HPKE-encrypted to your recipient key;
  `archivePrivyCantonWallet` retires a wallet. See [Recovery](docs/recovery.md).

## Flow 3: organization approvals

An organization wallet is a server wallet owned by a Privy key quorum: m of n members approve each signature. Privy
enforces who approves. Your command policy, and each member's own browser, check what is signed.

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
  auth: caller, // the caller acting now, from your verified session, never from the request body
});

// action: e.g. { type: "mintOffer.accept", contractId }; submission: the command your client built.
const ticket = await org.propose({ kind: "transaction", action, submission });
await saveTicket(ticket); // plain JSON; then show it to each member

// Later, with a member's { signature, timestamp } relayed from their browser. The approver is the verified caller
// (the same session as `auth`, e.g. verifyPrivyRequest's `subject`), never a user ID from the request body.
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

Relay `{ signature, timestamp }` only, never the member's access token: a token lets whoever holds it raw-sign with
all of that member's Canton wallets. The server names the approver from the member's verified session
(`verifyPrivyRequest`'s `subject`), never from the request body: the actor hook judges that user ID before Privy counts
the signature, so a body that named another member would have the hook judge the wrong person. Privy counts a signature before anyone can attribute it, so the SDK checks Privy's
answer afterwards: if Privy counted another member, the approval is refused with `APPROVAL_ATTRIBUTION_MISMATCH`, a
pending intent is rejected, and a transaction or party never executes (the operation is held in the replay store until
the attribution is decided). Privy applies a signers or wallet/policy change itself once its threshold is met, so the
approval that could meet it must be a token or the app's key, which the SDK binds to its member before relay: such a
final signature is refused before Privy is asked (`INVALID_SIGNING_REQUEST`, outcome `not-submitted`).

- `policy.organization.actor` decides, deny by default, who may `propose`, `approve`, `reject`, change the signers
  (`propose({ kind: "signers", to })`), change the wallet and its policies (`propose({ kind: "change", change })`) or
  sign a message (`propose({ kind: "message", message })`).
  It receives canonical user IDs (no `did:privy:`): compare yours with `canonicalPrivyUserId` (root entry). A hook that
  does not branch on `kind` also allows signers and wallet changes.
- A raw `propose({ kind: "transaction", submission })` takes 1 to 8 commands of your own templates (one transaction);
  a token action is exactly one command, checked to be that action for the organization's party
  (`SUBMISSION_MISMATCH`). `buildCntnRegistryCommand` (root entry, no I/O) builds every CNTN action from the registry's
  choice context, for clients with no Utility Registry builder. The default actions are the CNTN ones and `lock.release`
  (reclaiming the organization's own expired Canton Coin lock).
- A message (any text of 64 to 8,192 bytes) is signed once the members approve it
  with their tokens, and `status` returns the signature for node-sdk's ownership verification:
  [Messages](docs/organizations.md#messages).
- Wire a webhook route (`verifyPrivyWebhook` from `/privy-node`, then `org.resumeByIntent`) and a sweep over
  `org.listIntents` (Privy sends no event when an intent expires). Both are idempotent: a proposal executes once.

Party, signers and message proposals live at most 72 hours (Privy's intent cap), transactions at most 24 hours. Setup, quorums,
webhooks and recovery: [docs/organizations.md](docs/organizations.md); the Privy dashboard and keys:
[docs/privy-setup.md](docs/privy-setup.md). Member page and backend: [example](examples/organization-approvals).

## Security model

- **Deny by default.** Writes are off unless `policy.writes` returns exactly `true`. The command policy allows only
  what it lists. A throw, or anything but an explicit allow, refuses.
- **The app's dialog is the consent.** Every user signature first passes `confirm` with the exact prepared operation.
  Privy's raw signing shows no prompt of its own.
- **The backend decides and recomputes.** The browser proposes commands. The server checks them, prepares them on its
  participant, recomputes the hash itself and verifies the signature against the party's key before it submits.
- **Each operation runs once and expires.** An HMAC binding token ties the prepared operation to the caller's party.
  It expires after 5 minutes by default (24 hours at most) and executes once: a replay claim plus the ledger's
  deduplication.
- **Identity comes from headers, never the body.** `verifyPrivyRequest` checks the Privy access and identity tokens,
  and `policy.account` proves the caller holds the party's key.
- **Organizations split who and what.** Privy's key quorum enforces who approves. The SDK's policy and each member's
  ticket check enforce what the hash means.
- **No secrets in errors or logs.** Errors carry a safe context only. The ledger's real cause goes to your `onError`.
  The browser entries never load server code (`npm run check:boundaries`). Report a vulnerability privately as
  described in [SECURITY.md](SECURITY.md).

## Errors

Every failure is a `CantonPrivyError` with a stable `code`, an `outcome` (`not-submitted`, `rejected` or `unknown`)
and a `category`; a provider rejects with CIP-0103's `CantonProviderError` carrying the same. `-32002` means the
operation may have executed: look it up before retrying. Every code: [docs/errors.md](docs/errors.md).

## Playground and live checks

- [**Playground**](https://privy.canton.fairmint.com): the SDK's real backend and provider against a simulated
  participant. Built with a Privy app id (`demo/privy.config.json`), it signs in with real Privy and the user's real `canton` wallet signs every
  hash; otherwise (and with `?privy=simulated`) Privy is simulated too. It reaches no Canton network, so it proves
  nothing about one. Run it locally: [demo/README.md](demo/README.md).
- **Live checks**: this repository's CI runs the SDK against a Privy dev app (`test/live`, and
  `npm run live:privy-user` with a test account's email OTP), and runs the reference backend and a record-time
  tolerance check (an organization's late approval, inside and outside the synchronizer's tolerance) against a Canton
  LocalNet ([examples/devnet-reference](examples/devnet-reference), `demo/scripts/localnet-record-time.ts`). No check or configuration here reaches a
  real Canton network. How to run them: [CONTRIBUTING.md](CONTRIBUTING.md#live-checks).

## Documentation and examples

All docs live in [docs/](docs/README.md), in this repository: the [integration guide](docs/integration-guide.md)
(every wallet kind end to end), the [wire spec](docs/wire-spec.md) (the `canton-privy-rpc` v1 protocol, test vectors
and a conformance runner, enough to write the backend in another language), [ledger clients](docs/ledger-clients.md),
[Privy setup](docs/privy-setup.md) (dashboard, authorization key, policies, quorums, webhooks, delegated wallets),
[organizations](docs/organizations.md), [recovery](docs/recovery.md) (lost logins, departed signers, key export),
[errors](docs/errors.md), [supported versions](docs/supported-versions.md), [versioning](docs/versioning.md), the
[MainNet checklist](docs/mainnet-checklist.md) and [differences from the grant](docs/differences-from-grant.md).

- [examples/react-user-wallet](examples/react-user-wallet): a React page with `@privy-io/react-auth` and `/react`.
- [examples/organization-approvals](examples/organization-approvals): a member page and its backend.
- [examples/devnet-reference](examples/devnet-reference): a DevNet backend, wired to DA's wallet-sdk or canton-node-sdk.
- [examples/wallet-sdk-server-wallet](examples/wallet-sdk-server-wallet): a server wallet signing for DA's wallet-sdk.
- [examples/conformance-python](examples/conformance-python): a Python backend stub that passes the conformance runner.

Setup and checks: [CONTRIBUTING.md](CONTRIBUTING.md). Changes: [CHANGELOG.md](CHANGELOG.md). License: [MIT](LICENSE).
