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
It needs Node.js 22.12 or later on the server and a secure context (HTTPS) in the browser.

| Entry                                   | Use it for                                                            | Optional peers                             |
| --------------------------------------- | --------------------------------------------------------------------- | ------------------------------------------ |
| `@fairmint/canton-privy-sdk`            | Shared types, errors, signing-intent descriptions                     | none                                       |
| `@fairmint/canton-privy-sdk/browser`    | User wallets without a framework; the organization ticket check       | none                                       |
| `@fairmint/canton-privy-sdk/react`      | `useCantonPrivy` and `useConfirmQueue`                                | `react`, `@privy-io/react-auth`            |
| `@fairmint/canton-privy-sdk/expo`       | The same hooks on React Native; `installCantonPrivyExpoCrypto`        | `react`, `@privy-io/expo`, `@noble/curves` |
| `@fairmint/canton-privy-sdk/server`     | `createCantonPrivyServer`: the backend, server wallets, organizations | none                                       |
| `@fairmint/canton-privy-sdk/privy-node` | `verifyPrivyRequest` and `privyServerWallets` over `@privy-io/node`   | `@privy-io/node`                           |

Supported ranges (Canton, Privy SDKs, Node.js) are in [docs/supported-versions.md](docs/supported-versions.md).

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

- `connectCantonPrivy` reads the route's `GET` once: protocol version, audience, network and whether it creates
  parties. You never pass them by hand.
- `onboard` recovers the user's existing party without signing anything. Otherwise it creates one, and the user
  approves its topology in your dialog.
- `userWallet` throws `NO_CANTON_WALLET` when the user has no `canton` wallet. Create one with Privy's
  `useCreateWallet` from `@privy-io/react-auth/extended-chains`.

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
        <h2>{request.title}</h2>
        {request.lines.map(([label, value], index) => (
          <p key={index}>{`${label}: ${value}`}</p>
        ))}
        <button onClick={() => approve(request.id)}>Approve</button>
        <button onClick={() => reject(request.id)}>Reject</button>
      </dialog>
    );
  }
  if (provider) return <p>Connected as {snapshot.partyId}</p>;
  return (
    <button onClick={() => void connect()}>
      {error ? `Retry (${error.code})` : "Connect Canton wallet"}
    </button>
  );
}
```

- `connect()` logs in, creates the `canton` wallet if needed, recovers or creates the party and builds the provider.
  It never rejects; a failure lands in `error`.
- The dialog is the only consent: Privy's `signRawHash` shows no UI. Show every line in full. Key it by `request.id`
  and answer with that id: a click on a request that closed (an abort opened another) does nothing.
- A returning visit recovers the party silently. The hook sends Privy's access and identity tokens to `url`.
- Expo: import the same hooks from `/expo`. Call `installCantonPrivyExpoCrypto()` once at startup and pass
  `storage: AsyncStorage`. The minimum React Native setup is in [docs/integration-guide.md](docs/integration-guide.md).
- A runnable page: [examples/react-user-wallet](examples/react-user-wallet).

## The server

One route serves every user wallet, and the same object runs server wallets and organizations in process. This is
the same wiring as [examples/devnet-reference](examples/devnet-reference):

<!-- docs-typecheck: prelude
import type { AccessTokenProvider } from "@canton-network/core-wallet-auth";
declare const appId: string;
declare const appSecret: string;
declare const baseUrl: string;
declare const accessTokenProvider: AccessTokenProvider;
declare const participantUserId: string;
declare function isAllowedToTrade(caller: { readonly subject: string }): boolean;
-->

```ts
import { LedgerProvider } from "@canton-network/wallet-sdk";
import { PrivyClient } from "@privy-io/node";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
} from "@fairmint/canton-privy-sdk/server";

const privy = new PrivyClient({ appId, appSecret });

export const server = await createCantonPrivyServer({
  ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider }),
  userId: participantUserId, // the participant user that prepares and submits
  audience: "my-app",
  networkId: "canton:devnet",
  secret: process.env.CANTON_BINDING_SECRET!, // 32+ random bytes, same on every instance
  // The Privy identity token the browser sends in `privy-id-token` (useCantonPrivy does); null answers 401.
  authenticate: async (request) => {
    const token = request.headers.get("privy-id-token");
    if (!token) return null;
    try {
      const identity = await privy.utils().auth().verifyIdentityToken(token);
      return { subject: identity.id, identity };
    } catch {
      return null;
    }
  },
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
organizations also need the `privy` option (Flow 2).

The default command policy is `tokenStandardPolicy()`: the token-standard actions in `DEFAULT_TOKEN_ACTIONS` (the
CNTN actions and `lock.release`). Any other command needs an explicit rule in `policy.commands`.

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
in the loop: the wallet's policy approves each signature.

<!-- docs-typecheck: skip H3 server.serverWallet({ resourceKey, policy }) and its signer policy type are not merged -->

```ts
const treasury = server.serverWallet({
  resourceKey: "treasury", // one Privy wallet per key; the SDK derives its external id
  policy: treasuryPolicy, // asked with the signing intent before every signature
});

const { partyId } = await treasury.onboard({ partyHint: "treasury" });
const provider = await treasury.provider({ partyId });

await provider.request({
  method: "prepareExecuteAndWait",
  params: { commands: [payout] },
});
```

Set up the Privy app, the authorization key and the wallet policy as in [docs/privy-setup.md](docs/privy-setup.md).

## Flow 3: organization approvals

An organization wallet is a server wallet owned by a Privy key quorum: m of n members approve each signature. Privy
enforces who approves. Your command policy, and each member's own browser, check what is signed.

The server proposes an action. Apps name the action, never a template ID:

<!-- docs-typecheck: skip H3 server.organization propose/approve/status contract is not merged -->

```ts
const org = server.organization({ wallet: acme.wallet, partyId: acme.partyId });

// action: e.g. { action: "mintOffer.accept", ... }; submission: the command your client built.
const ticket = await org.propose({ kind: "transaction", action, submission });
await saveTicket(ticket); // then show it to each member

// Later, with a member's signed approval relayed from their browser:
await org.approve(ticket, { userId: member.userId, signature, timestamp });
const status = await org.status(ticket); // pending, executed (updateId), rejected, expired or failed
```

Each member's browser checks the ticket against the intent it reads from Privy, then signs only the approval:

<!-- docs-typecheck: skip H3 signCantonPrivyOrganizationApproval is not merged -->

```ts
import {
  signCantonPrivyOrganizationApproval,
  verifyCantonPrivyOrganizationTicket,
} from "@fairmint/canton-privy-sdk/browser";

// The intent from Privy itself (GET /v1/intents/<id> with the member's token), never from your server.
const intent = await readIntentFromPrivy(ticket.intentId, accessToken);
const checked = await verifyCantonPrivyOrganizationTicket({
  ticket, // from your server: untrusted
  intent, // { intentId, walletId, hashHex }
  walletId,
  partyId,
});
showPrompt(checked.description); // what the hash means, recomputed locally
const { signature, timestamp } = await signCantonPrivyOrganizationApproval({
  request, // org.approvalRequest(ticket), from your server: refused unless it is that intent's
  verified: checked,
  generateAuthorizationSignature, // Privy's useAuthorizationSignature
});
```

Verified on DevNet on 30 November 2026 (Privy's dev app, through apiv2):

- Passed end to end: party allocation on the approval that met the threshold, a 1-of-n transaction, a 2-of-2
  transaction pending at one approval and executing at two, an organization accepting a CNTN mint offer, and a signers
  change (add a member, remove one, threshold 2) on the same wallet, key and party.
- Approvals count from Privy's `signed_at`. Privy names intent members without `did:privy:` while quorums carry it;
  the SDK compares both forms as one.
- A removed member's approval of an older intent is refused (HTTP 400). Privy leaves open intents pending after a
  quorum change until they expire.

Party and signers proposals live at most 72 hours (Privy's intent cap); organization transactions at most 24 hours.
Setup, quorums, departed signers and recovery: [docs/organizations.md](docs/organizations.md). A runnable member page:
[examples/organization-approvals](examples/organization-approvals).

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
  The browser entries never load server code (`npm run check:boundaries`).

Report a vulnerability privately as described in [SECURITY.md](SECURITY.md).

## Errors

Every failure is a `CantonPrivyError` with a stable `code`, an `outcome` (`not-submitted`, `rejected` or `unknown`)
and a `category` to branch on. A provider rejects with CIP-0103's `CantonProviderError`, which carries the same
`outcome` and `category`. `-32002` means the outcome is unknown: the operation may have executed, so look it up before
you try again. Every code is listed once in [docs/errors.md](docs/errors.md).

## Playground and evidence

- [**Playground (simulation)**](https://privy.canton.fairmint.com): the SDK's real backend and provider against a
  simulated Privy wallet and participant, in the browser. It contacts no Privy account and no Canton network, so it
  proves nothing about either. Run it locally: [demo/README.md](demo/README.md).
- **DevNet evidence**: update IDs of transactions run on Canton DevNet, with the wallet kind of each, in
  [docs/devnet-evidence.md](docs/devnet-evidence.md).

## Documentation

All docs live in [docs/](docs/README.md), in this repository:

- [Integration guide](docs/integration-guide.md): browser-approved, policy-managed and organization wallets end to end.
- [Wire spec](docs/wire-spec.md): the `canton-privy-rpc` v1 protocol, test vectors and a conformance runner, enough to
  write the backend in another language.
- [Ledger clients](docs/ledger-clients.md), [Privy setup](docs/privy-setup.md), [Organizations](docs/organizations.md),
  [Errors](docs/errors.md), [Supported versions](docs/supported-versions.md) and [Versioning](docs/versioning.md).
- [MainNet checklist](docs/mainnet-checklist.md) (what changes from DevNet), [DevNet evidence](docs/devnet-evidence.md)
  and [Differences from the grant](docs/differences-from-grant.md).

## Examples

- [examples/react-user-wallet](examples/react-user-wallet): a React page with `@privy-io/react-auth` and `/react`.
- [examples/organization-approvals](examples/organization-approvals): a member page and its backend.
- [examples/devnet-reference](examples/devnet-reference): a DevNet backend, wired to DA's wallet-sdk or canton-node-sdk.
- [examples/wallet-sdk-server-wallet](examples/wallet-sdk-server-wallet): a server wallet signing for DA's wallet-sdk.
- [examples/conformance-python](examples/conformance-python): a Python backend stub that passes the conformance runner.

## Contributing

Setup and checks: [CONTRIBUTING.md](CONTRIBUTING.md). Changes: [CHANGELOG.md](CHANGELOG.md). License: [MIT](LICENSE).
