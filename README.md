# canton-privy-sdk

TypeScript helpers for Canton parties whose Ed25519 key is a Privy `canton` wallet, as CIP-0103 (Canton dApp API)
providers.

A Privy `canton` wallet is Ed25519. Its `address` is its key's Canton fingerprint (`1220` and the 32-byte SHA-256
digest, lowercase hex), so Privy shows the same fingerprint the party ID ends with (`<hint>::<address>`). Privy signs
the prepared transaction hash or topology multi-hash directly with raw signing (`0x` and the hash: no rehash, no
prefix), as Privy's [Canton guide](https://docs.privy.io/wallets/using-wallets/other-chains/canton) describes, and the
provider verifies every signature against the party's key before anything is submitted. Solana and Stellar wallets are
not supported: a party ID's namespace is its key's fingerprint, so a party belongs to one key.

The package has three core entry points and one optional one:

- `@fairmint/canton-privy-sdk`: shared types and pure helpers (wire protocol, signing intents, keys, errors)
- `@fairmint/canton-privy-sdk/browser`: the `user` wallet kind (the provider, party onboarding and the fetch
  transport)
- `@fairmint/canton-privy-sdk/server`: the CIP-0103 backend, the `server` wallet kind (the provider and party
  onboarding), [organization wallets](#organization-wallets-key-quorums) (including changing their signers) and
  linked-identity checks
- `@fairmint/canton-privy-sdk/privy-node` (optional, server only): everything over `@privy-io/node`'s `PrivyClient`:
  `verifyPrivyRequest` (the server's `authenticate`), `privyServerWallets` (the server's `privy` option, for
  [server wallets](#server-wallets) and [organization wallets](#organization-wallets-key-quorums)), standalone signers
  (`createPrivyCantonSigner`, `privySigningDriverMethods`), webhooks, key quorums, policies, wallet pregeneration and
  key export. It uses the optional peer dependency `@privy-io/node` (tested range `>=0.42.0 <0.43.0`) for its types
  only: the app passes its own client. The three core entries never import it.

The browser entry never imports server code; a managed provider is server-only. The core entries depend only on
`@fairmint/canton-protocol` (Canton's formats, hashes and cryptography: keys, fingerprints, party IDs, discovery, hash
signatures, the topology check and the prepared-transaction hash), `@canton-network/core-ledger-proto` (the
prepared-transaction messages, at canton-protocol's pin), `@noble/hashes` and `zod`: no Canton client. The root and
`./browser` import canton-protocol's light entries (`/party`, `/signature`, `/topology`); `./server` (the backend's
checks) and `./browser` (only for `verifyCantonPrivyOrganizationTicket`, tree-shaken away when unused) also import its
`/transaction` entry, which loads `@canton-network/core-tx-hashing`. The root never does. This
package keeps its own policy on top: what a party's onboarding topology must say, the prepared transaction's caps,
times and scheme, and Fairmint's naming of new party hints. See [`package.json`](package.json) and
[`src/index.ts`](src/index.ts) for the exact public surface.

## Quick start (opinionated defaults)

Server: one handler for one route, on your participant. `ledgerApi` takes any Ledger JSON API client with a `request`
method (DA's wallet-sdk `LedgerProvider` as it is, or the built-in `createLedgerApiFetch`; see
[Ledger clients](docs/ledger-clients.md)), and `verifyPrivyRequest` (`/privy-node`, over `@privy-io/node`) is the
`authenticate`:

```ts
import { PrivyClient } from "@privy-io/node";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  createLedgerApiFetch,
} from "@fairmint/canton-privy-sdk/server";
import { verifyPrivyRequest } from "@fairmint/canton-privy-sdk/privy-node";

const client = new PrivyClient({ appId, appSecret }); // keep logLevel below "debug"
const server = await createCantonPrivyServer({
  ledgerApi: createLedgerApiFetch({
    url: ledgerApiUrl,
    token: participantToken,
  }),
  userId, // the participant user that prepares and executes
  audience: "my-app",
  networkId: "canton:devnet",
  secret: process.env.CANTON_BINDING_SECRET!, // 32+ bytes, the same on every instance
  // Verifies the access token (Authorization: Bearer) and the identity token (privy-id-token header), requires both to
  // name one user, and returns { subject, identity } or null (401). Tokens are never logged or put in an error.
  authenticate: verifyPrivyRequest({ client }),
  policy: {
    writes: () => true, // deny by default: () => false serves reads only
    // The claimed key must be the user's Privy canton embedded wallet (its address is the key's fingerprint).
    account: async (caller, claimed) => {
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      return claimed;
    },
  },
});
app.all("/api/canton", (request) => server.handle(request));
```

The browser sends Privy's access token as `Authorization: Bearer` and its identity token as `privy-id-token` (from the
transport's `getHeaders`). Pass `ledger` (`CantonLedgerPort`) and `parties` (`CantonPartyPort`) instead of `ledgerApi`
and `userId` to bring your own ports; every other option is the same.

Browser: create (or recover) the user's party, then a CIP-0103 provider and node-sdk's token wallet on top.

```ts
// node-sdk's browser-safe wallets entry (the ./wallets export needs @fairmint/canton-node-sdk >= 0.0.288).
import { createWallet } from "@fairmint/canton-node-sdk/wallets";
import { usePrivy } from "@privy-io/react-auth";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
  hasLinkedPrivyCantonEmbeddedWallet,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
  privyCantonEmbeddedWallets,
  type CantonPrivyUserWallet,
} from "@fairmint/canton-privy-sdk/browser";

const { user } = usePrivy();
const { createWallet: createPrivyWallet } = useCreateWallet();
const { signRawHash } = useSignRawHash();

// New users: create the Privy canton wallet once (another wallet is another key, so another party).
// `user` from this render predates the create: use the refreshed user that createWallet returns.
let currentUser = user;
if (!hasLinkedPrivyCantonEmbeddedWallet(currentUser)) {
  ({ user: currentUser } = await createPrivyWallet({ chainType: "canton" }));
}
// Privy has no wallet-list hook for extended chains: the user's linked accounts list it, with its public key.
const [privyWallet] = privyCantonEmbeddedWallets(currentUser);

const wallet: CantonPrivyUserWallet = {
  kind: "user",
  privyWallet, // { address: <Canton fingerprint>, publicKey: "00<32-byte key hex>", chainType: "canton", ... }
  signRawHash, // Privy's raw-hash signing: no Privy UI...
  appConfirm: (intent) => myConfirmDialog(intent), // ...so your dialog is the consent: true only after the user agreed
};
const transport = createCantonPrivyFetchTransport({
  url: "/api/canton",
  getHeaders,
});

// Every party of this key on the participant, before anything is signed: show them, or offer "create another".
const { parties, suggestedHint } = await listCantonPrivyParties({
  wallet,
  transport,
  // Optional (`wallet` by default). The hint is public and permanent on the ledger: an app label, never personal data.
  hintBase: "my-app",
});
const chosen = parties.find((party) => party.hostedHere)?.partyHint;

const { partyId } = await onboardCantonPrivyParty({
  wallet,
  audience: "my-app",
  transport,
  partyHint: chosen ?? suggestedHint, // an existing party is recovered without signing; a new one is created
});
const provider = await createCantonPrivyProvider({
  wallet,
  audience: "my-app",
  partyId,
  networkId: "canton:devnet",
  transport,
});
const tokenWallet = createWallet({ provider, partyId, network: "devnet" });
```

`@privy-io/react-auth`'s published types may predate `canton` in `CurveSigningChainType` (3.52.1 pins
`@privy-io/api-types` 0.25.0, which lists it from 0.27.0). The SDK types `signRawHash` and the session's
`createWallet` so Privy's hooks fit as they are; your own direct call `createWallet({ chainType: "canton" })` may need
a cast until Privy's types catch up.

What the defaults guarantee:

| Default                                             | Guarantee                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `policy.writes` required                            | Deny by default: the server answers `prepare`, `execute`, `prepareParty` and `allocateParty` only when `policy.writes(caller, op)` returns exactly `true`, so creating a party needs `writes` too. Reads (`ledgerApi`) and the party lookup (`findParty`) are not writes, unless `policy.party.onAllocated` is set: a lookup hit then records the party in your app, so `findParty` is gated and budgeted as a write. An unknown operation is refused before authentication. Every refusal the server answers itself carries `data.submitted: false`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `policy.commands` left out: `tokenStandardPolicy()` | Only node-sdk's token-wallet actions are prepared (transfer, accept/reject/withdraw a transfer offer, accept/reject a mint offer, request/cancel a burn, create/remove a transfer preapproval, release the party's own expired Canton Coin lock), each only in node-sdk's exact shape and for the caller's own party (transfer sender, burn holder, preapproval receiver and withdraw actor = the party; a transfer and a burn name their inputs). A preapproval the party already holds is refused. Only `{ allow: true }` allows: deny wins, and a throw denies.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Rate limits                                         | 120 reads and 10 writes per caller (`subject`) per minute, in a sliding window; over it is 429 with `retry-after: 60`. They apply to authenticated POSTs only, and a refused write still spends the write budget; unauthenticated floods and GETs need rate limiting at your edge. The default limiter is per instance and forgets the least recently used callers beyond 10,000, so a shared `limits.limiter` is the real control. A limiter that throws refuses (fail closed). Bodies over 4 MiB are refused before parsing (413).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Prepared-transaction hash recomputed                | The backend never signs the participant's word for the hash: it recomputes it from the prepared transaction under its hashing scheme (V2 or V3) with `@fairmint/canton-protocol/transaction` (which hashes with `@canton-network/core-tx-hashing`) and refuses a mismatch, or a transaction it cannot hash, with -32603 `submitted: false` before the app, Privy or the managed policy is asked. It also refuses an answer under another scheme than the backend's `hashingSchemeVersion`, and a transaction whose metadata acts as anyone but the party, names another command ID or synchronizer, has a `preparationTime` outside the prepare call (±5 minutes of clock skew), or, under V3, carries no `maxRecordTime` or a later one than requested. `readAs` is not in the prepared transaction, so it cannot be checked from the signed bytes: the backend always sends `readAs: []`. `execute` checks the token's transaction against the signed hash, the operation and the backend's scheme again. The transaction's nodes are not compared with the approved command: the participant is trusted for its ledger effects. |
| Party topology recomputed and bound                 | Party onboarding never signs the participant's word for the topology multi-hash: the backend reads the generated topology (one `PartyToParticipant`, proto v30 or v31, decoded strictly by `@fairmint/canton-protocol/topology`) and refuses it unless it is exactly the caller's `hint::fingerprint`, hosted only by the port's own participant (`participantId()`) with confirmation rights, with the caller's key as its only signing key; then it recomputes Canton's multi-hash from the bytes and refuses a mismatch, all with -32603 `submitted: false` before the app, Privy or the managed policy is asked. `allocateParty` checks the token's topology against the signed hash again.                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Ledger deduplication on every execute               | The backend asks the participant to deduplicate each signed command for `ttlMs` + 5 minutes, which covers the token's whole life. A replay on another instance (or after a restart) is refused by the ledger (`DUPLICATE_COMMAND`, reported as -32002), whatever that instance's replay store remembers. The built-in ledger port (over `ledgerApi`) forwards it; a custom port must.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| In-memory replay store                              | A fast first line on **one instance only**: the same operation is accepted once per process. Across instances the ledger's deduplication (above) is the guard; a custom port that cannot forward it needs a shared `replayStore`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `synchronizerId` left out                           | The participant's one connected synchronizer (`/v2/state/connected-synchronizers` for the acting party), cached for 60 seconds. None or several is -32603, not submitted: pass `synchronizerId` then.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Approval: the app's `appConfirm`                    | Privy shows no approval UI for a `canton` wallet's raw-hash signature, so `appConfirm` is required (never a silent default) and asked for every signature, after the backend prepared it, before Privy signs. False is 4001; a throw is a not-submitted failure. Only a Privy `canton` embedded wallet whose address is its key's fingerprint is accepted, and every signature is verified against the party's key before it is submitted.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Party onboarding                                    | `listCantonPrivyParties` shows the user's key's parties on this participant first (a read, no `writes`). Onboarding recovers an existing party without signing anything; otherwise creates it (which needs `writes`). Without a hint (browser) it recovers a hosted party of the key (the first by hint), else, when the participant's list is complete, creates a short one (`wallet`, or the app's `hintBase`, made unique); an incomplete list with no hosted party is read once more, then refused with `STATE_CONFLICT` (list the parties and pass `partyHint`). The managed entry requires `partyHint`. The request ID is stable, so a retry targets the same party.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `describeCantonPrivySigningIntent`                  | Every token-wallet action is shown with its amount, instrument and admin, the full counterparty, the memo or burn reference; an app's own choice is shown with the app's copy when a `describers` entry matches it; anything else is shown as raw JSON. A transaction of 2 to 8 commands shows one section per command, in order (more than 8 is refused, not submitted). Every value is shown losslessly: hidden characters, right-to-left characters, unusual whitespace and invisible line breaks are marked `\u{XXXX}` with a warning, and nothing is trimmed or cut. `details` opens with an `Action` line.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Errors and logs                                     | Short messages, a bounded `data.category` (and Canton's error ID) in every ledger failure and `integrity` on every hash or content refusal, ledger refusals mapped to their CIP-0103 codes, and the real cause only to `onError`. Only `provider.request` throws `CantonProviderError`; every other SDK call throws `CantonPrivyError`, with `outcome` and `category`. The SDK never logs, and `onError` never receives the request, its headers, its body, a binding token, a signature or the secret.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |

### Production checklist

- **Several instances.** The server's rate limiter and replay store live in one process's memory. When you run
  several instances (serverless functions, several containers), pass a shared `limits.limiter` (for example over
  Redis) and either rely on the ledger's deduplication (the built-in port over `ledgerApi` forwards it; forward
  `deduplicationPeriodMs` from your own port, and keep the participant's maximum deduplication duration, Canton's
  default 7 days, above `ttlMs` + 5 minutes, at most 24 hours + 5 minutes) or pass a shared `replayStore` (a unique-key row, Redis `SET NX` without
  expiry). A shared store is required when your port cannot forward the period, or when one participant user is not
  used for both prepare and execute.
- **Rate limits.** Every write costs your participant traffic. The defaults limit per caller `subject` (per user, not
  per IP); tune `limits.readsPerMinute` and `limits.writesPerMinute`. `allocateParty` is not deduplicated, so it is a
  write too.
- **Identity.** `authenticate` must authenticate from your session (headers), never from the request body, and the
  caller's `subject` must be a stable user ID, never a token. `policy.account` then proves the caller owns the key
  (`assertPrivyIdentityLinkedCantonKey` on the verified identity: a linked Privy `canton` embedded wallet whose address
  is the key's fingerprint).
- **Writes.** Decide who may write in `policy.writes` (a feature flag, a KYC state); the command policy still checks
  every command.
- **Secret.** One `secret` of 32+ random bytes for every instance; rotating it voids pending operations only.
- **CSP.** The page runs Privy and your wallet code: a strict `Content-Security-Policy` (`script-src` your origin and
  Privy's, no inline scripts) and `frame-ancestors` matter most: the app's dialog is the only consent, and any script in
  the page could call your `appConfirm` or Privy's `signRawHash`.
- **Organizations.** Organization wallets need the server's `organization` option and `policy.organization.actor`,
  and an explicit `replayStore`, one durable store shared by every instance: an
  unsigned intent's outcome is decided by its claim (see Organization wallets, Outcomes). Organization operations live
  up to `organization.maxTtlMs` (24 hours by default), and every
  execute asks the ledger to deduplicate for the operation's whole lifetime plus 5 minutes. The built-in ledger port
  always forwards that period, so keep the participant's maximum deduplication duration (Canton's default 7 days)
  above it, even with a shared `replayStore`: a participant whose limit is lower rejects those executes. A shared store
  adds a guard but does not replace the ledger's deduplication; replacing it takes a custom ledger port.
  Store each proposal's ticket in your database.
- **Logs.** Log `onError` events server-side; they carry the ledger's real error, which `data` deliberately does not.
  What `authenticate` throws reaches `onError` unchanged as `cause`, so make sure your auth check never throws an
  error that quotes the token.

### Security invariants

1. **Deny by default.** Server writes are off unless `policy.writes` returns exactly `true`; an unknown operation is
   refused before authentication; the command policy is the token-wallet allowlist unless the app replaces it, and only
   `{ allow: true }` allows (deny wins, a throw denies); a failed party lookup never creates a party.
2. **Every signature is approved in the app's dialog first.** `appConfirm` runs after the backend's `prepare`, with
   the exact prepared operation, and Privy is asked to sign only once it resolved true; a wallet without
   `appConfirm` is a construction error.
3. **Only Privy's `canton` embedded wallet, and only its own key.** A wallet of another chain type or wallet client
   is refused, its address must be exactly its key's Canton fingerprint, and the provider verifies each signature
   against the party's key before it reaches the backend.
4. **Recovery never signs.** `findParty` involves no approval, no signature, no Privy UI, no managed policy and no raw
   signing.
5. **Server-level refusals carry `data.submitted: false`.**
6. **No secrets in logs.** The SDK never logs; the request, its headers, its body, binding tokens, signatures and the
   secret never reach `onError` or a response. The real cause goes to `onError` only.
7. **The browser never loads server code.** `./browser`, the root entry and `internal/*` never import `./server` or
   `./server/*`. The root never reaches `@fairmint/canton-protocol/transaction` or `@canton-network/core-ledger-proto`
   (only `./server` and `./browser` may), and nothing imports the hashing library directly
   (`npm run check:boundaries`).

### Account model

The SDK serves one party per provider, and the backend checks only that the caller owns the party's key. Which parties a
Privy identity may hold is the app's choice: apiv2 allows one Canton party per Privy identity (per network), so a second
"receiver" wallet needs a second Privy user. If you allow several, keep the mapping in your own records and check it in
`policy.account`.

### The approval UI is the app's

Privy's `useSignRawHash` takes no UI options and shows no approval window, so the app's own dialog (`appConfirm`, fed
by `describeCantonPrivySigningIntent(intent).details`, or `createCantonPrivyConfirmQueue`) is the approval for every
signature, and the one to drive in end-to-end tests. Privy may still show its own MFA prompt where the app enabled MFA.

## Two kinds of Privy wallet

| `kind`   | Who holds the key                                                             | Who approves each signature                                                 | Entry      | Provider reaches the backend    |
| -------- | ----------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ---------- | ------------------------------- |
| `user`   | The user's Privy `canton` embedded wallet, in the browser                     | The user, in the app's own dialog (`appConfirm`)                            | `/browser` | Over HTTP (the fetch transport) |
| `server` | Privy (a `canton` wallet), for the app's server, under a policy and owner key | The app's policy (`PrivyServerWalletPolicy.authorize`); no user in the loop | `/server`  | In-process, with its `caller`   |

- `wallet.kind` is required by every provider and onboarding call, and checked: a missing, unknown or wrongly cased
  kind is refused with `WALLET_KIND_UNSUPPORTED`, and so is the other kind (`/browser` refuses `server`,
  `/server` refuses `user`).
- Both kinds return the same `Cip103Provider` type and run the same CIP-0103 path: backend `prepare`, the
  approval of the prepared operation (the user, or the policy), a Privy Ed25519 signature that the provider verifies,
  backend `execute`; and the same reads, `ledgerApi` and `signMessage`. So any `@fairmint/canton-node-sdk` wallet works
  on either.
- Party onboarding (topology signing) is outside CIP-0103: `onboardCantonPrivyParty` is the one other call, takes the
  same `wallet`, recovers a party that already exists without signing, and otherwise runs the same prepare, approve,
  sign, verify and submit steps.
- `isCantonPrivyProvider(value)` (root entry) is true only for a provider this SDK built, of either kind.
- Every approval comes after the backend prepared the operation, so the approver sees exactly what will be signed, and
  approval spends the prepared operation's lifetime: 5 minutes by default (`DEFAULT_PREPARED_TTL_MS`), or
  `ttlMs` on the backend up to 24 hours (CIP-0107's window for end-user CC
  transactions); raise the providers' `maxPreparedTtlMs` with it, since a provider refuses a longer-lived operation. The
  expiry is clamped to a transfer's or burn request's `executeBefore`, and to 5 minutes before a transfer's `requestedAt` turns 24 hours old (Splice 0.10.x refuses an older one). Only hashing scheme V3 signs `maxRecordTime`, so
  the backend's `hashingSchemeVersion` (on `createCantonPrivyServer`; default
  `HASHING_SCHEME_VERSION_V2`) decides the ledger's bound. Under V3 the backend sends the expiry as the prepare
  request's `maxRecordTime`, requires the prepared transaction to carry one, refuses a later one, and clamps the
  expiry to an earlier one, so the synchronizer refuses the transaction after the expiry too. Under V2 the backend
  sends no `maxRecordTime` and the binding token alone bounds the operation. An
  [organization](#organization-wallets-key-quorums) proposal asks for its own lifetime, up to the backend's
  `organization.maxTtlMs` (24 hours at most), under the same bounds.

## The app server is the Canton node

The app's server hosts every party on its participant. `createCantonPrivyServer(options)` (from `/server`) is the one
server constructor (over `ledgerApi`, or your own ledger and party ports). It returns a `CantonPrivyServer<TCaller>`:

```ts
interface CantonPrivyServer<TCaller> {
  handle(request: Request, options?: { caller?: TCaller }): Promise<Response>; // one route, GET and POST
  call(
    body: CantonPrivyRpcRequest,
    caller: TCaller,
  ): Promise<CantonPrivyRpcResponse>; // the same RPC, in process
  serverWallet(
    spec: CantonPrivyServerWalletSpec<TCaller>,
  ): CantonPrivyServerWallet<TCaller>; // a server or delegated wallet
  organization(
    spec: CantonPrivyOrganizationSpec<TCaller>,
  ): CantonPrivyOrganization<TCaller>; // an organization
}
```

A user provider reaches `handle` (or `call`) over HTTP; a server wallet and an organization call the same backend in
process, so every kind passes the identical prepare, verify and execute checks.

### `createCantonPrivyServer`

```ts
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  tokenStandardPolicy,
} from "@fairmint/canton-privy-sdk/server";

type Caller =
  | { readonly subject: string; readonly identity: VerifiedPrivyIdentity } // a signed-in user
  | { readonly subject: "server"; readonly publicKeyDer: string }; // the app's own server wallet

const server = await createCantonPrivyServer<Caller>({
  ledger, // CantonLedgerPort, below
  parties, // CantonPartyPort, below: party onboarding is offered only with it
  audience: "my-app",
  networkId: "canton:devnet",
  secret, // at least 32 bytes, shared by every instance
  authenticate: async (request) => verifySession(request), // headers only; null refuses (401)
  privy, // CantonPrivyServerWalletAdapter, for serverWallet and organization
  policy: {
    writes: (caller) => caller.subject !== "server" && isSignedIn(caller), // deny by default
    account: async (caller, claimed, op) => {
      if ("publicKeyDer" in caller) {
        return caller.publicKeyDer === claimed.publicKeyDer ? claimed : null;
      }
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      // Onboarding looks up or creates the party, so only the key's ownership is checked.
      if (op === "findParty" || op === "prepareParty" || op === "allocateParty")
        return claimed;
      return (await partyOfKey(claimed.publicKeyDer)) === claimed.partyId
        ? claimed
        : null;
    },
    commands: tokenStandardPolicy(), // the default; shown for completeness
    party: {
      allow: ({ caller, partyHint }) => mayCreate(caller, partyHint),
      onAllocated: (event) => upsertPartyRecord(event), // created, already-existed or recovered
    },
  },
});
app.all("/api/canton", (request) => server.handle(request));
```

`policy` holds every decision about a caller, evaluated in this order: `writes` → `account` → `party` /
`organization` → `commands`. Deny by default everywhere: only exactly `true` (or `{ allow: true }`) allows; anything
else, or a throw, refuses.

- `writes(caller, op)` gates `prepare`, `execute`, `prepareParty` and `allocateParty` (and `findParty` when
  `party.onAllocated` is set, since a hit then records the party) on `handle` and `call`. `() => true` lets every
  authenticated caller write; each write still passes the rest of the policy. The server-wallet and organization
  facades act in process for the app's own code and are not asked.
- `account(caller, claimed, op)` confirms the caller owns the claimed account (`{ partyId, publicKeyDer }`) and returns
  it, or null (4100). For `findParty`, `prepareParty` and `allocateParty` check key ownership only, since the party may
  not exist yet. An organization's party may come back with `organization: true` (see
  [Organization wallets](#organization-wallets-key-quorums)).
- `commands` is the command policy, `{ check(input) }`, asked once per submission with every command, at `prepare`
  and again at an organization operation's `execute` (`operation: "organization.execute"`). Its input is
  `{ operation, caller, account, commands, disclosedContracts, ledger, synchronizerId?, packageIdSelectionPreference?,
signal? }`, where `account.organization` says whether the operation is an organization's and `ledger` is a read-only
  view of the server's ledger. It answers `{ allow: true, replaceDisclosedContracts? }` (the server then hands the ledger
  the replacement instead of the caller's disclosed contracts) or `{ allow: false, code?, reason? }`: a denial is -32000
  `category: "not-allowed"` with `code` as `data.backendCode` and `reason` as `data.reason` (bounded, single line: never a
  secret); a throw is -32603; both `submitted: false`. Left out, it is `tokenStandardPolicy()`.
- `party.allow` (defaults to allow: the server already holds the party to the caller's own key), `party.allocate` and
  `party.onAllocated` are the onboarding hooks; `organization.actor` is the organization actor hook (required with the
  server's `organization` option).

- `tokenStandardPolicy({ actions, rules, burn, authorize, now })`: `actions` narrows the token wallet (for example
  without `burn.request`), `rules` adds the app's own rules, `burn` narrows burn requests, and `authorize` is a last
  async check of each command (with `caller` and the parsed `action`: a feature flag, the app's own ledger read).
  Before a `TransferPreapproval` create it reads the server's ledger (`input.ledger`) and refuses a preapproval the
  party already holds. `burn: { maxExecuteBeforeMs, requireUtcInstant }` refuses a burn whose `executeBefore` is
  further than `maxExecuteBeforeMs` from now (at most the default year), and with `requireUtcInstant: true` any
  `requestedAt` or `executeBefore` that is not a `toISOString()` UTC instant (what node-sdk sends), for example
  `{ maxExecuteBeforeMs: 8 * 24 * 60 * 60_000, requireUtcInstant: true }`. Each published rule (`TOKEN_WALLET_ACTIONS`)
  carries an `allows` predicate; an app rule can too. A rule without `allows` accepts every argument, so do not add one
  for a choice a published rule already covers.
- `allowChoices(rules)` is a policy of the listed rules alone. Both refuse any non-empty `packageIdSelectionPreference`:
  a preference can pin which vetted package version a `#pkg:Module:Entity` reference runs (canton-node-sdk wallets never
  send one); a custom policy should do the same unless it checks the package IDs. The signing intent carries both
  fields too.
- node-sdk's `reclaimLockedTokens` needs nothing more: it withdraws expired offers with the same
  `TransferInstruction_Withdraw` (DA's or Canton Coin's, with that registry's choice context; the withdrawal has no
  deadline), then releases each expired Canton Coin lock no offer names with `LockedAmulet_OwnerExpireLockV2`
  (`lock.release`): only that choice and its empty argument. Splice lets only the holding's owner (the caller,
  the sole `actAs`) exercise it, fails it before the lock's `expiresAt`, and its only effect is the owner's same
  Canton Coin, unlocked. The holders' `LockedAmulet_UnlockV2` and the deprecated V1 choice stay refused. With
  `knownContracts.holdings` (node-sdk's `WalletState.holdings`) the approval shows the amount and when the lock
  expired.
- `parseCantonTokenCommand(command)` (root entry) reads a command back as a `CantonTokenCommand`, `{ action, ... }`
  with its amount, parties and instrument (a transfer also with its `standard`), or null: the same reader the rules
  and the describer use. The action names (`CantonTokenAction`) and the lists `CNTN_TOKEN_ACTIONS` and
  `DEFAULT_TOKEN_ACTIONS` are root exports.

`handle(request, { caller? })`:

- `GET` answers `{ protocol, version, audience, networkId, onboarding }` to an authenticated caller (no secrets), so
  the browser can build its provider. `POST` takes one wire call. Any other method is 405 (`allow: GET, POST`).
- A POST is checked in this order: body size (413, `limits.maxBodyBytes`, default 4 MiB, at most 16 MiB), JSON content
  type (415), JSON (400, -32700), a known operation (404, -32601, before authentication and budgets), the caller (401,
  4100), the caller's rate limit (429, -32005, `retry-after: 60`, `data.retryAfterMs: 60000`; a throwing limiter is
  503), `policy.writes` (400, -32000 `not-allowed`; a throwing `writes` is 500, -32603), then the backend, whose own
  errors keep their codes and `submitted` meaning. A refused write therefore still spends the write budget.
- The caller is `options.caller` when given (an app that authenticated the request itself), else `authenticate`'s
  answer; without either the request is 401. `authenticate` reads headers only (the body is already read) and returns
  the caller or null; what it throws reaches `onError` as `cause`, so it must not quote the token.
- `subjectOf(caller)` names the caller: the rate-limit key and `onError`'s `subject`. It defaults to `caller.subject`
  when the caller is an object with a string `subject`; `handle` refuses a caller it cannot name (401).

`call(body, caller, { signal? })` is the same RPC for an app with its own transport: the operations a caller may send
(every op but `organizationAction`), `policy.writes`, then the backend. The HTTP checks and the rate limit do not apply.

Options:

- `networkId` is the `networkId` the browser provider takes (`canton:<name>`), and `GET` answers it.
- `parties` turns party onboarding on (`listParties`, `findParty`, `prepareParty`, `allocateParty`); without it those
  ops answer -32601. The port must implement both `findParty` and `listParties`. `listParties` is a read with no
  `writes` gate: it answers the caller's own key's parties only.
- `policy.party.allocate(input)` wraps the ledger allocation of `allocateParty` with your critical section. It
  receives `{ caller, account, partyId, partyHint, signal?, allocate }` once the signed topology is verified: lock,
  recheck your rules, `await input.allocate()`, persist. Throw `CantonPrivyPartyRefusedError` before `allocate()` to
  refuse (-32000 "Party not allowed.", `submitted: false`); any other throw before it, or returning without calling it,
  is -32603, `submitted: false`. Once `allocate()` was called, every failure is -32002 (outcome unknown: the party may
  exist).

  ```ts
  party: {
    allocate: async ({ caller, partyId, allocate }) => {
      await db.transaction(async (tx) => {
        await tx.lockUser(caller.subject);
        if ((await tx.countParties(caller.subject)) >= 3) {
          throw new CantonPrivyPartyRefusedError(); // nothing reached the ledger
        }
        await allocate();
        await tx.upsertParty(caller.subject, partyId);
      });
    },
  },
  ```

- To refuse a party with a reason the browser can show, throw `new CantonPrivyPartyRefusedError(message, { reason })`
  from `policy.party.allow` or from `policy.party.allocate` before it calls `allocate()`. The answer stays -32000
  "Party not allowed." with `data.category: "not-allowed"`, and carries `reason` as `data.reason`; the browser's
  `CantonPrivyError` (from onboarding) or `CantonProviderError` (from `provider.request`) surfaces it as
  `error.reason`. `message` stays on the server (`onError`'s cause). The reason is the app's own code or sentence, safe
  to show the caller; one that is empty, multi-line or over 300 characters is left out.
- `privy` is Privy's server-wallet API (`CantonPrivyServerWalletAdapter`), for `serverWallet` and `organization`;
  a server wallet's spec never carries its own adapter.
- `organization: { keyQuorum, maxTtlMs?, maxPartyTtlMs? }` turns organization wallets on (with `policy.organization.actor`
  and a shared `replayStore`); see [Organization wallets](#organization-wallets-key-quorums).
- `limits.limiter` takes a shared `CantonPrivyRateLimiter` (`consume({ key, kind, limit, windowMs })`);
  `createInMemoryCantonPrivyRateLimiter({ maxTrackedKeys })` is the default (a sliding window per key, least recently
  used keys forgotten beyond 10,000, so a caller with many subjects can reset its own budget: on several instances, or
  where that matters, a shared limiter is the real control).
- `replayStore`, `synchronizerId`, `ttlMs`, `hashingSchemeVersion`, `maxPageSize` and `now`: see the defaults table.
  `onError(event)` never receives the caller (it often holds a token), only its `subject`.
- With `ledgerApi` and `userId`, the server builds `ledger` and, unless `parties` is false or its own port, `parties`
  over that client as `userId` ([Ledger clients](docs/ledger-clients.md)). Without `synchronizerId`, the ledger port
  looks the synchronizer up for the acting party.

The built-in ports post the interactive prepare and `executeAndWait` themselves, generate the topology, allocate (an
existing party is confirmed with the lookup and reported `already-existed`) and look the party up
(`GET /v2/parties/{party}`). The allocation names `userId`, so the participant grants that user `CanActAs` on the new
party (Canton grants no one any rights by default). A party that already existed keeps the rights it has: if that user
cannot act or execute as it, a participant admin grants `CanActAs` (or `CanExecuteAs`). To write your own ports instead,
map them onto your client:

- `prepareSubmission` → `prepareExternalTransaction` with one fixed participant `userId` (the same for execute, or
  command deduplication breaks), `actAs: [partyId]`, `readAs: []`, and the input's `hashingSchemeVersion` (never a
  scheme of the port's own: an answer under another scheme is refused); forward `maxRecordTime`, which the input
  carries under V3 only (required there, absent under V2); return the transaction unchanged, the base64
  `preparedTransactionHash` as hex and the scheme it was hashed under. The backend recomputes the hash from the
  transaction (`verifyPreparedTransaction`, `@fairmint/canton-protocol/transaction`) and refuses a mismatch with -32603 before anything is signed, as it
  does a transaction for another party, command ID or synchronizer, one whose `preparationTime` is outside the prepare
  call (±5 minutes), and, under V3, one without the `maxRecordTime` or with a later one (the participant may set it
  earlier, never later).
- `executeSubmissionAndWait` → `executeExternalTransactionAndWait` with `partySignatures` `{ party, signatures: [{
signature, signedBy: publicKeyFingerprint, format: "SIGNATURE_FORMAT_RAW", signingAlgorithmSpec:
"SIGNING_ALGORITHM_SPEC_ED25519" }] }` and **`deduplicationPeriod: { DeduplicationDuration: { value: { seconds:
Math.floor(ms / 1000), nanos: (ms % 1000) * 1_000_000 } } }`** (node-sdk's default is 30 seconds, shorter than a token's life, so a
  replay on another instance would run). Throw `{ code: -32003, message }` when the ledger rejected it, or let the
  client's error through: the backend classifies it, and a `DUPLICATE_COMMAND` is -32002, never -32003.
- `read` → the app's authenticated request to the constant resource it receives, with the body it receives. Throw the
  HTTP error with its `status`: 404, 405 and 501 become 4200, so node-sdk falls back from the paged read to the
  unpaged one (Canton 3.5 serves the paged read as GET only); 429 becomes -32005. Or throw `{ code }` with a CIP-0103
  code.
- `CantonPartyPort.participantId()` → the participant's unique identifier, `name::1220…` (`GET
/v2/parties/participant-id`, without a `PAR::` prefix): the only participant a topology may host the party on.
- `CantonPartyPort.generateTopology` → `generateExternalPartyTopology` for the DER key; return its `partyId`,
  the multi-hash as hex and the topology transactions, unchanged. The backend reads the transactions, refuses anything
  but exactly one `PartyToParticipant` for this party, on `participantId()` alone with confirmation rights, with this
  key alone (Canton 3.4 and later generate exactly that; the three-transaction shape of Canton 3.3 is refused),
  recomputes the multi-hash from the bytes and refuses a mismatch with -32603 before anything is signed. `allocate` →
  `allocateExternalParty` with the signed multi-hash (the backend's own); report a party that already existed as `already-existed`, including for a repeat of the same signed
  topology and `submissionId`. `allocate` also receives `partyHint`, the DER `publicKeyDer` and the signed
  `multiHashHex`, so an existing allocation pipeline can re-check the party against the key and the multi-hash.
- `CantonPartyPort.findParty({ partyId, ... })` (required) answers `{ exists, hostedHere? }` for the exact
  party ID (`GET /v2/parties/{party}`).
- `CantonPartyPort.listParties({ publicKeyFingerprint, ... })` (required) answers every party on this
  participant whose namespace is the key's fingerprint, bounded in pages and time (`complete: false` when it stopped
  early).
- `connectedSynchronizers()` (optional) returns the participant's connected synchronizer IDs.

What the backend enforces, and what the app must add:

- Every call carries the account it acts as; `policy.account` must prove the caller owns it. The backend also checks
  the party's namespace is the key's fingerprint.
- `prepare` acts as that party only, after `policy.commands` allows the command (deny by default; -32000 otherwise).
  Writes cannot move assets without the party's signature; the risks are traffic the app's participant pays for (add
  rate limits) and unattended signing (an `appConfirm` that answers true without asking, and every managed wallet).
- `execute` and `allocateParty` accept only the party's own prepared operation, with a valid signature and an
  unexpired binding token. `execute` accepts each operation once: the replay store's claims are permanent, since the
  signature covers only the payload, and the same payload for the same party and purpose is the same operation under
  any request ID. The in-memory store protects one process only; across instances the ledger refuses the replay,
  since every execute carries a deduplication period covering the token's life (`ttlMs` +
  a 5-minute margin) and a replay is the same command ID, participant user and party. `allocateParty` is not claimed: allocating the same
  party again is harmless, and the same topology may get the same multi-hash (so the same operation), so a repeat
  reaches `allocate`, which must be idempotent and report `already-existed`. Because repeats are not deduplicated,
  one prepared and signed topology can reach `allocate` as often as the caller sends it until its binding token
  expires, so rate-limit `allocateParty` per account as well as `prepare`.
- `ledgerApi` forwards only `GET /v2/state/ledger-end` and `POST /v2/state/active-contracts-page` and
  `/v2/state/active-contracts`, with a rebuilt body filtered to the caller's party alone. This check is the only tenant
  isolation: the participant user usually reads every party it hosts. Every active-contracts read names
  `activeAtOffset`; pages are capped by `maxPageSize` (default 1000), and the unpaged read (node-sdk's fallback) by
  the participant's `http-list-max-elements-limit`, so keep that limit at its default for this participant user.
- A command is at most 256 KiB of JSON and 64 levels deep; disclosed contracts are at most 100, each names its
  `contractId` (the approval shows it), and their `createdEventBlob`s are 2 MiB together.
- The binding token is MAC'd, not encrypted: it carries the prepared transaction to the browser, which may see what it
  signs. The backend puts no secrets in it.

## User wallets (browser)

```ts
import { createWallet } from "@fairmint/canton-node-sdk/wallets";
import { useSignRawHash } from "@privy-io/react-auth/extended-chains";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty,
  privyCantonEmbeddedWallets,
  type Cip103Provider,
} from "@fairmint/canton-privy-sdk/browser";

const { signRawHash } = useSignRawHash();
const [privyWallet] = privyCantonEmbeddedWallets(user); // usePrivy().user: its linked canton embedded wallet
const wallet = {
  kind: "user",
  privyWallet, // address = the key's Canton fingerprint; publicKey = "00" + the 32-byte key, hex
  signRawHash,
  appConfirm: (intent) => myConfirmDialog(intent), // required: the only consent to every signature
} as const;
const transport = createCantonPrivyFetchTransport({
  url: "/api/canton",
  getHeaders,
});

// Once per user (and safe to repeat): recover the party, or create it (the user approves the topology).
const { partyId } = await onboardCantonPrivyParty({
  wallet,
  audience: "my-app",
  transport,
});

// The provider is async; useMemo cannot await, so create it in an effect and keep it in state.
const [provider, setProvider] = useState<Cip103Provider | null>(null);
useEffect(() => {
  let cancelled = false;
  void createCantonPrivyProvider({
    wallet,
    audience: "my-app",
    partyId,
    networkId: "canton:devnet",
    transport,
  }).then((created) => {
    if (!cancelled) setProvider(created);
  });
  return () => {
    cancelled = true;
  };
}, [privyWallet, partyId]);

// Once the provider is in state:
const tokenWallet = createWallet({ provider, partyId, network: "devnet" });
await tokenWallet.acceptMintOffer(mintOfferCid);
```

### The Privy canton wallet

- `privyWallet` is the user's Privy `canton` embedded wallet as `usePrivy().user.linkedAccounts` lists it
  (`privyCantonEmbeddedWallets(user)`; Privy has no wallet-list hook for extended chains). It must carry `publicKey`
  (Privy's `00` and the 32-byte key, hex; `0x`-prefixed or the raw 32 bytes are read too): the address is only the
  key's fingerprint. The address must equal the key's fingerprint (`fingerprintEd25519PublicKey(key)` from
  `@fairmint/canton-protocol/party`) exactly
  (`WALLET_PUBLIC_KEY_MISMATCH` otherwise), and a wallet whose `chainType` is not `canton` or whose `walletClientType`
  is not `privy` is refused (`INVALID_SIGNING_REQUEST`). `privyCantonWalletPublicKeyDer(wallet)` (root) is that
  check.
- Create the wallet once with `useCreateWallet().createWallet({ chainType: "canton" })` from
  `@privy-io/react-auth/extended-chains`. `hasLinkedPrivyCantonEmbeddedWallet(user)` says whether the user already has one
  (another wallet is another key, so another party); `pickPrivyCantonWallet(wallets)` picks the first Privy canton
  wallet and never one of another chain or client.
- `signRawHash` is `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains`. The provider calls it
  with `{ address, chainType: "canton", hash: "0x<hex>" }`: the prepared transaction hash, the topology multi-hash, or
  a message's UTF-8 bytes, unchanged. It expects `{ signature: "0x<128 hex>" }` and verifies it against the party's
  key before anything reaches the backend (a wrong or malformed signature is refused, nothing submitted).

### Approval

Privy shows no approval UI for a raw-hash signature, so the app's own dialog is the consent to every signature.

- `appConfirm(intent, { signal })` is required. It runs once the backend prepared the operation, with the
  `CantonPrivySigningIntent` (the prepared operation for a transaction or a party, or the message), and resolves true
  only after the user agreed; false is 4001. Any other value (`undefined`, `"true"`, 1) or a throw is the app failing,
  a not-submitted failure (-32000, or `PRIVY_SIGNING_FAILED` in onboarding), never 4001. Privy is asked to sign only
  after it resolved exactly true. `appConfirm: async () => true` lets any script in the page sign unattended.
- For the dialog, `describeCantonPrivySigningIntent(intent, { knownContracts })` returns `details` and the same lines
  as `lines: [label, value][]`, and `createCantonPrivyConfirmQueue` queues one dialog at a time. Show every value in
  full: this dialog is the only consent.
- `describers` (`CantonChoiceDescriber[]`: `templateId` as a `#package-name:Module:Entity` reference or
  `{ packageId, module, entity }`, `choice`, `describe(argument)`) lets the app describe its own choices. A describer
  applies only to an `ExerciseCommand` whose template and choice match exactly (a package-name reference is not
  resolved to a package id, nor the reverse) and that the SDK would otherwise show as raw JSON: token actions, Splice and
  DA Utility Registry modules and token-standard interface choices are reserved, so an app cannot relabel a token
  transfer. The first matching describer with a `describe` is used, so an `allowChoices` rules array can be passed as
  is. Its prompt must have a plain single-line `title` and `buttonText`, a `description`, and at most 32 `details`
  whose labels are ASCII words separated by single spaces, ending in a letter or digit, and not starting with a label
  the SDK writes itself (`Action`, `Warning`, `Party`, `Message`, `Expires`, `Synchronizer`, `Package preference`,
  `Disclosed contracts`, `Command`, `Summary`, `JSON`, `Template`, `Choice`, `Contract`, `Not described`; compared
  without case or punctuation). Every value is shown losslessly, and the SDK adds the `Template`, `Choice` and
  `Contract` lines. A describer that throws or returns an invalid prompt is not used, not partly: the command is shown
  as raw JSON.
- A transaction of several commands (2 to 8; more is refused with `INVALID_SIGNING_REQUEST`, not submitted) shows one
  section per command, in order: a `Command i of n` line with the command's title (or `Not described (raw command)`),
  then its `Summary` and details, or its `JSON`. This replaces the single raw `Commands` line earlier versions showed.
- `onboardCantonPrivyParty` takes the same wallet, so the same dialog approves the party topology.
- `createCantonPrivyUserWallet({ privyWallet, signRawHash, appConfirm, signingTimeoutMs? })` builds the wallet
  object with its `kind`.
- Declines are recognized by code, never by message. Privy's only UI on `signRawHash` is MFA (when the wallet has it):
  the user cancelling it is a decline (4001), detected from Privy's codes: `@privy-io/js-sdk-core`'s `mfa_canceled`
  (enrollment) and `@privy-io/react-auth`'s client error "MFA canceled" (verification). A numeric 4001 thrown by an app
  that wraps `signRawHash` behind its own prompt is a decline too. Every other Privy error is a failure with
  `outcome: "not-submitted"`, even when its message reads like a decline, and keeps a code of its own when Privy names
  one: `mfa_required` or `missing_mfa_enrollment` is `PRIVY_MFA_REQUIRED`; a failed or timed-out MFA verification
  (`missing_or_invalid_mfa`, `mfa_timeout`, retryable; `mfa_verification_max_attempts_reached`, not retryable) is
  `PRIVY_MFA_FAILED`; `policy_violation` is `PRIVY_POLICY_DENIED`; `too_many_requests` or HTTP 429 is
  `PRIVY_RATE_LIMITED`, retryable, with `retryAfterMs` when Privy gave one. Onboarding throws those codes. Through the
  provider each is -32000 (transaction or message) with the code as `data.backendCode` and `data.retryable`, a rate
  limit also with `category: "rate-limited"`, and `toCantonPrivyError` restores the code and `retryable`. Anything
  else ("Wallet not found", unknown errors) is -32000 for a transaction, -32603 for a message, `PRIVY_SIGNING_FAILED`
  in onboarding. In onboarding, `safeContext.declinedIn` says where the user declined
  (`app-confirm`, `privy-mfa`, or `app-sign-wrapper` for the app's own prompt around `signRawHash` rejecting with 4001).
- A decline is not a failure: `isCantonPrivyUserRejection(error)` (root) is true for the provider's 4001 (the app's
  confirm resolved false, or the user cancelled Privy's MFA step) and onboarding's `USER_REJECTED`, and false for a
  managed policy denial or anything else. No message matching is needed.

### Party onboarding and recovery

Know what the key controls before onboarding. `listCantonPrivyParties({ wallet, transport, hintBase?, signal? })`
(browser) asks the backend's `listParties` for every party whose namespace is the key's fingerprint **that this
participant knows**, and answers `{ parties: [{ partyId, partyHint, hostedHere }], complete, suggestedHint }`. Parties
of the same key on other participants are not visible. Nothing is approved, signed, submitted or recorded: listing never
calls `findParty`, which records the party on a server with `onAllocated`. Show `parties` as "found" (only `hostedHere`
ones can be used here), and offer "create another" with `suggestedHint`: short and readable (`hintBase` reduced to
`a-z0-9-`, at most 24 characters, else `wallet`), with `-2`, `-3`, ... appended to avoid the hints found. A party ID
already carries the key's fingerprint, so the hint only has to be unique among that key's parties.
`suggestCantonPrivyPartyHint({ base, taken })` (root) is the same rule. This naming policy (and the 40-character,
URL-safe check below) is this package's, ported from node-sdk's `hints.ts`, not Canton's: Canton itself accepts any
hint of at most 185 Daml-LF Party characters without `::` (`isPartyHint` in `@fairmint/canton-protocol/party`).

For an app's own party picker, the `/browser` entry has pure helpers that return codes, never UI text:

- `validateCantonPrivyPartyHint(hint, taken?)` checks a hint the user typed
  for a **new** party: `null`, or `"empty"`,
  `"too-long"` (over 40), `"charset"` (a letter or digit, then letters, digits, `-` and `_`) or `"taken"`. Existing
  parties may have longer hints (made by other tools): recover those by their own hint, unchecked.
- `cantonPrivyPartyChoices({ parties, publicKeyFingerprint, currentPartyId?, partyPolicy? })` turns the list into rows
  with `current`, `stored`, `listed` and `blocker` (`"not-hosted"` or null). `partyPolicy: { storedPartyId,
choiceBlocker }` is what the app's server knows: the party it stored for the user (added as an unlisted row when a
  list cut short left it out; one of another key is ignored), and why it would refuse a new choice now.
- `preferredCantonPrivyParty({ parties, publicKeyFingerprint, rememberedHint?, partyPolicy? })` is the party a
  returning visit recovers without asking: the stored one, else the remembered hint, when hosted here; else null.
- `cantonPrivyCreatePartyBlocker({ hint, choices, partyPolicy? })` is why "create" waits: `"policy"` while
  `choiceBlocker` is set (show the app's own words), else the hint's code.

In the browser, `privyCantonEmbeddedWallets(user)` lists the user's Privy canton embedded wallets,
`pickPrivyCantonWallet(wallets)` picks the first, and `hasLinkedPrivyCantonEmbeddedWallet(user)` says whether the Privy user
already has one, so a wallet missing from a list that is still loading is waited for rather than created.

The hint is part of the party ID, which is **public and permanent** on the Canton ledger: every counterparty, Scan and
explorers see it, and it can never be changed or removed. Use an app label (`"my-app"`) or a nickname the user picks
for `hintBase` and `partyHint`, never a display name, an email (or its local part) or other personal data.

Party discovery itself is `@fairmint/canton-protocol`'s (`/party`, browser-safe: the fingerprint, party IDs,
`discoverExternalParties` over callbacks and its `CantonProtocolError`), so the core needs no Canton client. Nothing in
it is Privy-specific, so this package only turns the Privy wallet into its Ed25519 key. The backend's `listParties` runs `discoverExternalParties` over the port, and the built-in party port's directory
pages `GET /v2/parties` and keeps the `::<fingerprint>` parties. The
participant API has no namespace filter, so this reads the participant's whole party store: one complete scan answers
every key for `listCacheMs` (30 s by default; concurrent calls share it, and parties the port allocates are added at
once). An incomplete scan is never cached: the callers sharing it get it, and the next call (onboarding's rescan
included) scans again. A scan
is bounded: `listPageSize` 1000, `listMaxPages` 10, `listTimeoutMs` 10 s by default, a stalled page included (it is
aborted at the deadline). So at the defaults one scan costs at most 10 participant requests, plus at most 9 exact
lookups per `listParties` when the list is incomplete; `listParties` is charged to the read budget (120 per caller per
minute). When a bound stops a scan, `complete` is false, and the backend then looks up exactly the hints the browser
asked for (at most 8). The browser asks for the suggestions in batches of 4 (`wallet` to
`wallet-4`, then `wallet-5` to `wallet-8`, ...), so `suggestedHint` is always a hint the backend checked; with none
confirmed free after 16, `listCantonPrivyParties` throws `STATE_CONFLICT` (pass `partyHint`). The lookups stop when
the request's signal aborts. the server's `parties` port must implement both `listParties` and `findParty`; construction
refuses a port without either. A listing failure, -32601, 4100 and 4200 included, is thrown (not submitted), never
replaced by a default.

Default onboarding creates a new party only when the list is complete. When it is incomplete and shows no hosted party
of the key (another may exist beyond it), onboarding reads the list once more; a hosted party found then is recovered,
and a list complete then creates under its suggestion. Still incomplete with none hosted, it rejects with
`STATE_CONFLICT` (retryable; the message names no key, hint or party) before anything is prepared, approved or signed:
list the parties (`listCantonPrivyParties`) and pass `partyHint`. A hosted party found in an incomplete list is
recovered, even when no free suggestion could be confirmed.

`onboardCantonPrivyParty` (both entries) is idempotent and recovers before it creates:

1. It asks the backend for the exact party `partyHint::fingerprint` of the wallet's key (`findParty`). The backend
   checks the account like `prepareParty` (the namespace is the key's fingerprint, and `policy.account` ties the key to
   the caller), so an existing party with that ID is the caller's.
2. Found: the result is `{ outcome: "recovered", recovered: true }`, with no approval, no signature, no Privy UI, no
   managed policy call and no raw signing. There is no `receipt`, since nothing was submitted.
3. Not found: prepare, approve, sign and allocate as before; the result has `recovered: false`, `outcome` `created` or
   `already-existed`, and the `receipt`. `created` is reported at most once per party, as the backend saw it.
4. A lookup failure (-32601 included) is thrown (not submitted) and never followed by a creation.

Pass the `partyHint` the user chose. Left out (browser), onboarding reads `listParties` and recovers a party this
participant hosts (the first by hint), or, when the list is complete, creates a new one under the suggested short hint
(`hintBase`, else `wallet`). With several hosted parties the pick is deterministic but silent: apps that let the user
choose call `listCantonPrivyParties` and pass `partyHint`.

**The party ID is not derivable from the key alone.** A browser-onboarded party may be `wallet::<fp>` or
`wallet-2::<fp>`: store the `partyId` onboarding returns, or list it again.
`buildExternalPartyId` from `@fairmint/canton-protocol/party` gives the ID for a known hint; the hint is required. The managed (`/server`)
`onboardCantonPrivyParty` requires `partyHint` too: a managed wallet has no user to choose or list for, so the app names
its party (an app label such as `"treasury"`). Without it, or with a hint the party ID would refuse (other than ASCII
letters, digits, spaces, `:`, `-` and `_`, a `::`, a trailing `:`, or longer than 185 characters, which would take the
party ID past 255), onboarding is `INVALID_SIGNING_REQUEST` before any Privy, policy or ledger call, so before a
wallet is looked up or created.

`requestId` defaults to a stable ID of the audience and the party, so every retry targets the same party with the same
request. A retry after a lost answer recovers the party, or gets `already-existed` from the allocation.

On the server, `policy.party.onAllocated(event)` stores the app's own record: it is awaited and called for every
allocated party (`created`, `already-existed`, `recovered: false`) and every party `findParty` finds (`recovered`,
`recovered: true`), with `caller`, `account`, `partyId` and `partyHint`. It may run more than once for the same party, so
make it an upsert. If it throws after an allocation, the answer is -32603 with `data.partyId` (the provider reports it
as -32002 with the party): onboard again to recover the party and call it again. A party that exists but is not hosted
on this participant (`hostedHere: false`) is refused with -32000 `not-allowed`.

### Framework-free setup session

`createCantonPrivySession` wraps the steps above (wallet, `listCantonPrivyParties`, `onboardCantonPrivyParty`,
`createCantonPrivyProvider`) in one controller with `subscribe` and `getSnapshot`, so a page
renders a snapshot of codes and calls actions. It imports no framework; in React,
`useSyncExternalStore(session.subscribe, session.getSnapshot)`.

```ts
import {
  createCantonPrivyConfirmQueue,
  createCantonPrivyFetchTransport,
  createCantonPrivySession,
  createPrivyIdentityTokenReader,
} from "@fairmint/canton-privy-sdk/browser";

// Privy's identity token for getHeaders, read through refs to the hook outputs.
const identityToken = createPrivyIdentityTokenReader({
  current: () => identityTokenRef.current, // useIdentityToken().identityToken
  fetch: getIdentityToken, // from @privy-io/react-auth
  userId: () => userRef.current?.id ?? null, // usePrivy().user
});
const confirmQueue = createCantonPrivyConfirmQueue({
  knownContracts: () => walletStateRef.current,
});
// One session per backend: dispose it and create another when the backend changes.
const session = createCantonPrivySession({
  transport: ({ purpose, signal }) =>
    createCantonPrivyFetchTransport({ url: "/api/canton", signal, getHeaders }),
  loadContext: async (signal) => {
    const answer = await fetchMySession(signal); // the app's own route
    return {
      audience: answer.audience,
      networkId: answer.networkId,
      partyPolicy: {
        storedPartyId: answer.storedPartyId,
        choiceBlocker: answer.choiceBlocker,
      },
    };
  },
  confirm: confirmQueue.confirm, // the only consent: Privy shows no UI for a canton raw-hash signature
  storageKey: "my-app.canton-wallet",
  // The session tells the reader of every login, logout and user change it sees through update().
  identityTokenReader: identityToken,
});

// Each render: Privy's hook outputs. The wallets are the user's linked canton embedded wallets
// (privyCantonEmbeddedWallets(user)) unless you pass `wallets` (and `walletsReady`, which defaults to `ready`).
session.update({
  ready, // usePrivy()
  authenticated,
  user,
  signRawHash, // useSignRawHash() from @privy-io/react-auth/extended-chains
  createWallet, // useCreateWallet() from @privy-io/react-auth/extended-chains: called with { chainType: "canton" }
});

// Then, by snapshot.phase: login → wallet (createWallet / setWallet) → load → choose-party (choose / create) → ready.
await session.load({ recoverPreferred: true });
```

The approval dialog renders `confirmQueue.getSnapshot()` and answers the request it rendered by its `id`. A settle
for any other id (a request that was answered, aborted or disposed meanwhile) does nothing, so a late click from a
closed request never answers the next one. Two rules keep the id bound to what the user read:

- Take the id from the snapshot the dialog rendered (its props or the render's closure). Never read
  `confirmQueue.getSnapshot()` inside the click handler: that is whatever request is open when the click lands.
- Never reuse armed buttons across requests. An abort can close request A and open B in the same tick, so a click
  aimed at A could land on B's dialog. Key the dialog by `request.id` (a new request remounts it) and arm its buttons
  only after a short delay.

```tsx
function ConfirmHost() {
  const request = useSyncExternalStore(
    confirmQueue.subscribe,
    confirmQueue.getSnapshot,
  );
  // A new request remounts the dialog, so its buttons start disarmed.
  return request ? <ConfirmDialog key={request.id} request={request} /> : null;
}

function ConfirmDialog({ request }: { request: CantonPrivyConfirmRequest }) {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setArmed(true), 500);
    return () => clearTimeout(timer);
  }, []);
  // Both buttons answer this rendered request's id. Show the title and every line in full.
  return (
    <dialog open>
      <h2>{request.title}</h2>
      <dl>
        {request.lines.map(([label, value], index) => (
          <Fragment key={index}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </Fragment>
        ))}
      </dl>
      <button onClick={() => confirmQueue.settle(request.id, false)}>
        Decline
      </button>
      <button
        disabled={!armed}
        onClick={() => confirmQueue.settle(request.id, true)}
      >
        Approve
      </button>
    </dialog>
  );
}
```

Every action answers `{ status: "done" | "failed" | "superseded" }` or `{ status: "refused", reason }`; a failure is
kept as `snapshot.error { phase, error }` (a party refusal keeps its `reason`). `session.asWalletOption()` hands the
session to `@fairmint/canton-node-sdk/wallets`' connector as a live option. `createPrivyIdentityTokenReader` reads
Privy's identity token for the app's `getHeaders` without refetching the user on every call.

The reader needs to hear of every Privy user change. Privy's `getIdentityToken` answers for whichever session exists
while it runs, and sampling `userId` at each read misses a change that comes and goes between reads (A -> B -> A):
a fetch that ran under B would answer A. Pass the reader to `createCantonPrivySession` as `identityTokenReader` (the
session calls `reader.userChanged(id)` at every login, logout and user `id` change it sees, so pass `user` with its
`id` to `update()`), or, when the app uses the reader without the session, call it from the app's user-change effect
with the new user's id:

```ts
useEffect(
  () => identityToken.userChanged(user?.id ?? null),
  [authenticated, user?.id],
);
```

Once the app has called `userChanged` with an id, the reader takes the user from those calls only and does not sample
`userId`: the app's ref can lag the call, and a lagging sample would count the old user as a new change and drop the
new user's fetch. A call naming another user than the last call discards every pending fetch (its callers get null and
nobody is marked as having no token) and clears the "no token" mark, and the next read fetches afresh. Null (after a
logout) counts as a user, so a logout then a login of the same user are two changes; the first call and a call with no
id always count. A repeated call naming the same user changes nothing, so a read's fetch started after the first call
keeps answering. A read that started just before a change gets null; a later read fetches in the new session. Before
the first call, and while the last call gave no id, the reader samples `userId` at each read, so an id that arrives
after an id-less login starts that user's own session (the session pushes it too). A fetch's end never records a
change. Only a fetch that resolves with no token marks the user; a rejected fetch (a 429, a network blip) answers null
and is retried on the next read. `timeoutMs` must be a whole number of milliseconds from 1 to 2147483647; anything
else throws `INVALID_SIGNING_REQUEST`.

The create hold starts when `createWallet()` calls Privy's create, not when it answers. While it is on, `walletStep`
is `unlisted` (never `create`) and another `createWallet()` is refused `wallet-exists` without calling Privy. Once
Privy answers, the session selects the new wallet and holds it until Privy lists it. After that, the hold lasts until
logout or another user: no list that leaves the wallet out ends it, whether empty or still carrying external wallets,
so a list Privy has not caught up with (and `linkedAccounts` not updated yet) never offers a second create.
`createWallet()` is also refused while an embedded wallet is selected or held, whenever Privy lists an embedded
wallet, whatever is selected (an external wallet, or nothing), and whenever `linkedAccounts` links one. These are read
from the current state only: the session remembers no wallet across renders to block a create, because Privy itself
enforces one embedded wallet per user. The session calls Privy's extended-chains `createWallet({ chainType: "canton" })`
(pass `useCreateWallet().createWallet` unwrapped). If Privy refuses it for a user who has one ("User already has an
embedded wallet.", or the code `embedded_wallet_already_exists`), `createWallet()` answers that refusal
`wallet-exists` (not `failed`), releases its hold and selects the wallet once Privy lists it. After a later login in the page (after a logout, or another user `id`), Privy's list may
still show the previous user's wallet for any number of renders, alone or beside the new user's own. For the page's
lifetime the session records each embedded wallet's owner: the login (its `id`, or that login alone when it has none)
on whose ready list it appeared while not another owner's, or that created it. An embedded wallet recorded for another
owner is never auto-selected, never held over an empty or loading list and does not block the current user's create,
unless the current user's `linkedAccounts` links its address (which also records it for them). Auto-select picks among
the other wallets, a linked embedded one first, so the `select` step may list the previous user's wallet with nothing
selected until Privy catches up. A user returning with the same `id` gets their own wallet again; the page's first
login and unrecorded wallets are never excluded. `setWallet()` may still pick an excluded wallet (the user's choice);
it is kept while listed, not held over an empty list. The rule is id-based: while Privy's first states after a logout
still carry the old user object, or carry no `id`, it cannot tell the users apart, and a wallet recorded for the wrong user in that window stays excluded for the other one until `linkedAccounts` links it, and an in-place switch
whose first states carry no `id` is taken for the same user until an `id` arrives (a known gap). Privy itself still
refuses a real second wallet (`wallet-exists`). A create that settles after a logout or another user selects nothing for the next user. While Privy's wallet list is not
ready (`walletStep` `loading`), which may still bring the user's embedded wallet, `createWallet()` is refused
`not-ready`. Both refusals are checked again when the write latch runs the step. A selected external wallet does not
block it by itself: with no embedded wallet listed, the embedded wallet is created beside it and then selected. While
the create runs, `update()` leaves the selection alone; once the step ends (or a logout or another user supersedes
it), the session selects as usual, so a wallet Privy listed meanwhile is picked without another `update()`. An
external wallet held over an empty list does not block a create either.

`setWallet` (another wallet, or none) moves only the selection and keeps the hold. A create a wallet change superseded
keeps holding while Privy still runs it, for at most 60 seconds after the supersession, and then `create` is offered
again; a late answer still records the wallet and the hold returns. A create Privy rejects (or that throws) releases
the hold. Logout ends every hold, and so does another user `id` seen by `update()`, which the session handles like a
logout: a same-user login is offered `create` until Privy lists the wallet again.

## Server wallets

`npm install @privy-io/node` (0.42.x, the first release with the `canton` chain type). Configure Privy first:
[Privy setup](docs/privy-setup.md) (the app's authorization key, a `canton` policy, webhooks).

```ts
import { createWallet } from "@fairmint/canton-node-sdk/wallets";
import { PrivyClient } from "@privy-io/node";
import { privyServerWallets } from "@fairmint/canton-privy-sdk/privy-node";

const client = new PrivyClient({ appId, appSecret }); // keep logLevel below "debug"
// The app's P-256 authorization key, passed once: base64 PKCS#8, or { sign(payload), publicKeyDer } for a KMS key.
const privy = privyServerWallets(client, {
  authorizationKey: process.env.PRIVY_AUTHORIZATION_KEY!,
});
const server = await createCantonPrivyServer({ ...options, privy });

const treasury = server.serverWallet({
  resourceKey: "devnet/treasury", // one Privy wallet per resource key; the SDK derives its external ID
  policy: {
    id: "treasury-v1",
    privyPolicyIds: [policyId], // createPrivyCantonPolicy: exactly the wallet's Privy policies
    // Judge the intent the SDK read from the prepared bytes. Deny anything unrecognized.
    authorize: async (intent) =>
      (intent.kind === "party" && intent.partyHint === "treasury") ||
      (intent.kind === "transaction" && intent.commands.every(isMintAccept))
        ? { allow: true, decisionId: crypto.randomUUID() }
        : { allow: false, reason: "not a treasury action" },
  },
  // The caller the server's policy sees for this wallet: the app's own, never from request input. A function of the
  // account is called only once the wallet passed every check, so it carries the key checked against Privy.
  auth: (account) => ({
    subject: "server",
    publicKeyDer: account.publicKeyDer,
  }),
});

// Once (and safe to repeat): find the wallet (create: true only for a new lifecycle), then recover or create its party.
const { partyId } = await treasury.onboard({
  partyHint: "treasury",
  create: true,
});
const provider = await treasury.provider({ partyId });
await createWallet({ provider, partyId, network: "devnet" }).acceptMintOffer(
  mintOfferCid,
);
```

- The wallet is found by the external ID derived from `resourceKey` and checked exactly before any signature: a Privy
  `canton` wallet whose address is its key's fingerprint (`WALLET_PUBLIC_KEY_MISMATCH`), owned by the app's key alone,
  with exactly the configured Privy policies and additional signers (`WALLET_OWNERSHIP_MISMATCH`,
  `WALLET_POLICY_MISMATCH`). An archived, exported, imported or derived wallet is refused, never replaced. Without
  `create`, a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`; the provider and the signer never create one.
- `onboard`, `provider` and `signer` act in process: the server's `policy.writes` is not asked; its `account`,
  `party` and `commands` are, as the spec's `auth`. Then the wallet's `policy.authorize`, then Privy's raw sign
  (`0x` and the hash), and the signature is verified against the wallet's key before it is used.
- A policy denial is `MANAGED_POLICY_DENIED` (from the provider: -32000 with `category: "not-allowed"` and
  `backendCode`); Privy's own policy refusing is `PRIVY_POLICY_DENIED`. Neither is ever 4001. `signMessage` is denied
  unless the provider's `allowMessage` allows the message and the policy authorizes it.
- An abort before the signed `execute` reached the backend is 4900; after, -32002 (the execute keeps running).
  Raw-sign idempotency keys cover the wallet, the operation, the policy, the payload and its expiry.
- A Privy failure is `PRIVY_UNAVAILABLE` (retryable for a connection failure, 408, 429 and 5xx) or `PRIVY_RATE_LIMITED`
  with `retryAfterMs`, with Privy's HTTP status only: never Privy's error, which echoes the body and headers.

### Delegated wallets

A delegated wallet is the user's own `canton` wallet that the user let the app's server sign with, by adding the app's
key quorum as an additional signer under Privy policies the grant names:

```ts
// Browser: asks the app's confirm with a "delegation" intent, then Privy's addSigners.
await grantCantonPrivyServerSigner({
  wallet,
  addSigners,
  signerId: appKeyQuorumId,
  policyIds,
  confirm,
});

// Server: the same facade, checked exactly before every signature (owner, key, signer, override policies).
const delegated = server.serverWallet({
  kind: "delegated",
  userId, // the wallet's Privy user, with or without did:privy:
  address, // the wallet's canton address
  signer: { keyQuorumId: appKeyQuorumId, policyIds },
  policy: { id: "delegated-v1", authorize },
  auth: (account) => ({ subject: userId, publicKeyDer: account.publicKeyDer }),
});
```

`revokeCantonPrivyServerSigner` removes the grant; `pregenerateCantonPrivyUserWallet({ delegatedSigner })`
(`/privy-node`) creates a user's wallet with the grant already in place. See
[Delegated wallets](docs/privy-setup.md#delegated-wallets).

### Standalone signers

The same wallets as a `CantonExternalSigner` (`@fairmint/canton-protocol/signature`) for any Canton client (DA's
wallet SDK, node-sdk, your own), with no server:

- `createPrivyCantonSigner({ client, authorizationKey, wallet: { walletId } | { resourceKey, create? }, policy,
participantId? })` (`/privy-node`) and `server.serverWallet(spec).signer()` (behind the server's policy too).
- `createCantonPrivyBrowserSigner({ wallet, signRawHash, confirm, participantId? })` (`/browser`): the user's wallet,
  every signature through the app's `confirm`.
- `privySigningDriverMethods({ client, authorizationKey, policy, participantId, userId })` (`/privy-node`): the Wallet
  Gateway signing driver, structurally core-signing-lib's methods.

Every `sign*` call recomputes the hash from the prepared transaction or topology bytes, checks the transaction acts as
exactly the signer's party (and the command and synchronizer IDs when given), reads the intent (1 to 8 commands; a
transaction the reader cannot express is `UNSUPPORTED_TRANSACTION`, never blind-signed), asks the policy, signs and
verifies the signature before returning it. `signCantonPayload` is node-sdk's `CantonEd25519Signer` seam and needs the
bytes in its `context`; `submit(sdk, options)` prepares, signs and executes through DA's wallet SDK. A wallet owned by
a key quorum gives a `CantonPrivyQuorumSigner`, whose `sign*` return `{ status: "pending", intentId }` until the
members approve. [`examples/wallet-sdk-server-wallet`](examples/wallet-sdk-server-wallet) onboards a server wallet's
party and transfers a token through DA's wallet SDK.

### Key export

Export is a security event and the last resort: `createPrivyCantonPolicy` always denies `exportPrivateKey`, so an export
needs a policy that allows it, attached deliberately. `exportCantonPrivyKey({ wallet, exportWallet, confirm })`
(`/browser`) opens Privy's export modal for the user's wallet after the app's `confirm` (an `export` intent); the key
stays in Privy's iframe. `exportPrivyCantonKey({ client, appId, authorizationKey, walletId, recipient })`
(`/privy-node`) exports a server wallet's key HPKE-encrypted to your recipient key and returns only the ciphertext. An
organization wallet's key cannot be exported through the SDK: move its assets with proposals instead. See [Recovery](docs/recovery.md).

## Organization wallets (key quorums)

An organization wallet is a Privy `canton` wallet owned by a Privy
[key quorum](https://docs.privy.io/controls/key-quorum/overview): an m-of-n set of Privy users and P-256 keys (the app's
own key may be one of them). Its party's key is the wallet's, so every signature needs the threshold of members'
approvals at Privy. Privy enforces **who** approves; it cannot read a Canton transaction, so the server's command
policy and the wallet's `policy` stay the content check. The full guide is
[Organizations](docs/organizations.md); [`examples/organization-approvals`](examples/organization-approvals) wires
a server with webhooks and approvals by signature.

### Setup at a glance

1. **Members and policy:** `createPrivyKeyQuorum({ client, userIds, threshold, displayName, includeAppKey? })` and
   `createPrivyCantonPolicy({ client, name, owner: { keyQuorumId } })`, or `createPrivyNodeOrganizationQuorum`, which
   does both (`/privy-node`). Store `keyQuorum` and `policyId` with the organization.
2. **Server:** the `organization` option (`keyQuorum`: a function answering your current record of the signers for the
   account), `policy.organization.actor` (deny by default), a durable `replayStore` shared by every instance, `parties`
   and `privy`.
3. **Wallet:** `server.organization({ wallet: { resourceKey, keyQuorum, policy } }).createWallet()`. The party ID will
   be `partyHint::publicKeyFingerprint`.
4. **Party:** `propose({ kind: "party", partyHint })`; the approval that meets the threshold allocates it.
5. **Transactions:** `propose({ kind: "transaction", action, submission })` (a CNTN token action over a command the
   app built) or `propose({ kind: "transaction", submission })` (1 to 8 commands of the app's own templates).
6. **Signers and other changes:** `propose({ kind: "signers", to })` and `propose({ kind: "change", change })`
   (owner, additional signers, policies and their rules), approved by the current signers.

`npm --prefix demo run org:one-signer` and `npm --prefix demo run org:m-of-n` take every step against an in-memory
Privy and participant, with the SDK's real backend ([`demo/server/organization`](demo/server/organization)).

**One signer is discouraged.** The party's key can never be rotated: if the only member loses their Privy login, the
organization loses its wallet, its party and everything it holds. Keep a backup signer (2 of 3, or at least 1 of 2),
and refuse a `signers` change that removes it in your actor hook. See [Recovery](docs/recovery.md).

### Verified on DevNet

Checked live on Privy's dev app and Canton DevNet on 30 November 2026, through apiv2's organizations (preview 1871):

- **Passed end to end:** party allocation on the approval that met the threshold; a 1-of-n transaction; a signers change
  (add a member, remove one, raise the threshold to 2), each executing once the current threshold approved and the
  wallet reading back as exactly the new signers, with the same wallet, key and party; a 2-of-2 transaction pending at
  one approval and executing at two; and an organization accepting a CNTN mint offer.
- **Approvals.** An executed raw-sign intent's `authorization_details` is one entry `{ threshold, members,
display_name }`, with no `threshold_met` and no `key_quorum_id`. Each member is `{ type: "user", user_id,
signed_at }`: `user_id` **without** `did:privy:` while the quorum's `user_ids` carry it, `signed_at` a number once
  signed and `null` before. The SDK compares user IDs with and without that exact prefix as one, counts approvals from
  `signed_at` only, and refuses a quorum that names one user in both forms.
- **Removed members.** A member removed from the quorum who approves an intent opened before the change gets HTTP 400
  and the intent does not execute. Privy does **not** close open intents when the quorum changes: they stay pending
  until they expire, so the SDK still closes and refuses an intent its current signers did not approve.
- **Expiries.** Privy honours an intent `request_expiry` exactly at 24 and 72 hours and refuses 7 and 30 days with 400
  (its cap lies somewhere from 72 hours up to 7 days). The SDK never requests more than 72 hours: a party or signers
  proposal is at most 72 hours, an organization transaction at most 24 hours (Canton's preparation tolerance).
- **Policies.** Privy enforces a wallet's `policy_ids` on canton raw signing. A refusal is HTTP 400 on a synchronous
  raw sign, or an intent ending `failed` with `action_result.status_code` 400; both are `PRIVY_POLICY_DENIED`, not a
  transient failure. A policy rule name is at most 50 characters (a policy name 100), so
  `createPrivyNodeOrganizationQuorum` shortens `policyName` for its rule unless `policyRuleName` is given.
- **The app secret alone** cannot act for a quorum-owned wallet: a raw sign, a quorum update and a policy update or
  delete get 401, an owner change 403. A key-quorum update is a `PATCH` (omitted fields are kept), and authorization-key
  members are base64 DER SPKI, returned byte for byte.
- **Rejecting an intent** needs a JSON body: Privy answers 415 to `POST /v1/intents/:id/reject` without one, which is
  what `@privy-io/node` 0.42's `intents.reject` sends by default. The `/privy-node` adapter sends `{}`; a 415 is reported
  as a request-shape error (`INVALID_SIGNING_REQUEST`, category `schema`), never as transient. This fix has not yet run
  live.

### The organization facade

```ts
const org = server.organization({
  wallet: { resourceKey: `org/${id}`, keyQuorum, policy },
  partyId,
  actions: ["mintOffer.accept", "transfer"], // default: every CNTN action
  auth: { userId }, // the caller acting now, from your verified session, never from the request body
});
const ticket = await org.propose({
  kind: "transaction",
  action: { type: "mintOffer.accept", contractId: mintOfferCid }, // a CantonTokenActionRequest: no template ID
  submission, // { commands: [command], disclosedContracts }, from node-sdk, wallet-sdk or buildCntnRegistryCommand
});
await db.proposals.insert({
  id,
  intentId: ticket.intentId,
  ticket: JSON.stringify(ticket),
}); // plain JSON, no secret
```

- `propose` returns a ticket (`version: 1`, one `kind`): store it and pass it back to `status`, `approve`, `reject`,
  `approvalRequest` and `resumeByIntent`, from any instance.
- `status(ticket)` answers `{ state: "pending", approvals, required, expiresAtMs }`, `{ state: "executed", kind, ... }`
  (the update ID, the party, or the new `keyQuorum` to store only now) or `{ state: "rejected" | "expired" | "failed",
code }`. Terminal states are answers, not throws. The call that sees the threshold met executes the proposal, once
  (the backend's replay claim).
- `approve(ticket, approval)` adds one member's approval, then answers as `status`. `reject(ticket)` ends the proposal
  for everyone.
- A token action is exactly one command, read back with `parseCantonTokenCommand` and refused before Privy is asked
  unless it is that action for the organization's party (`SUBMISSION_MISMATCH`) and in `actions` (`POLICY_DENIED`, again
  at execute). `org.deadline({ type })` gives a transfer's or burn request's `executeBefore` and `ttlMs` that outlast the
  approval window.
- `buildCntnRegistryCommand({ action, contractId, choiceContext, ... })` (root entry, browser-safe, no I/O) builds every
  CNTN action from the registry's choice-context answer, byte-identical to node-sdk's, for clients such as DA's wallet
  SDK that have no Utility Registry builder.
- In the member's browser, `verifyCantonPrivyOrganizationTicket({ ticket, intent, walletId, partyId })` checks the
  ticket against the intent read from Privy and returns what it does (`description`, every command in order) before
  the member approves.

### Approvals

| Approval                                         | Who signs                                            | What it binds, and when it is bound to `userId`                                                                                                                                                                       |
| ------------------------------------------------ | ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `{ userId, signature, timestamp }` (recommended) | a member, in their browser, after Privy's prompt     | exactly this intent's request (`approvalRequest(ticket)`), within 5 minutes; bound after relay (Privy must show exactly `userId` newly signed), and the hook sees `{ kind: "user", userId, credential: "signature" }` |
| `{ userId, jwt, mfaToken? }`                     | Privy, with the member's key exchanged for the token | everything the member can do until the token expires; verified locally to name `userId` before relay, and the hook sees `{ kind: "user", userId, credential: "token" }`                                               |
| `{ authorizationKey: true }`                     | the app's key, when it is a quorum member            | this intent; the hook sees `{ kind: "authorization-key" }`                                                                                                                                                            |

By signature: the server returns `await org.approvalRequest(ticket)` to the browser, which verifies the ticket, shows it,
and signs with `signCantonPrivyOrganizationApproval({ request, verified, userId, generateAuthorizationSignature })`
(Privy's `useAuthorizationSignature`, and the signed-in member's `user.id`); it relays only
`{ userId, signature, timestamp }`, and the server calls `org.approve(ticket, approval)`. Relay signatures, not tokens: a
member's access token alone lets whoever holds it raw-sign with all of that member's Canton wallets (Privy's only other
gate is an `Origin` header, which a server can set). A signature cannot be attributed before Privy counts it (its key is
one Privy holds for the member and never exposes), so the SDK checks Privy's answer afterwards; if Privy counted another
member (or more than one), the approval is refused with `APPROVAL_ATTRIBUTION_MISMATCH`: a pending intent is rejected, and
a transaction or party is never executed through the SDK, even when that approval met the threshold. Before relaying the
signature the SDK holds the operation in the backend's replay store, which `execute` and `allocateParty` check on every
instance, so a crash, an abort or a concurrent `status`/webhook cannot run it before the attribution is decided (this
needs the store's `isClaimed`; without it, approve transactions and parties with a token). A
signers or wallet change Privy applies itself on the approval that meets its threshold, so a misattributed final approval
of one stays applied (the residual limitation; see [docs/organizations.md](docs/organizations.md#approvals)).
`approvalRequest` needs `privyServerWallets(client, { authorizationKey, appId })`. Signers and other changes have no
browser helper: approve them with a token, the app's key, or a signature made with Privy's own
`generateAuthorizationSignature` over `approvalRequest(ticket)`.

`policy.organization.actor` is asked, deny by default, on `propose`, `status`, `approve`, `reject` and
`resumeByIntent` (not on `createWallet`, `deadline`, `listIntents`, `recoverSigners`, `recoverChanges` or
`approvalRequest`), with `kind`
(`transaction`, `party`, `signers` or `change`), `caller`, the account or signer sets, and on `approve` the `approver`
above. Every user ID it receives in a signer set or `approver` is canonical (no `did:privy:`); compare the caller's
with `canonicalPrivyUserId` (root entry). It decides who may propose, approve, reject or change the signers; the SDK
enforces no signer policy of its own, so a hook that does not branch on `kind` also allows signers and wallet changes.

### Webhooks and the sweep

A proposal executes when a call sees its intent signed. Members may approve anywhere (Privy's dashboard, another
device), so wire both:

- **A webhook route:** `verifyPrivyWebhook({ client, signingSecret, payload, headers })` (`/privy-node`, synchronous)
  verifies the delivery (`WEBHOOK_INVALID` otherwise, with no payload or header in the error); for an `intent.*` event,
  `org.resumeByIntent({ intentId, loadTicket })` re-reads the intent from Privy and completes the proposal. Treat
  `wallet.private_key_export` and `wallet.archived` as security incidents.
- **A sweep (cron):** Privy sends no event when an intent expires, and deliveries can be lost. Page
  `org.listIntents({ includeSuperseded: true, cursor })` and resume each intent. It closes expired proposals and those
  opened under old signers.

`resumeByIntent` never trusts the delivery and is idempotent: concurrent deliveries, `status` and `approve` execute a
proposal once, and the others answer `{ state: "claimed" }`. `recoverSigners()` and `recoverChanges()` find pending
intents the app holds no ticket for. See [Webhooks and the sweep](docs/organizations.md#webhooks-and-the-sweep).

### An organization backend over HTTP

`server.organization(spec)` calls the backend in process. A backend mounted on a route works too: have
`policy.account` return the organization's party with `organization: true` (its writes are then refused without the
organization flag, so a client cannot skip the actor hook), take the caller from `verifyPrivyRequest`, never the body,
and keep token approvals in process. The backend asks `organization.keyQuorum` again at execute, so a signature the
current signers did not approve never executes, whoever posts it.

## Errors

Two error classes, one model. Only a provider's `request` rejects with a `CantonProviderError` (`ProviderRpcError`,
CIP-0103's numeric `code`). Every other SDK call (onboarding, listing, the session, `server.serverWallet(...)`,
`server.organization(...)`, construction) throws only a `CantonPrivyError` (a string `code` and a `phase`); a backend
failure reaches it wrapped, with the backend's CIP-0103 code as `rpcCode` and the primitive fields of its `data` in
`safeContext`. Both carry the same typed fields:

- `outcome`: `not-submitted` (nothing reached the ledger: prepare again), `unknown` (it may have executed: never
  resubmit automatically) or `rejected` (the ledger refused it). A `CantonPrivyError` whose answer was lost or
  unreadable (`PRIVY_UNAVAILABLE`, `PRIVY_INVALID_RESPONSE`, `TRANSPORT_FAILED`, `TRANSPORT_INVALID_RESPONSE`,
  `BACKEND_REFUSED`) is `unknown` unless the SDK knows nothing was signed or submitted; so is any failure of an
  organization approval once Privy was asked to count it, since that approval may have met the threshold.
- `category`: one of `CANTON_PRIVY_ERROR_CATEGORIES` (`invalid-input`, `not-allowed`, `user-rejected`, `aborted`,
  `identity`, `integrity`, `expired`, `conflict`, `invalid-command`, `ledger-rejected`, `duplicate`, `rate-limited`,
  `timeout`, `unavailable`, `schema`, `unknown`).
- `cantonErrorId?` (Canton's error ID, for example `CONTRACT_NOT_FOUND`), `reason?` (the app's own refusal reason) and
  `retryAfterMs?` (how long to wait, on a rate limit).

`CANTON_PRIVY_ERROR_CODES`, `CANTON_PRIVY_ERROR_PHASES`, `CANTON_PRIVY_ERROR_CATEGORIES` and
`CANTON_PRIVY_ERROR_OUTCOMES` (root entry) list every value. A wrapped backend failure's `code` is the SDK's reading of
it: `LEDGER_OUTCOME_UNKNOWN` (-32002), `LEDGER_REJECTED` (-32003), `USER_REJECTED` (4001), `POLICY_DENIED` (4100, or a
`not-allowed` category), `MANAGED_POLICY_DENIED`, `RATE_LIMITED`, `HASH_MISMATCH` (an `integrity` category: a prepared
transaction or topology that is not the requested one), `INVALID_SIGNING_REQUEST` (-32602), else `BACKEND_REFUSED`.

One provider code means one thing:

| Code   | When                                                                                                                                                                                                                                                                                                                                                                                                                                   | Submitted?                          |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| 4001   | The user declined (in the app's `appConfirm`, or by cancelling Privy's MFA step). Never anything else                                                                                                                                                                                                                                                                                                                                  | No                                  |
| 4900   | `disconnect` (or the managed provider's `signal`) aborted the request before the signed `execute` was sent to the backend (with a custom transport, before the provider called its `execute`)                                                                                                                                                                                                                                          | No                                  |
| -32602 | Invalid parameters (including `actAs`/`readAs` naming another party)                                                                                                                                                                                                                                                                                                                                                                   | No                                  |
| -32000 | Refused before the backend executed it: another request is awaiting approval, the command policy, a server wallet's policy denial (`category: "not-allowed"`, `backendCode: "MANAGED_POLICY_DENIED"`) or failure, a backend, network, rate-limit or Privy failure, or a backend `execute` refusal found before the ledger was asked (bad signature or token, another account's operation); `data.backendCode` keeps the backend's code | No                                  |
| -32003 | The ledger rejected the transaction                                                                                                                                                                                                                                                                                                                                                                                                    | Yes, and rejected: nothing happened |
| -32002 | The outcome is unknown (the backend handed it to the ledger, could not be reached or was aborted after the signature was sent, or found the operation already claimed or expired, or its replay store failed, so it may have executed earlier)                                                                                                                                                                                         | Maybe: never resubmit automatically |

Every not-submitted failure also carries `data.submitted: false`. A ledger failure also carries `data.category`
(`not-allowed`, `invalid-command`, `ledger-rejected`, `duplicate`, `rate-limited`, `timeout`, `unavailable`, `schema`
or `unknown`; a hash or content refusal is `integrity`), Canton's error ID as `data.cantonErrorId` when the participant answered one (for example
`CONTRACT_NOT_FOUND`), and its HTTP `data.status`; never the ledger's message. At prepare, an invalid command is
-32602 and a ledger refusal -32003 at the backend (the provider reports both as not submitted); at execute, a ledger
refusal is -32003 and a duplicate -32002. The backend's `onError` hook receives every error with its `op`, `partyId`
and the real `cause`, for server logs. `@fairmint/canton-node-sdk` reports 4001 as
`rejected-by-user`, -32602, -32000 and -32003 as `failed`, and -32002 and 4900 as `unknown`. `signMessage` signs only
text of 64 to 8192 bytes without control characters (so never a transaction hash or a topology multi-hash), which
node-sdk's `proveWalletOwnership` message satisfies.

A refusal can carry the app's reason in `data.reason` (see `CantonPrivyPartyRefusedError`), which the error surfaces as
`reason`.

`createCantonPrivyFetchTransport({ url, getHeaders, fetch, timeoutMs, signal })`: `timeoutMs` bounds each call from
dispatch until its answer is read; a call that runs out is aborted and rejects with -32603 and
`data.transport: "timeout"` (it was sent, so a write's outcome is unknown). `signal` aborts every call of the transport
(for example when the app rebuilds its wallet), on top of each call's own signal; an abort before a call is sent
submits nothing.

Onboarding rejects with a `CantonPrivyError` only (for example `USER_REJECTED`, `MANAGED_POLICY_DENIED`,
`PRIVY_SIGNATURE_INVALID`, `SIGNING_REQUEST_EXPIRED`, or a wrapped backend failure). A failed party lookup is the
backend's error with `safeContext.submitted: false` and `outcome: "not-submitted"`. A failure after the signed
`allocateParty` was sent (a cancellation, a lost connection, a timeout) is `LEDGER_OUTCOME_UNKNOWN` (`rpcCode` -32002), since the party may have been allocated: onboard
the same wallet again, which recovers the party if it was. The
backend lets that retry reach the ledger even when the topology's multi-hash, and so the operation, is the same as
before.

## canton-node-sdk version

The examples import `createWallet` from `@fairmint/canton-node-sdk/wallets`, node-sdk's browser-safe wallets entry,
which needs `@fairmint/canton-node-sdk` >= 0.0.288 (earlier versions have no `./wallets` export). The token-wallet
rules match the commands node-sdk builds from 0.0.286 on. The package itself depends on no Canton client; node-sdk is
one client of the provider, like DA's dapp-sdk and wallet-sdk.

## Developer documentation

- [Project wiki](https://github.com/Fairmint/canton-privy-sdk/wiki) — integration flow, security
  boundary, exported API map, and testing guidance

The [demo](demo/) is a simulation of the two wallet kinds and an integrator reference for the provider and
node-sdk's token wallet. It is not evidence of production identity, policy, key-storage, persistence, or replay
guarantees.

## Demo

The [demo](demo/) is an integrator reference for both wallet kinds, run against the SDK's real backend over a
simulated participant. No real Privy account, Canton node or registry is contacted, and every key and record lives
in memory. The `user` tab walks the four steps of a real integration:

1. **Sign in (simulated):** a WebCrypto Ed25519 key stands in for the user's Privy `canton` embedded wallet (its
   address is the key's Canton fingerprint), and a stand-in `signRawHash` signs as Privy does, with no UI.
2. **Create the party:** `onboardCantonPrivyParty`, the one call outside CIP-0103.
3. **Connect the CIP-0103 provider:** `createCantonPrivyProvider`, with buttons for `status`,
   `getPrimaryAccount`, `ledgerApi` reads (ledger end, the party's active contracts) and a custom-template
   `prepareExecuteAndWait` (a note).
4. **Use the wallet:** `@fairmint/canton-node-sdk`'s `createWallet` over the provider: `loadState`, accept a mint
   offer, preview and send a transfer and withdraw it, accept or reject an incoming transfer, and prove wallet
   ownership (`proveWalletOwnership`). A collapsible panel shows the same code for a real app (browser and server).

Every signature is approved in the app's own dialog first (`appConfirm`), then Privy raw-signs with no UI: that
dialog is the only consent boundary; see [Approval](#approval). The `server` tab has no approval UI: the Privy
policy and the server's command policy are the consent.

What is real: the SDK's server (`createCantonPrivyServer` with
`TOKEN_WALLET_ACTIONS` plus the demo's note rule), the provider and party onboarding, the binding,
signature and replay checks, and node-sdk's `createWallet`, `proveWalletOwnership` and (on the local server)
`verifyWalletOwnership`. What is simulated: the Privy `canton` wallet (its key and a stand-in `signRawHash`), the participant (it runs only the demo's commands, and refuses the paged ACS read as Canton
3.5 does; node-sdk's wallets read the unpaged one), DA's Utilities API (a stand-in `registry.fetch` that answers in
DA's wire format, with contracts that use DA's template names only because the command rules match on them), and the
faucets (a simulated registrar and a simulated "alice" act outside CIP-0103).

- **Hosted:** <https://privy.canton.fairmint.com/> — a static build that runs the `user` kind with the
  backend in the page, with a throwaway binding secret and an in-memory replay store, which a real app never does.
  The ownership proof is checked in the page, which proves nothing; a real app verifies it on its server. The
  `server` kind is server-only, so it is not available there.
- **Local:** `npm --prefix demo install && npm --prefix demo run dev`. This runs the Node simulation server: the
  backend on `/api/canton`, the faucets on `/api/faucet/*`, the ownership challenge and verification on
  `/api/ownership/*`, and the `server` onboarding and provider behind `/api/managed/*`.

- **Organization examples:** `npm --prefix demo run org:one-signer` and `npm --prefix demo run org:m-of-n` run an
  organization from start to finish on the command line ([`demo/server/organization`](demo/server/organization)):
  the key quorum and its wallet, the party proposed and approved (with the browser's ticket check), a CNTN mint offer
  accepted through `org.propose({ kind: "transaction", action, submission })`, and a signers change on the same party (the
  one-signer example adds a backup signer; the 2-of-3 example replaces a member). Privy (`InMemoryPrivyOrganizations`,
  a stand-in for `privyServerWallets`), the participant and the registry are simulated; the backend and every
  organization function are the SDK's. `npm --prefix demo test` runs both.

The demo depends on `@fairmint/canton-node-sdk` 0.0.301; the SDK package does not. The page imports only node-sdk's
browser-safe wallets entry (`@fairmint/canton-node-sdk/wallets`).

Fairmint publishes a static GitHub Pages build of the in-browser simulation on every push to
`main`; to host your own copy, see [`.github/workflows/pages.yml`](.github/workflows/pages.yml) and
`DEMO_BASE_PATH`.

## Install

```bash
npm install @fairmint/canton-privy-sdk
```

Its runtime dependencies are `@fairmint/canton-protocol` (MIT, Canton's formats, hashes and cryptography),
`@canton-network/core-ledger-proto` (Apache-2.0, the prepared-transaction messages the browser's organization-ticket
check reads back), `@noble/hashes` (MIT, the synchronous SHA-256 of `deriveCantonPrivyStableId`) and `zod`;
core-ledger-proto and `@noble/hashes` are pinned to the versions canton-protocol pins, so one copy of each installs.
canton-protocol brings `@canton-network/core-tx-hashing` (Apache-2.0, the hashing `@canton-network/wallet-sdk` ships)
for its `/transaction` entry, which the server entry and the organization-ticket check load, to recompute every
prepared-transaction hash itself and read the transaction's metadata. It depends on no Canton client. For the optional `/privy-node` entry, also install its peer:

```bash
npm install @privy-io/node
```

### Supported Privy versions

`@privy-io/react-auth` `>=3.51.4 <4` is an optional peer dependency. The SDK never imports it: the app passes in
`useSignRawHash().signRawHash`, `useCreateWallet().createWallet` and `usePrivy().user`, which the SDK takes
structurally. 3.51.4 is the first version whose `signRawHash` runs Privy's MFA step, so the first that can report the
user cancelling it; older versions sign, but a decline there cannot happen. The decline shapes and the hooks' types are
tested against the pinned devDependency (`@privy-io/react-auth` 3.52.1, with its own `@privy-io/js-sdk-core` 0.81.0
and `@privy-io/api-base` 2.1.1); a test fails if a Privy bump changes them.

## Repository checks

```bash
npm install --package-lock=false
npm run validate
npm run check:boundaries      # entry boundaries, the dist import graph of each entry, the dependency policy
npm run smoke:package
```

See [Demo](#demo) for the hosted simulation and local run instructions.
