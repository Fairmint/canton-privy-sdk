# canton-privy-sdk

TypeScript helpers for Canton parties whose Ed25519 key is a Privy `canton` wallet, as CIP-0103 (Canton dApp API)
providers.

A Privy `canton` wallet is Ed25519. Its `address` is its key's Canton fingerprint (`1220` and the 32-byte SHA-256
digest, lowercase hex), so Privy shows the same fingerprint the party ID ends with (`<hint>::<address>`). Privy signs
the prepared transaction hash or topology multi-hash directly with raw signing (`0x` and the hash: no rehash, no
prefix), as Privy's [Canton guide](https://docs.privy.io/wallets/using-wallets/other-chains/canton) describes, and the
provider verifies every signature against the party's key before anything is submitted. Solana and Stellar wallets are
not supported: a party ID's namespace is its key's fingerprint, so a party belongs to one key.

The package has three core entry points and two optional ones:

- `@fairmint/canton-privy-sdk`: shared types and pure helpers (wire protocol, signing intents, keys, errors)
- `@fairmint/canton-privy-sdk/browser`: the `user` wallet kind (the provider, party onboarding and the fetch
  transport)
- `@fairmint/canton-privy-sdk/server`: the CIP-0103 backend, the `server` wallet kind (the provider and party
  onboarding), [organization wallets](#organization-wallets-key-quorums) (including changing their signers) and
  linked-identity checks
- `@fairmint/canton-privy-sdk/node-sdk` (optional, server only): the ledger and party ports over
  `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient`, `createNodeSdkCantonPrivyServer`, and
  `createNodeSdkCantonPrivyOrganizationTokenWallet` (an organization's CNTN token actions as proposals). It needs the optional peer
  dependency `@fairmint/canton-node-sdk` (>= 0.0.301); the three core entries never import it.
- `@fairmint/canton-privy-sdk/privy-node` (optional, server only): a ready-made `CantonPrivyServerWalletAdapter` over
  `@privy-io/node`'s `PrivyClient`, for the `server` kind (see [Server wallets](#server-wallets)).
  It uses the optional peer dependency `@privy-io/node` (tested range `>=0.42.0 <0.43.0`) for its types only: the app
  passes its own client. The three core entries never import it. It supports
  [organization wallets](#organization-wallets-key-quorums) too, and `createPrivyNodeOrganizationQuorum` creates an
  organization's key quorum and the policy it owns.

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

Server: one handler for one route, on your participant. Over `@fairmint/canton-node-sdk`'s client (`npm install
@fairmint/canton-node-sdk`, the optional peer the `/node-sdk` entry needs):

```ts
import { assertPrivyIdentityLinkedCantonKey } from "@fairmint/canton-privy-sdk/server";
import { createNodeSdkCantonPrivyServer } from "@fairmint/canton-privy-sdk/node-sdk";

const server = await createNodeSdkCantonPrivyServer({
  ledgerClient, // canton-node-sdk's LedgerJsonApiClient
  userId, // the participant user that prepares and executes
  audience: "my-app",
  networkId: "canton:devnet",
  secret: process.env.CANTON_BINDING_SECRET!, // 32+ bytes, the same on every instance
  authenticate: async (request) => {
    // @privy-io/server-auth's PrivyClient: verifyAuthToken throws on an invalid token and returns claims, not a profile.
    let claims;
    try {
      claims = await privy.verifyAuthToken(bearerOf(request));
    } catch {
      return null; // refuses (401)
    }
    // identity is the user's profile with its linked accounts, for the key check below.
    const user = await privy.getUser(claims.userId);
    return { subject: claims.userId, identity: user };
  },
  policy: {
    writes: () => true, // deny by default: () => false serves reads only
    // The claimed key must be the user's linked Privy canton embedded wallet (its address is the key's fingerprint).
    account: async (caller, claimed) => {
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      return claimed;
    },
  },
  // synchronizerId is looked up through ledgerClient's configured party (getPartyId); pass it if the client has none.
});
app.all("/api/canton", (request) => server.handle(request));
```

Without node-sdk, call `createCantonPrivyServer` from `@fairmint/canton-privy-sdk/server` with your own `ledger`
(`CantonLedgerPort`) and `parties` (`CantonPartyPort`) ports instead of `ledgerClient` and `userId`; every other
option is the same.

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
| Ledger deduplication on every execute               | The backend asks the participant to deduplicate each signed command for `ttlMs` + 5 minutes, which covers the token's whole life. A replay on another instance (or after a restart) is refused by the ledger (`DUPLICATE_COMMAND`, reported as -32002), whatever that instance's replay store remembers. `createNodeSdkLedgerPort` (`/node-sdk`) forwards it; a custom port must.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| In-memory replay store                              | A fast first line on **one instance only**: the same operation is accepted once per process. Across instances the ledger's deduplication (above) is the guard; a custom port that cannot forward it needs a shared `replayStore`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `synchronizerId` left out                           | The participant's one connected synchronizer (`/v2/state/connected-synchronizers` for node-sdk's configured party, or `synchronizerParty`), cached for 60 seconds. None or several is -32603, not submitted: pass `synchronizerId` then.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Approval: the app's `appConfirm`                    | Privy shows no approval UI for a `canton` wallet's raw-hash signature, so `appConfirm` is required (never a silent default) and asked for every signature, after the backend prepared it, before Privy signs. False is 4001; a throw is a not-submitted failure. Only a Privy `canton` embedded wallet whose address is its key's fingerprint is accepted, and every signature is verified against the party's key before it is submitted.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Party onboarding                                    | `listCantonPrivyParties` shows the user's key's parties on this participant first (a read, no `writes`). Onboarding recovers an existing party without signing anything; otherwise creates it (which needs `writes`). Without a hint (browser) it recovers a hosted party of the key (the first by hint), else, when the participant's list is complete, creates a short one (`wallet`, or the app's `hintBase`, made unique); an incomplete list with no hosted party is read once more, then refused with `STATE_CONFLICT` (list the parties and pass `partyHint`). The managed entry requires `partyHint`. The request ID is stable, so a retry targets the same party.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `describeCantonPrivySigningIntent`                  | Every token-wallet action is shown with its amount, instrument and admin, the full counterparty, the memo or burn reference; an app's own choice is shown with the app's copy when a `describers` entry matches it; anything else is shown as raw JSON. A transaction of 2 to 8 commands shows one section per command, in order (more than 8 is refused, not submitted). Every value is shown losslessly: hidden characters, right-to-left characters, unusual whitespace and invisible line breaks are marked `\u{XXXX}` with a warning, and nothing is trimmed or cut. `details` opens with an `Action` line.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Errors and logs                                     | Short messages, a bounded `data.category` (and Canton's error ID) in every ledger failure and `integrity` on every hash or content refusal, ledger refusals mapped to their CIP-0103 codes, and the real cause only to `onError`. Only `provider.request` throws `CantonProviderError`; every other SDK call throws `CantonPrivyError`, with `outcome` and `category`. The SDK never logs, and `onError` never receives the request, its headers, its body, a binding token, a signature or the secret.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |

### Production checklist

- **Several instances.** The server's rate limiter and replay store live in one process's memory. When you run
  several instances (serverless functions, several containers), pass a shared `limits.limiter` (for example over
  Redis) and either rely on the ledger's deduplication (use `createNodeSdkLedgerPort` from `/node-sdk`, or forward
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
  execute asks the ledger to deduplicate for the operation's whole lifetime plus 5 minutes. `createNodeSdkLedgerPort`
  (`/node-sdk`) always forwards that period, so keep the participant's maximum deduplication duration (Canton's default 7 days)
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
server constructor; `createNodeSdkCantonPrivyServer` (from `/node-sdk`) is the same with node-sdk's client in place of
the ledger and party ports. Both return a `CantonPrivyServer<TCaller>`:

```ts
interface CantonPrivyServer<TCaller> {
  handle(request: Request, options?: { caller?: TCaller }): Promise<Response>; // one route, GET and POST
  call(
    body: CantonPrivyRpcRequest,
    caller: TCaller,
  ): Promise<CantonPrivyRpcResponse>; // the same RPC, in process
  serverWallet(
    spec: CantonPrivyServerWalletSpec,
  ): CantonPrivyServerWallet<TCaller>; // a server wallet
  organization(
    spec: CantonPrivyOrganizationSpec,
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
- `createNodeSdkCantonPrivyServer` builds `ledger` (`createNodeSdkLedgerPort`) and, unless `parties` is false or its
  own port, `parties` (`createNodeSdkPartyPort`) over `ledgerClient` as `userId`. Without `synchronizerId`, the node-sdk
  port looks the synchronizer up for `ledgerClient`'s configured party (`getPartyId()`); construction refuses a client
  with none, so pass `synchronizerId` then.

`createNodeSdkLedgerPort({ ledgerClient, userId, synchronizerParty? })` (from `/node-sdk`) is the transaction port, ready made, over
`@fairmint/canton-node-sdk`'s `LedgerJsonApiClient` (structurally: `getApiUrl`, `makeGetRequest`, `makePostRequest`
and optionally `getPartyId`, so any copy of the client fits with no casts). It posts the interactive
prepare and `executeAndWait` itself, and lists the connected synchronizers for `synchronizerParty` (default: node-sdk's
configured party). `createNodeSdkPartyPort({ ledgerClient, identityProviderId?, userId? })` is the party port: generate
the topology, allocate (a 409 `ALREADY_EXISTS` is confirmed with the lookup and reported `already-existed`) and look the
party up (`GET /v2/parties/{party}`). A non-empty `userId` goes with the allocation, so the participant grants that user
`CanActAs` on the new party (Canton grants no one any rights by default); `createNodeSdkCantonPrivyServer` passes its
own `userId`, the user that prepares and executes. A party that already existed keeps the rights it has: if that user
cannot act or execute as it, a participant admin grants `CanActAs` (or `CanExecuteAs`). To write your own ports instead, map them onto the same client:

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
  that wraps `signRawHash` behind its own prompt is a decline too. Every other Privy error (an API error such as
  `mfa_required` or `policy_violation`, an MFA timeout or failed verification, "Wallet not found", anything unknown) is a
  not-submitted failure: -32000 for a transaction, -32603 for a message, `PRIVY_SIGNING_FAILED` in onboarding, even
  when its message reads like a decline. In onboarding, `safeContext.declinedIn` says where the user declined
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
it is Privy-specific, so this package only turns the Privy wallet into its Ed25519 key. The backend's `listParties` runs `discoverExternalParties` over the port, and the node-sdk port
(`createNodeSdkPartyPort`, `/node-sdk`) is an adapter over node-sdk's `createExternalPartyDirectory`: it pages `GET /v2/parties`
and keeps the `::<fingerprint>` parties. The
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

`npm install @privy-io/node` (0.42.x, the first release with the `canton` chain type) for the ready-made adapter in
`/privy-node`.

```ts
import { createWallet } from "@fairmint/canton-node-sdk/wallets";
import { PrivyClient } from "@privy-io/node";
import {
  createPrivyNodeServerWalletAdapter,
  privyNodeAuthorizationKey,
} from "@fairmint/canton-privy-sdk/privy-node";

// The stage's Privy authorization key (base64 PKCS#8 P-256, as Privy's dashboard gives it). Its public key names the
// wallet's owner; the private key signs each raw-sign request and never enters the SDK's state.
const authorizationPrivateKey = process.env.PRIVY_AUTHORIZATION_PRIVATE_KEY!;
const authorizationKey = await privyNodeAuthorizationKey({
  keyRef: "devnet",
  privateKey: authorizationPrivateKey,
});
const privy = createPrivyNodeServerWalletAdapter({
  // Keep the client's logLevel below "debug": Privy's debug logs print the authorization-signature header.
  client: new PrivyClient({
    appId: process.env.PRIVY_APP_ID!,
    appSecret: process.env.PRIVY_APP_SECRET!,
  }),
  // The authorization context for a key reference; { sign_fns: [...] } signs with a key held in a KMS instead.
  authorizationContext: (keyRef) =>
    keyRef === authorizationKey.keyRef
      ? { authorization_private_keys: [authorizationPrivateKey] }
      : undefined,
});
// The server takes the adapter once: createCantonPrivyServer({ ..., privy }).

const treasury = server.serverWallet({
  kind: "server",
  resourceKey: "devnet/treasury", // one managed wallet per resource key
  displayName: "Treasury",
  authorizationKey, // { keyRef, publicKeyDer }: the stage's P-256 authorization key
  policy: {
    id: "treasury-v1",
    privyPolicyIds: ["<privy policy id>"],
    // Judge the intent: the prepared transaction, the party topology or the message. Deny anything unrecognized.
    authorize: async (intent) =>
      // The treasury party onboarding below, and mint acceptances; nothing else.
      (intent.kind === "party" && intent.partyHint === "treasury") ||
      (intent.kind === "transaction" &&
        intent.commands.every(isMintAccept) &&
        intent.packageIdSelectionPreference === undefined)
        ? { allow: true, decisionId: crypto.randomUUID() }
        : { allow: false, reason: "not a treasury action" },
  },
});
// The caller the server's policy sees, called only after the managed wallet passed its checks, so it carries the key
// checked against Privy.
const caller = (account) => ({
  subject: "server",
  publicKeyDer: account.publicKeyDer,
});

// Once (and safe to repeat): find the managed wallet (or create it, allowCreate: true), then recover or create
// its party.
const { partyId } = await treasury.onboard({
  allowCreate: true,
  caller,
  partyHint: "treasury", // required; requestId defaults to a stable ID
});

const provider = await treasury.provider({ partyId, caller });
await createWallet({ provider, partyId, network: "devnet" }).acceptMintOffer(
  mintOfferCid,
);
```

- The wallet is a Privy `canton` wallet: its `address` must equal
  the key's fingerprint (`fingerprintEd25519PublicKey(publicKeyDer)`, `@fairmint/canton-protocol/party`) exactly
  (`WALLET_PUBLIC_KEY_MISMATCH`), so a Solana or
  Stellar wallet is refused before the policy or Privy is asked to sign anything (and the `/privy-node` adapter refuses
  a wallet Privy reports with another chain type).
- Onboarding finds the wallet by the one external ID derived from `resourceKey` (`deriveCantonPrivyStableId(
"canton_privy", [resourceKey])`) and checks it exactly: key, address, external ID, owner authorization key and
  policy set. `allowCreate` is required: true only for a new lifecycle; false for an existing or uncertain resource,
  where a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY` and never replaced. It is always false for an
  [organization wallet](#organization-wallets-key-quorums), which `server.organization(spec).createWallet()` creates.
- The provider never creates a wallet, and `partyId`'s namespace must be the wallet key's fingerprint
  (`WALLET_PUBLIC_KEY_MISMATCH` otherwise).
- `server.serverWallet(spec)` binds the wallet to the server: its `privy` adapter, `audience` and `networkId`. Its
  `onboard` and `provider` act in process; the server's `policy.writes` is not asked, its `account`, `party` and
  `commands` are. `onboard` (like every SDK call but `provider.request`) throws only `CantonPrivyError`.
- A policy denial is its own code: `MANAGED_POLICY_DENIED` from `onboard`, and from the provider -32000 with
  `data.category: "not-allowed"` and `data.backendCode: "MANAGED_POLICY_DENIED"` (never 4001: it is not the user); a
  policy that throws or answers malformed is -32000. Its status is `providerType: "remote"`
  and `walletKind: "server"`.
- `signMessage` is denied unless `allowMessage` allows the message and the policy authorizes it.
- Its optional `signal` disconnects it. An abort before the signed `execute` was handed to the backend (including from a
  `txChanged` `"signed"` listener) is 4900; once `execute` is handed over it is -32002, because the execute keeps
  running. Only the SDK's own transports (the fetch transport and the in-process transport) can tell that their `execute` was not
  yet sent; an abort a custom `CantonPrivyTransport` reports from `execute` is -32002, like its other `execute`
  failures, unless it carries `data.submitted: false` (-32000) or is a ledger rejection (-32003).
- Raw-sign idempotency keys cover the wallet, the operation, the policy, the payload and its expiry, so a re-prepared
  operation is signed anew.

`createPrivyNodeServerWalletAdapter({ client, authorizationContext })` (`/privy-node`) is thin; every exact check
of key, address, external ID, owner key or quorum, additional signers, policy set and signature stays in the core:

- `findWalletByExternalId` looks the wallet up by its `external_id`. Two wallets for one ID are
  `PRIVY_INVALID_RESPONSE`, and so is a wallet of any chain type but `canton`. The lookup includes archived wallets (`include_archived: true`; Privy hides
  them by default), and an archived wallet is `WALLET_OWNERSHIP_MISMATCH`: it is restored in Privy, never replaced by a
  new wallet (a new key, so a new party).
- The owner comes from the wallet's key quorum (`owner_id`): exactly one authorization key with threshold 1 (or none),
  no users and no nested quorums is a single-key owner; anything else is reported as the owner quorum (an
  [organization wallet](#organization-wallets-key-quorums)), with Privy's `additional_signers`. The core checks either
  exactly against the wallet's config (`WALLET_OWNERSHIP_MISMATCH`), so a quorum-owned wallet is refused for a
  single-key config and the reverse, before any signing. The wallet's key must not be shared with another wallet: a
  wallet whose key was ever exported or imported, one derived from another wallet (Privy's `parent_wallet_id`, an HD
  wallet sharing its root's seed, whose owner may differ), or one with no owner, is `WALLET_OWNERSHIP_MISMATCH` too. So
  is an additional signer with a non-empty `override_policy_ids`: Privy enforces that policy for the signer instead of
  the wallet's `policy_ids`, so the core's exact policy check would not cover it (the core's config has no overrides).
  An owner quorum or signer list it cannot read is `PRIVY_INVALID_RESPONSE`.
  `public_key` (hex, `00` and the 32-byte key) is converted to its DER form by the adapter.
- `createWallet` calls `wallets().create` with `chain_type: "canton"`, the external ID, `owner: { public_key }`, the
  policy IDs and the SDK's idempotency key; `createKeyQuorumWallet` the same with `owner_id` (the quorum) and
  `additional_signers`.
- `rawSign` calls `wallets().rawSign` with `params: { hash: "0x" + payloadHex }` (no rehash, no prefix), the SDK's
  idempotency key, `request_expiry` (the operation's expiry) and the `authorization_context` for the wallet's `keyRef`
  (for a key quorum, exactly the approvals the core passes; see below).
  No context for the key (`undefined`, empty, or a throw) is `AUTHORIZATION_KEY_UNAVAILABLE`, and Privy is not called.
  A context's `sign_fns` (a KMS key) that throws is `AUTHORIZATION_KEY_UNAVAILABLE` too, retryable and with no cause:
  `@privy-io/node` calls them before any request, so no request reached Privy.
  The response must be `encoding: "hex"`; the core then verifies the signature against the party's key.
- A Privy failure is `PRIVY_UNAVAILABLE` with `safeContext.privyStatus` (the HTTP status) only and no `cause`: Privy's
  error echoes the response body and carries the headers. It is retryable for a connection failure, 408, 429 and 5xx.
- `@privy-io/node`'s `wallets().create` and `rawSign` take no abort signal, so an abort leaves the request running; the
  SDK still stops waiting for it.

A hand-written `CantonPrivyServerWalletAdapter` returns `PrivyServerWalletRecord`s (Privy's `public_key` as DER
base64, as `privyCantonWalletPublicKeyDer` reads it from a linked account), sends the hash unchanged as `0x` + `payloadHex`, and returns the `signature` as
`signatureHex`. Every record carries `additionalSignerIds`, Privy's `additional_signers[].signer_id` (`[]` when there
are none), for a single-key wallet too: a record without it is `PRIVY_INVALID_RESPONSE`, before the policy or any
signature.

## Organization wallets (key quorums)

An organization wallet is a `server` `canton` wallet owned by a Privy
[key quorum](https://docs.privy.io/controls/key-quorum/overview) instead of the app's single authorization key: an
m-of-n set of Privy users and P-256 authorization keys (the app's own key may be one of them). Several people, or a
delegate, approve each signature. Privy enforces **who** approves; for `canton` (a Tier 1 chain) its transaction
policies cannot judge **what** is signed, so the backend's command policy and the wallet's `policy` stay the content
check, as for any managed wallet.

### Setup at a glance

The same steps serve one signer and m of n; only the quorum differs.

1. **Create the key quorum** and the policy it owns: `createPrivyNodeOrganizationQuorum` (`/privy-node`, see
   [Over `@privy-io/node`](#over-privy-ionode)) with the members' Privy user IDs and a threshold: `userIds: [alice]`
   and `threshold: 1` for one signer, three users and `threshold: 2` for 2 of 3. Store `keyQuorum` and `policyId` with
   the organization.
2. **Create the wallet** with `server.organization({ wallet }).createWallet()`, `wallet.keyQuorum` being that quorum
   ([below](#the-wallet-and-the-backend)). Store `walletId` and the key: the party ID will be
   `partyHint::publicKeyFingerprint`.
3. **Configure the server** with `organization` (`keyQuorum`), `policy.organization.actor`, an explicit shared
   `replayStore`, `parties` and `privy`, and declare the organization's token actions once with
   `cantonPrivyOrganizationTokenActions`: that list is both the wallet's `policy` and the server's `policy.commands`.
4. **Create the party.** `org.proposeParty` proposes it; each member's browser checks the ticket
   (`verifyCantonPrivyOrganizationTicket`) and the member approves (`org.approveParty`). The
   approval that meets the threshold allocates the party: with one signer, the first one.
5. **Act as the organization.** `createNodeSdkCantonPrivyOrganizationTokenWallet` (`/node-sdk`) proposes a CNTN token
   action (accept a mint offer, transfer, request a burn, ...) with no template ID, `org.openIntent`
   opens its Privy intent, and the members approve it the same way
   ([Accept a CNTN mint offer](#accept-a-cntn-mint-offer-as-an-organization)). Any other single Ledger API command
   goes through `org.proposeTransaction`.
6. **Change the signers** when people join or leave, on the same wallet and party
   ([Changing the signers](#changing-the-signers)).

Two runnable examples take every step against an in-memory Privy and participant, with the SDK's real backend and
functions: `npm --prefix demo run org:one-signer` and `npm --prefix demo run org:m-of-n`
([`demo/server/organization`](demo/server/organization), see [Demo](#demo)).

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

### Who owns what

- **The SDK owns Canton and CNTN:** the party topology and its multi-hash, the prepared transaction and its hash,
  which token actions exist and how node-sdk builds each (an app never names a template, not even to accept a mint
  offer), the content checks, and the replay and signer checks before anything executes.
- **The app owns its organizations and their people:** who the members are and the threshold, who may propose,
  approve, reject or change the signers (`policy.organization.actor`, asked for every kind of proposal, deny by
  default), where members approve (in the app, which
  relays the member's Privy access token for one call, or in Privy's dashboard, which a resume job then completes),
  how many proposals may wait at once, and the whole approval UX. The SDK enforces no signer policy; an app may also
  enforce its rules in its own routes.

**One signer is discouraged.** A quorum of one user at threshold 1 works (every approval executes at once), but the
party's key is the wallet's and can never be rotated: if that one person loses their Privy login, the organization
loses its wallet, its party and everything the party holds. A threshold every member must meet (n of n) has the same
risk. Prefer a backup signer (a threshold below the member count: 2 of 3, or at least 1 of 2) and logins the company
controls, and add one before a sole signer leaves (the one-signer example ends by adding one). Whether to forbid a
single signer, warn about it or allow it is the app's decision; see [Departed signers](#departed-signers) for
recovery.

### The wallet and the backend

Everything a single-key managed wallet gets applies unchanged: the external ID is
`deriveCantonPrivyStableId("canton_privy", [resourceKey])` (looked up with the adapter's `findWalletByExternalId`), the
wallet must be Privy's `canton` wallet whose address is its key's fingerprint, onboarding requires `partyHint` and
recomputes the topology multi-hash, and every transaction (synchronous or proposed) is prepared by the backend, which
recomputes the prepared-transaction hash and checks the transaction's content (scheme, `actAs`, command ID,
synchronizer, times) before anything is issued. Privy, synchronously or through an intent, only ever signs that
backend-recomputed hash, and every signature is verified against the party's key before execute.

Declare the quorum on the wallet. It is checked against Privy's wallet record exactly, before anything is signed: the
owner quorum's ID, its threshold, every user and key member, no nested quorum, and the wallet's additional signers
(none unless `additionalSignerIds` lists them, since a signer can sign without the owner). Any difference is
`WALLET_OWNERSHIP_MISMATCH`. The adapter's single-key `createWallet` takes no signers, so a single-key wallet with
`additionalSignerIds` is never created by `allowCreate` (`MANAGED_WALLET_REQUIRES_RECOVERY`, before Privy is asked):
create it with its signers at Privy first.

```ts
const wallet = {
  kind: "server",
  resourceKey: "devnet/org/acme",
  displayName: "Acme treasury",
  authorizationKey, // the app's key; it approves as a member only when it is one
  privy, // the adapter, with the intent methods below
  policy, // the content check, as for any managed wallet
  keyQuorum: {
    keyQuorumId: "<privy key quorum id>", // the wallet's owner_id
    threshold: 2,
    userIds: ["did:privy:alice", "did:privy:bob", "did:privy:carol"],
    authorizationPublicKeysDer: [], // or [authorizationKey.publicKeyDer]
  },
  // additionalSignerIds: ["<delegate key quorum id>"],
} as const;
```

Create the wallet on its own, once the app decided to create the organization (its members, threshold, signers and
policies come from the app's server configuration, never from request input). It needs the adapter's
`createKeyQuorumWallet`, finds the wallet first by the SDK's external ID (never derive it yourself) and checks a found
or created wallet exactly. A retry after a lost answer or a crash carries the same idempotency key, so it finds or gets
the same wallet. It asks no backend and signs nothing:

```ts
const { walletId, publicKeyDer, publicKeyFingerprint } = await server
  .organization({ wallet })
  .createWallet();
await db.saveOrganizationWallet({ walletId, publicKeyDer }); // party IDs are `${partyHint}::${publicKeyFingerprint}`
```

Every other call only finds the wallet: a missing one is `MANAGED_WALLET_REQUIRES_RECOVERY`, and a server wallet's
`onboard` refuses `allowCreate: true` for a `keyQuorum` wallet (`INVALID_SIGNING_REQUEST`, before Privy is asked).

The server must offer organizations, and decides who may act (deny by default):

```ts
const server = await createCantonPrivyServer({
  // ...as above
  // Required with organization: one durable store shared by every instance (see Outcomes below).
  replayStore,
  privy, // the adapter, with the intent methods below
  policy: {
    // ...as above
    organization: {
      // Your own organization rules, by kind. Exactly true allows; anything else is 4100. This one hook also judges
      // signers and wallet/policy changes: a hook that ignores `kind` lets any member change the signers or hand the
      // wallet to a new owner.
      actor: async (input) => {
        switch (input.kind) {
          case "transaction":
          case "party": // your record of the organization's members and delegates
            return isOrgMember(
              input.caller.userId,
              input.account.partyId,
              input.action,
            );
          case "signers": // your signer policy (user IDs without did:privy:; `account` is optional here)
            return maySetSigners(
              input.caller,
              input.action,
              input.from,
              input.to,
              input.approver,
            );
          case "change": // owner, policy owner, additional signers, policies: only an explicit admin rule
            return isOrgAdmin(
              input.caller.userId,
              input.walletId,
              input.change,
            );
          default:
            return false;
        }
      },
    },
  },
  organization: {
    // Your current declaration of the organization's signers: the key quorum you pass as `wallet.keyQuorum`.
    keyQuorum: async ({ account }) =>
      (await findOrganizationByParty(account.partyId)).keyQuorum,
    // maxTtlMs: 24 * 60 * 60_000, // the default and the maximum
    // maxPartyTtlMs: 72 * 60 * 60_000, // party proposals: the default and the maximum (Privy's intent expiry cap)
  },
});
```

`policy.organization.actor` receives `kind`: `"transaction"`, `"party"` for the organization's own party (below),
`"signers"` for a change of its signers ([Changing the signers](#changing-the-signers)), or `"change"` for a change of its
wallet's owner, a policy's owner, its additional signers or its policies. A hook that does not branch on `kind` judges
all four alike, so a rule written for transactions would also let a member change the signers or the wallet's owner;
`account` is optional for `signers` and `change`. For `transaction` and `party`, it is asked
for `propose` (at `prepare` and `prepareParty`), `approve` and `reject` (the `organizationAction` op, which checks the
binding token and signs nothing), `close` (the same op, when an intent ended unsigned: asked before an operation that
has not expired by the backend's clock is claimed, since the backend has only the caller's word for Privy's end; an
expired operation closes without asking, so allow `close` to everyone who may approve or reject; the same holds for a
signed intent the SDK refused because the current signers did not approve it, which closes without asking once
`keyQuorum` below changed since prepare), and `execute` (at
`execute` and `allocateParty`, before the replay claim, so a refused caller leaves the operation for an allowed one).
It is asked for every call marked an organization's: the organization methods, and a `keyQuorum` wallet's
synchronous provider and onboarding, mark all of theirs. Without `organization`, a server refuses an organization
`prepare` or `prepareParty` (-32602) and `organizationAction` (-32601). `server.organization(spec)` calls the server
in-process, with the `caller` the app passes for the person acting; an app that also mounts an organization server's
`handle` on a route reads
[An organization backend served over HTTP](#an-organization-backend-served-over-http).

`keyQuorum` is the backend's own record of whose approval an operation needs. An organization `prepare` or
`prepareParty` keeps a digest of the signers it returns in the binding token, and `execute` and `allocateParty` ask it
again before the replay claim. An operation prepared under other signers is closed (claimed, so it can never execute)
and refused with `submitted: false` (-32000, `data.superseded: true`; the SDK reports it as `STATE_CONFLICT`); one
already claimed is -32002. So a signers change (below) fails every operation prepared under the old signers, whoever
submits a signature and however: the SDK's own count of whose approvals produced a signature runs only inside its
resume and approve calls, while a member with a ticket could send a signature to an HTTP-mounted backend directly. A
throw or an invalid answer refuses the call (-32603, `submitted: false`) and leaves the operation unclaimed.

It is never asked for `findParty` or `listParties`, including the lookup a party proposal or onboarding runs first and
the recovery after -32002: `policy.account` alone gates them. A lookup decides nothing (a party it finds already has
the wallet key's namespace and is hosted on this participant, so the quorum signed its topology), but it does call
`policy.party.onAllocated` with outcome `recovered` for any caller `policy.account` admits: that record is not the
organization's approval.

### An organization backend served over HTTP

In-process, the SDK marks every organization call. When the server's `handle` is also mounted on a route (so a
client could leave the `organization` flag out and skip `policy.organization.actor`), have `policy.account` mark the
organization's party:

```ts
account: async (caller, claimed, op) => {
  const org = await findOrganizationByParty(claimed.partyId);
  if (org) return (await isOrgMember(caller.userId, org)) ? { ...claimed, organization: true } : null;
  return personalAccount(caller, claimed, op); // a personal account returns just the account
},
```

The backend then refuses that account's `prepare`, `prepareParty` and `allocateParty` sent without `organization`, and
an `execute` of an operation that was not prepared as an organization's (-32602, `submitted: false`, before any hook,
ledger call or claim). Lookups and ledger reads need no flag. Any `organization` value but `true`, `false` or absent is 4100. Without the marker the hook still runs for every call that says it is an organization's, so an unmarked HTTP
caller could prepare the organization's party's transaction or topology as a plain one, with the backend's own `ttlMs`.
It still could not sign it: that takes the quorum's approvals at Privy.

Over HTTP the backend still checks everything it checks in-process: the binding token, the signature against the
party's key, `policy.organization.actor` for every write, the command policy again at execute, and the signers digest
(`organization.keyQuorum`), so a signature the current signers did not approve never executes, whoever posts it. Two
things rest on the caller there. The caller is whatever the route's own authentication derives (never the request
body). And `organizationAction` `close` of a live operation takes the caller's word that Privy's intent ended unsigned:
a caller `policy.organization.actor` allows to close can end a live proposal, the same power as `reject`. So over HTTP allow
`close` only to callers who may reject; an expired operation closes without asking either way.

### Approvals in the call (synchronous)

When enough approvals are at hand, the managed provider and onboarding sign at once: the app's key (when it is a member) and each member's Privy access token go to the adapter's `rawSign` as
`quorum: { authorizationKeyRefs, userJwts }`, which it passes as Privy's `authorization_context`.

```ts
const provider = await server.serverWallet(wallet).provider({
  partyId,
  caller: { userId: "did:privy:alice" },
  approvals: { users: [{ userId: "did:privy:alice", jwt: aliceAccessToken }] },
});
```

Each user must be a distinct member.
Onboarding (`server.serverWallet(wallet).onboard` with `partyHint` and `allowCreate: false`, once
`createWallet()` created the wallet) signs the topology multi-hash the backend recomputed, under the
same checks as a single-key wallet's; its recovery (`findParty`) signs nothing and needs no approvals. It is an
organization's party proposal decided in one call: `prepareParty` and `allocateParty` are marked `organization`, so the
server needs `organization` (and so an explicit `replayStore`; without it, -32602 before any signature), asks
`policy.organization.actor` for `propose` and `execute` (kind `party`), and claims the allocation once (a lost answer is -32002;
onboarding again recovers the party). Tokens are never put in an error or event.

### Approval over time (Privy intents)

When the members approve at different times:

```ts
const org = server.organization({ wallet, partyId }); // the server's privy adapter, audience and backend
// 1. Propose: prepare (approved by the command policy and the wallet's policy) and a Privy raw-sign intent.
const { ticket } = await org.proposeTransaction({
  caller: { userId: "did:privy:alice" },
  command, // exactly one Ledger API command
  ttlMs: 4 * 60 * 60_000, // required: from 1 minute to the backend's organization.maxTtlMs (24 hours at most)
});
await db.saveProposal(ticket); // plain JSON, no secret

// 2. Each member approves, here or in Privy's dashboard. The approval that meets the threshold also executes.
await org.approveTransaction({
  caller: { userId: "did:privy:bob" },
  ticket,
  approval: { userId: "did:privy:bob", jwt: bobAccessToken }, // or { authorizationKey: true }
});

// 3. Any instance, any time (a job, a webhook on Privy's intent.executed): pending, or executed.
const status = await org.resumeTransaction({
  caller: { userId: "job" },
  ticket,
});

// Or reject it, so it can never be signed.
await org.rejectTransaction({ caller: { userId: "did:privy:alice" }, ticket });
```

- **Lifetime.** `ttlMs` is the prepared operation's lifetime and the intent's custom expiry. The backend caps it at
  `organization.maxTtlMs` (default and maximum 24 hours: Canton's default `preparationTimeRecordTimeTolerance`, past
  which the synchronizer refuses a prepared transaction however it was signed), and at a token-wallet transfer's or
  burn's own `executeBefore`, measured when the operation is issued (time spent preparing counts) and applied to every
  operation, a synchronous quorum provider's (the backend's own `ttlMs`) included; less than 1 second left
  is -32602 (`submitted: false`). Under hashing scheme V3 the expiry is also the prepare request's `maxRecordTime`, and
  the prepared transaction's own `maxRecordTime` clamps it, as for every transaction. Lower `maxTtlMs` if your synchronizer's tolerance is lower. Each execute deduplicates for
  the operation's whole lifetime plus 5 minutes, so keep the participant's maximum deduplication duration (7 days by
  default) above that. The ledger may still refuse a transaction that waited (a contract archived meanwhile, a ledger
  time bound passed): that is -32003, nothing happened, and the organization may propose again.
- **Resumable anywhere.** Nothing lives in memory. The ticket holds the backend's binding token, which carries the
  prepared transaction and is checked with the shared `secret`; the intent's state lives at Privy; and the ledger's
  deduplication and the shared `replayStore` make the execute happen once. Store the ticket with your proposal.
- **Checked on every call.** The ticket's wallet, party, key and audience. Before an approval, a rejection or a
  resume the backend authenticates the binding token and returns its operation (a resume accepts an expired one); the ticket must hold exactly that operation, and
  the intent is read and must be a `RAW_SIGN` intent on this wallet over exactly its hash (`SIGNER_PARTY_MISMATCH`
  otherwise, so a tampered ticket, even one whose payload and intent were swapped for another proposal's, can never make
  a member approve or reject another intent, and its `expiresAt` or any other field decides nothing). Privy's signature is verified against the party's key before execute, and
  again by the backend against the authenticated payload; the execute is marked an organization's, so a ticket built
  from a plain `prepare` is refused (-32602) instead of skipping `policy.organization.actor`.
- **Outcomes.** `pending` (with Privy's per-quorum `approvals`) or `executed` (`commandId`, `updateId`,
  `completionOffset`). One intent's unsigned end does not prove the operation was never submitted (another intent
  over the same hash may have executed it, and a pending answer may be stale), so each unsigned end first **closes**
  the operation at the backend: it claims the operation in the replay store as an execute would, which only succeeds
  when no execute was ever accepted, and stops any later one. A still `pending` or `processing` intent closes it only
  once the authenticated operation expired by the backend's own clock, so a live operation is never closed. Only then is a rejected intent `USER_REJECTED`, an
  expired one (or an unsigned one past the prepared operation's expiry) `SIGNING_REQUEST_EXPIRED`, a failed or
  dismissed one `PRIVY_SIGNING_FAILED` (`PRIVY_POLICY_DENIED` when Privy's policy for the wallet refused the signature:
  the intent `failed` with HTTP 400): nothing was submitted and nothing can be, so the organization may propose
  again. When the operation was already claimed, the answer is -32002 (outcome unknown): the store cannot tell an
  execute from an earlier close, so **keep the first answer**; a later resume, approval or rejection of a closed
  operation is -32002 as well. `org.rejectTransaction` closes the operation too. It is -32002 when the
  intent was already signed (whatever the store can tell) or the operation was already closed or submitted; a dangling
  `pending` intent of such an operation is still rejected at Privy first. A resume after the execute is the backend's -32002 (already submitted), and so is an
  approval or a rejection once the prepared operation expired. For -32002, look the command up by
  `ticket.prepared.requestId` (the command ID). This rests on the replay store, so a backend with `organization` needs
  an explicit `replayStore`: one durable store shared by every instance (a database row with a unique key, Redis
  `SET NX` without expiry); the in-memory store fits only a single instance that never restarts while proposals are
  open. When the store also offers the optional read-only `isClaimed` (the in-memory store does), a resume or an
  approval of an operation already closed or submitted is -32002 at once, never `pending` (a duplicate intent of a
  closed operation, for example) and no approval is recorded; without it, such an answer stays `pending` until the
  operation's own close or execute, which decide either way.
- **Rejection is a veto.** `org.rejectTransaction` (and the party and signers rejections) reject
  the intent at Privy with the app secret, so one caller `policy.organization.actor` allows for `reject` ends the proposal alone.
  To require n - m + 1 rejections instead, record each member's rejection in the app and allow `reject` only once
  enough did. A cap on proposals waiting at once is the app's too (`policy.organization.actor` for `propose`).
- **Where members approve.** `approval: { userId, jwt }` relays the member's Privy access token to the server for that
  one call (never stored, never in an error or event). A member may instead approve in Privy's dashboard; a resume
  (a job, or Privy's `intent.executed` webhook) then executes it. Which one, and the UX around it, is the app's.
- **Not supported.** Nested key quorums; intents for messages.

### Prepare, then open

`org.proposeTransaction` is two steps, which an app can call itself to store the proposal (and take its own locks) before any Privy intent exists:

```ts
// 1. No Privy write: backend prepare, the command policy, the wallet's policy. A draft never opened never executes.
const draft = await org.prepareTransaction({
  caller: { userId: "did:privy:alice" },
  command,
  ttlMs,
});
await db.insertProposal({ status: "drafted", draft }); // with the app's lock rows, in one transaction

// 2. Opens the Privy intent (any instance, for example a refresh job): pending, with the ticket to store.
const { ticket } = await org.openIntent({ caller: refreshJob, draft });
await db.markPending(ticket);
```

`org.openIntent` checks the stored draft as a ticket is checked (wallet, party, key, audience, and
the backend authenticates its binding token: a swapped payload is `SIGNER_PARTY_MISMATCH`), refuses an expired one
(`SIGNING_REQUEST_EXPIRED`) and one already closed or submitted (-32002), all before Privy is asked; it asks
`policy.organization.actor` nothing (the proposal was authorized at `prepare`). Privy has no idempotency key for intents, so
opening one draft twice opens two intents over the same hash: both sign the one operation, which executes at most
once, but approvals may be split. Open a draft once and store the ticket.

**Checked again at execute.** An organization operation's binding token keeps its command and disclosed contracts,
and the server's execute asks `policy.commands` again (`operation: "organization.execute"`, after
`policy.organization.actor`, before the replay
claim). The policy in force at execute decides: removing an action fails proposals still pending (4100,
`category: "not-allowed"`, `submitted: false`; a throwing policy is -32603, `submitted: false`), and the operation stays
unclaimed, so allowing the action again lets a later resume execute it.

### The organization's token actions

`cantonPrivyOrganizationTokenActions` (from `/server`) declares the CNTN token actions an organization may take, each
`true` or a rule, and builds both content checks from that one list:

```ts
import {
  cantonPrivyOrganizationTokenActions,
  tokenStandardPolicy,
} from "@fairmint/canton-privy-sdk/server";

const ORG_ACTIONS = cantonPrivyOrganizationTokenActions({
  "transfer.accept": true,
  "mintOffer.accept": true,
  "preapproval.create": ({ partyId, command }) =>
    command.receiver === partyId && command.instrumentAdmin === ISSUER,
});

const wallet = {
  // ...as above
  policy: ORG_ACTIONS.walletPolicy({
    id,
    privyPolicyIds: [policyId],
    partyHint: org.partyHint,
    partyId: org.partyId,
  }),
};
const server = await createCantonPrivyServer({
  // ...as above
  policy: {
    // ...as above
    // `personal` is the policy for every other account's command, when this server also serves personal wallets;
    // without it, they are denied. The preapproval coverage read goes through the server's ledger.
    commands: ORG_ACTIONS.commandPolicy({ personal: tokenStandardPolicy() }),
  },
});
```

- The actions are every CNTN action (`CNTN_TOKEN_ACTIONS`, root entry): `transfer.accept`, `transfer.reject`,
  `transfer.withdraw`, `mintOffer.accept`, `mintOffer.reject`, `preapproval.create`,
  `preapproval.remove`, `transfer`, `burn.request`, `burn.cancel` (`lock.release`, Canton Coin's own
  lock release, is not one). An empty list, an unknown action or a rule that is neither `true` nor a function throws
  `INVALID_SIGNING_REQUEST`. Each rule receives the organization's party and the command, read back and typed for its
  action; only exactly `true` allows, and a throw denies.
- `walletPolicy` allows the organization's party topology (exactly `partyHint`, and `partyId` once known), and a
  transaction only for `partyId` (never while it is null), with no package preference, of a declared action its rule
  allows. Every message is denied.
- `commandPolicy` is `tokenStandardPolicy` narrowed to the declared actions (the published argument checks:
  the organization's own party, node-sdk's exact shapes), with each rule, for an organization operation. It is what
  the execute re-check above asks. The server tells it an organization operation from any other account's command
  (`account.organization: true` or `false` in its input), so one server can serve both: a command that is not an
  organization's goes to `personal`, and is denied without it.

### Accept a CNTN mint offer as an organization

`createNodeSdkCantonPrivyOrganizationTokenWallet` (from `/node-sdk`) runs each action through node-sdk's own wallet, so an
app never names a template or builds a command:

```ts
import { createNodeSdkCantonPrivyOrganizationTokenWallet } from "@fairmint/canton-privy-sdk/node-sdk";

const org = server.organization({ wallet, partyId });
const orgWallet = await createNodeSdkCantonPrivyOrganizationTokenWallet({
  server, // its audience, network and privy adapter
  wallet,
  partyId,
  auth: { userId: "did:privy:alice" }, // the member proposing
  actions: ORG_ACTIONS,
  network: "devnet",
  // maxTtlMs: 24 * 60 * 60_000, // the longest approval window; keep it at most organization.maxTtlMs
});

// 1. Propose: node-sdk builds the accept, the SDK checks it is exactly that, the backend prepares it. No Privy write.
const [offer] = (await orgWallet.loadState()).mintOffers;
const { draft, locks, summary } = await orgWallet.propose({
  type: "mintOffer.accept",
  mintOfferCid: offer.contractId,
});
await db.insertProposal({ draft, summary, locks }); // one lock row per key, unique per organization

// 2. Open the Privy intent and store the ticket.
const { ticket } = await org.openIntent({
  caller: { userId: "did:privy:alice" },
  draft,
});
await db.markPending(ticket);

// 3. Each member approves; the approval that meets the threshold executes it (with one signer, the first).
await org.approveTransaction({
  caller: { userId: "did:privy:bob" },
  ticket,
  approval: { userId: "did:privy:bob", jwt: bobAccessToken },
});
```

- `propose(action)` takes one of the declared actions (`{ type: "mintOffer.accept", mintOfferCid }`,
  `{ type: "transfer", receiver, instrumentId, amount, memo?, executeBefore? }`, ...; checked at runtime too). It
  reads the party's state, runs node-sdk's method on a fresh wallet whose provider catches the one submission before
  anything is signed (exactly one command acting as the party only; every method but reads is refused), checks that the
  command is exactly the action asked for (the contract; for a preapproval the party as receiver and the admin and
  instruments asked for; for a transfer or burn the party as sender or holder, the receiver, amount, instrument and
  deadline), then prepares it: `org.prepareTransaction`, so both policies run and no intent exists
  yet.
- It returns the draft, the parsed `command`, `locks` (`contract:<cid>` for the offer, burn request or preapproval an
  action consumes, so accepting and rejecting one offer collide; `holding:<cid>` for each holding a transfer or burn
  spends; `preapproval:<admin>` for a preapproval create), and `summary`: the describer's `title`, `description` and
  `lines`, and the facts an app's own view needs (`contractId`, `amount`, `instrumentId`, `sender`, `receiver`,
  `executeBefore`, `reference`, `memo`, a preapproval's `instrumentAdmin` and `instrumentIds`, a transfer's
  `transferKind`).
- Approval windows. Accepting a transfer or mint offer: `maxTtlMs`, ending a minute before the offer's deadline (less
  than a minute left is `SIGNING_REQUEST_EXPIRED`; an expired offer is `STATE_CONFLICT`). A transfer or burn request:
  its `executeBefore` defaults to the end of the approval window plus node-sdk's own window (24 hours for a transfer,
  7 days for a burn), so the receiver (or the registrar) keeps that time after the members approve; a given
  `executeBefore` shortens the approval window to keep 1 hour after it,
  and one that cannot, after a minute of approval, is `INVALID_SIGNING_REQUEST`. A transfer's approval window also ends
  5 minutes before its `requestedAt` (node-sdk's, now - 60 s) turns 24 hours old, as the backend expires every transfer
  (Splice 0.10.x refuses an older one): at most 24 hours less 6 minutes, and less than a minute left is
  `SIGNING_REQUEST_EXPIRED`. Mind a server command policy's `burn` window (`tokenStandardPolicy({ burn })`): a burn's default deadline is up to 8 days out.
  Everything else: `maxTtlMs`.
- A contract the action names that is not in the party's state is `STATE_CONFLICT`. node-sdk's own refusals
  (`WalletError` `already-exists`, `insufficient-balance`, `kind-changed`, ...) and DA registry errors pass through
  unchanged; a submission that is not exactly the action asked for is `INVALID_SIGNING_REQUEST`, and nothing is
  prepared. `loadState()` is node-sdk's wallet state of the party, read as the party through the managed provider.

### The organization's party

Creating the organization's party works the same way as a transaction: the server proposes it, each member approves it
whenever they sign in, and the approval that meets the threshold gets Privy's signature and allocates the party. No
member's access token is stored. A server wallet's `onboard` with `approvals` still works when every approval is at
hand in one call.

```ts
// The server needs parties and organization.
const org = server.organization({ wallet });
// 0. Once: create the quorum-owned wallet (the proposal never creates it).
await org.createWallet();

// 1. Propose (once): a party the participant already has comes back allocated, outcome "recovered".
const proposal = await org.proposeParty({
  caller: { userId: "did:privy:alice" },
  partyHint: "acme", // required: an app label, checked before Privy is asked
  ttlMs: 3 * 24 * 60 * 60_000, // required: from 1 minute to organization.maxPartyTtlMs (72 hours at most)
});
if (proposal.status === "pending") await db.saveProposal(proposal.ticket); // plain JSON, no secret

// 2. Each member, whenever they sign in. The approval that meets the threshold also allocates the party.
const status = await org.approveParty({
  caller: { userId: "did:privy:bob" },
  ticket,
  approval: { userId: "did:privy:bob", jwt: bobAccessToken }, // used now, never stored
});
if (status.status === "allocated") await db.saveParty(status.partyId);

// 3. Any instance, any time (a job, or Privy's intent.executed webhook): pending, or allocated.
await org.resumeParty({ caller: resumeJob, ticket });

// Or reject it, so this proposal can never be allocated.
await org.rejectParty({ caller: { userId: "did:privy:alice" }, ticket });
```

- **Party ID.** `ticket.prepared.partyId` (and `status.partyId`): `partyHint::fingerprint` of the wallet's key. The
  calls after the proposal take no `partyId`: the ticket names it, and it must be in the wallet key's namespace.
- **Lifetime.** `ttlMs` is the proposal's lifetime and the intent's expiry, capped by the backend's
  `organization.maxPartyTtlMs` (default and maximum 72 hours). Canton sets no deadline between generating a party's
  topology and allocating it: `generateExternalPartyTopology` builds a serial-1 `Replace` transaction with no timestamp,
  and `allocateExternalParty` checks only that serial and the synchronizer's current protocol version. So the bound is
  Privy's intent expiry, which Privy honoured at 72 hours and refused at 7 days on DevNet
  ([Verified on DevNet](#verified-on-devnet)); the SDK never requests more than 72 hours. A synchronizer upgrade between the proposal and the allocation makes the allocation
  fail; the organization then proposes again.
- **The topology is the backend's, checked.** The proposal looks the party up first (`findParty`; a failing lookup is
  the proposal's error, never a proposal without one), and the backend's `prepareParty` checks the participant's
  topology and recomputes its multi-hash (see Party onboarding) before the proposal is issued, so before the wallet's
  policy and the Privy intent: the members only ever approve the backend's own multi-hash. The allocation checks the
  topology, the signed hash and the party hint again before the claim, so a refusal there leaves the proposal
  allocatable.
- **Checked on every call, as for transactions.** The backend authenticates the ticket's binding token and returns its
  operation, and the call acts only on that. The intent must be a `RAW_SIGN` intent on this wallet over exactly that
  multi-hash. Privy's signature is checked against the wallet's key before the allocation, and again by the backend.
  The allocation is marked an organization's (`organization: true`), so it asks `policy.organization.actor` for `execute` (kind
  `party`) and claims the proposal just before the ledger is asked (inside `allocate()` when the backend has an
  `policy.party.allocate` hook). A hook that refuses the party before `allocate()` leaves the approved proposal
  allocatable, so its `submitted: false` holds and a later resume allocates it. A plain onboarding topology can never be allocated this way, and a proposal never
  through plain onboarding.
- **Outcomes.** `pending` (with Privy's `approvals`), or `allocated` with outcome `created` or `already-existed`
  (this call allocated it). A rejected, expired, failed or dismissed proposal is closed in the replay store first, then
  reported as `USER_REJECTED`, `SIGNING_REQUEST_EXPIRED`, `PRIVY_POLICY_DENIED` or `PRIVY_SIGNING_FAILED`: nothing was allocated, and this
  proposal can never be. Propose the party again; the new proposal is claimed apart. A second resume or approval
  after the allocation allocates nothing: the proposal is already claimed. When the backend's `findParty` finds the party
  on the participant, the answer is `allocated` with outcome `recovered`; when the lookup fails or does not find it, it
  is -32002 (outcome unknown). A cancellation once the allocation was handed to the backend is -32002 too.
- **One approval approves the topology.** Every proposal of one party has the same multi-hash, so a signature from any
  of them could allocate it. That is harmless: they all create the same party, and a second allocation reports
  `already-existed`.

### Check a ticket in the member's browser before approving

A member approves a raw hash at Privy, so whoever built the proposal (the app's server) is trusted for what that hash
means unless the member's own browser checks it. `verifyCantonPrivyOrganizationTicket` (`./browser` only, not the root:
it loads canton-protocol's `/transaction` entry, about 47 kB gzipped) does that, with no network call and no Privy SDK:

```ts
import { verifyCantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/browser";

const checked = await verifyCantonPrivyOrganizationTicket({
  ticket, // the proposal's ticket, as JSON from the app's server (untrusted)
  intent: { intentId, walletId, hashHex }, // read from Privy, not from the server
  walletId: organization.walletId,
  partyId: organization.partyId,
  participantUid, // the participant's `name::1220…`, for a party ticket
});
// checked.description: the approval prompt; checked.tokenWalletCommand: e.g. { action: "mintOffer.accept", ... }
```

- **What it checks.** The ticket's binding token carries the prepared transaction (or the party topology); the check
  recomputes its hash with canton-protocol, requires it to equal the ticket's payload and the intent's hash, the
  transaction to act as `partyId` alone under the ticket's command ID and synchronizer (or the topology to onboard
  exactly `partyId` with the wallet's key on `participantUid` alone), and the ticket, intent and app to name the same
  wallet and intent. It cannot check the token's HMAC (only the backend can) and does not need to: the hash binds the
  bytes it reads.
- **What it returns.** For a transaction, every command read back from the transaction's root nodes, in order
  (`commands`, 1 to 8, the Ledger JSON API's encoding, templates as `#<package name>:<module>:<entity>`), the
  token-wallet action it is when it is exactly one such command (`tokenWalletCommand`, or null), and `description`, the prompt `describeCantonPrivySigningIntent` builds, with the
  DA registry contracts the transaction consumes read from the transaction itself, so an accept says "Receive 100 of
  instrument "CNTN"" without the app knowing a template ID. For a party, the party, its hint and key.
- **Refusals** are `CantonPrivyError`s with `safeContext.reason`: `SIGNER_PARTY_MISMATCH` for another wallet,
  intent, party or hash, or a topology that is not this party's; `INVALID_SIGNING_REQUEST` for a malformed argument or
  ticket, a transaction it cannot verify, or one that is not 1 to 8 readable commands; `SIGNING_REQUEST_EXPIRED` once
  the proposal expired.
- **Limits.** The transaction's consequences are computed by the packages the confirming participants vetted; an
  interface exercise names its interface's package by ID only, and is recognised by the interface's module and entity
  name. Input contracts are authenticated by their contract IDs and are not listed. A transaction ticket needs
  WebCrypto's `crypto.subtle.digest` (a secure context).
- **Get the intent from Privy.** The check defends against a compromised server only when `intent` (and `walletId`,
  `partyId`) come from somewhere the server does not control: Privy's client SDK, or the organization's own record.

### Changing the signers

An organization changes who approves (users, keys and threshold) on the same wallet, so its key and its party stay the
same: the current signers approve a Privy key-quorum update intent, and the app adopts the new quorum only once Privy
applied it.

```ts
// The spec's wallet.keyQuorum: the organization's signers as the app declares them now.
const org = server.organization({
  wallet,
  partyId,
  auth: { userId: session.userId },
});
const ticket = await org.propose({
  kind: "signers",
  to: {
    userIds: ["did:privy:alice", "did:privy:carol", "did:privy:dave"], // Bob replaced by Dave
    publicKeysDer: [], // the whole end state: keys too (the app's own key may be one)
    threshold: 2,
  },
  ttlMs: 3 * 24 * 60 * 60_000, // from 1 minute to 72 hours (the default)
});
// Store the ticket. Each current signer approves (or in Privy's dashboard):
const status = await org.approve(ticket, {
  userId: "did:privy:alice",
  jwt: aliceAccessToken,
});
if (status.state === "executed" && status.kind === "signers") {
  // Only now: store status.keyQuorum (=== ticket.to) as the organization's keyQuorum.
}
await org.status(ticket); // polls; adopts once executed
await org.reject(ticket); // the app secret rejects it at Privy

// The server's policy, deny by default: the app's own signer policy.
// policy.organization.actor: (input) => input.kind === "signers"
//   ? mayChangeSigners(input.caller, input.action, input.from, input.to, input.approver)
//   : ...
```

- **The SDK enforces no signer policy.** Who may propose, approve or reject, whether one member may veto alone, a
  minimum threshold or a backup signer: the server's `policy.organization.actor` decides (`kind: "signers"`), for every
  action (`propose`, `approve`, `reject`, `resume`), with the caller, `from`, `to` (each `{ userIds, publicKeysDer,
threshold }`, user IDs without `did:privy:`), the intent and, for an approval, the `approver` (never the token). It is asked before any Privy write;
  anything but exactly `true` is `MANAGED_POLICY_DENIED`. **A single signer is discouraged**, as is a threshold that every member must meet: the party's key can
  never be rotated, so losing signers below the threshold loses the wallet, its party and everything it holds (see
  the recovery outline below). The SDK refuses only what can never work: an invalid quorum (1 to 64 distinct members,
  threshold 1 to the member count), no change, and exactly one key with no users at threshold 1 (Privy's wallet would
  then read as a single-key owner).
- **Approvals.** A member of `ticket.from` approves: a user with their Privy access token, or the app's key
  (`{ authorizationKey: true }`) when it is a member. A member being added cannot approve their own addition. The token
  goes to the adapter only. The intent is read and must be exactly the ticket's update (the same quorum, threshold,
  users and keys, no nested quorum, no display name) before anything is approved, rejected or adopted
  (`SIGNER_PARTY_MISMATCH` otherwise).
- **Adoption.** `executed` only when Privy reports the update executed with a 2xx and the wallet, read back from Privy,
  is owned by exactly `ticket.to` (every other wallet check as on opening). Privy still reporting `from` is
  `PRIVY_INVALID_RESPONSE` (retryable); a wallet owned by neither is `WALLET_OWNERSHIP_MISMATCH` and is never adopted.
  A rejected, expired, failed or dismissed change is thrown (`USER_REJECTED`, `SIGNING_REQUEST_EXPIRED`,
  `PRIVY_SIGNING_FAILED`): the signers are unchanged, keep `from`. Until the app stores `to`, every organization call
  with the old declaration fails closed (`WALLET_OWNERSHIP_MISMATCH`); a resume with `to` already stored answers
  `executed` again.
- **Intents opened under the old signers are superseded.** Whether Privy still counts an approval a removed member
  gave an intent opened before the change is unverified, so adopting a change (a call that answers `executed` while the
  declaration is still `from`) first rejects at Privy every pending intent on the wallet, its key quorum and its
  policies that Privy created before the change executed (`createdAtMs` against the update's `executedAtMs`; without
  `executedAtMs`, every pending intent), and returns their IDs as `supersededIntentIds`: other proposals of the
  organization, to propose again (their own resume then reports `USER_REJECTED`). An intent opened after the change, under
  the new signers, is left alone, so a resume from an instance that still holds `from` never rejects a proposal made
  since. And a signed transaction or party intent executes only when the wallet's current signers' approvals (the user
  and key members Privy reports as signed) meet the current threshold, or one of its additional signers met its own.
  An intent they did not approve is never submitted: the backend closes its operation (`organizationAction` `close`
  with the executed intent), and only that first claim answers `STATE_CONFLICT` (nothing submitted, propose it again).
  An operation that was already claimed (it executed before the change and its answer was lost) is -32002, outcome
  unknown: check the ledger before proposing it again. The backend enforces the same on its own, whoever submits a
  signature (see `organization.keyQuorum` above): every operation prepared under the old signers is closed at
  `execute` or `allocateParty`. An adapter must therefore report who signed (`approvals`, with `signedUserIds` and
  `signedAuthorizationPublicKeysDer`; an intent answer without `approvals` is `PRIVY_INVALID_RESPONSE`), and
  when Privy created each intent (`createdAtMs`).
- **Recovery.** `org.recoverSigners()` reads Privy's intents on the quorum and returns the
  tickets the app has none for: when Privy's signers are the declaration, every pending whole-state update; when they
  differ, the executed update that explains them (resume it to adopt). Privy's signers that no executed update explains
  are `WALLET_OWNERSHIP_MISMATCH`: a change made outside the SDK, for a person to look at. Members can approve an
  intent the app never stored (they list their own pending intents at Privy), so run it when a proposal's answer was
  lost and on any `WALLET_OWNERSHIP_MISMATCH`.
- **Unverified on Privy, checked by `scripts/live-check-signers.mjs`** (the owner runs it with the dev app's secret and
  three test users' tokens; CI does not): that the app secret alone cannot update a quorum, change the wallet's owner
  or sign; the PATCH semantics of `updateKeyQuorum` (the SDK always sends the whole end state, so either reading is
  safe); whether a removed member's earlier approval still counts (the SDK supersedes either way); that an executed
  intent still carries who signed; and the longest `request_expiry`.

### Departed signers

Guidance only: the policy is the app's. Privy lets only the quorum change the quorum (assumed until the live check
confirms it), and the party's key is the wallet's, so nobody can rotate it. When the remaining signers can no longer
meet the threshold:

1. Freeze new proposals for the organization and record the incident.
2. A member who lost access but still exists (a lost device) recovers their own Privy login: their user ID is
   unchanged, so they can approve again, then approve a signers change that replaces whoever is gone.
3. A departed member whose login the company controls (a company Google account or email): under a policy the app
   sets beforehand (HR and legal sign-off, two people, an audit record), someone signs in as that user and approves the
   signers change that replaces them, then the account is retired.
4. Otherwise ask Privy support whether any administrative key-quorum override exists (and treat one as an attack
   path). Failing that, create a new organization (quorum, wallet, party) and settle the old one's assets per
   instrument: an administered asset's registrar can follow its lost-holder procedure and reissue; a non-administered
   asset (Canton Coin) is lost.
5. Prevent it: no single signer, a backup signer (threshold below the member count), company-controlled logins,
   periodic liveness checks, and "change the signers before deactivating a leaver's account" on the offboarding list.

### Over `@privy-io/node`

`/privy-node` creates the organization's key quorum of users and a `canton` policy the quorum owns (so the app secret
alone cannot change it), and its adapter implements every organization method:

```ts
import {
  createPrivyNodeServerWalletAdapter,
  createPrivyNodeOrganizationQuorum,
} from "@fairmint/canton-privy-sdk/privy-node";

const client = new PrivyClient({ appId, appSecret });
const { keyQuorum, policyId, displayName } =
  await createPrivyNodeOrganizationQuorum({
    client,
    userIds: ["did:privy:alice", "did:privy:bob"], // members only: the app's key is never one here
    threshold: 2,
    organizationId: organization.id, // the app's own stable, unique ID for the organization
    displayName: "Acme", // at most 50 characters; Privy's name is "Acme · " and a hash of organizationId
    policyName: "Acme canton signatures", // at most 100 characters; its rule name is shortened to 50 (or pass policyRuleName)
  });
// Store keyQuorum and policyId with the organization, then:
const wallet = {
  kind: "server",
  resourceKey: "devnet/org/acme",
  displayName: "Acme treasury",
  authorizationKey,
  privy: createPrivyNodeServerWalletAdapter({ client, authorizationContext }),
  policy: { ...policy, privyPolicyIds: [policyId] },
  keyQuorum,
} as const;
```

- Privy deduplicates key quorum creates: a create identical to an earlier one (same users, threshold and display
  name) answers the earlier quorum (seen live by apiv2, with two organizations named "Acme Inc."). So `organizationId`
  (the app's own stable, unique ID for the organization) is required: Privy's display name is `displayName`, shortened
  to fit Privy's 50 characters, then `·` and a short hash of `organizationId` (returned as `displayName`). Two
  organizations with the same name, members and threshold get two quorums and two policies, never one shared quorum.
- Privy has no idempotency key for key quorums. If the policy fails after the quorum was created, the error's
  `safeContext.keyQuorumId` names the quorum: pass it back as `keyQuorumId` to resume with it instead of creating
  another. It is checked against `userIds`, `threshold`, no keys or nested quorums, and the display name this
  organization's call builds, so another organization's quorum is `WALLET_OWNERSHIP_MISMATCH`. The policy create
  carries an idempotency key of the quorum, `organizationId` and `policyName`.
- `rawSign` with `quorum` sends exactly `user_jwts` and the authorization context of each key reference the core
  names (the app's key only when it is a member); no approvals, or an unknown key reference, is refused before any
  request.
- `createRawSignIntent` sends `request_expiry` (Privy offers no idempotency key for intents);
  `createKeyQuorumUpdateIntent` sends `updateKeyQuorum` with the whole end state (`authorization_threshold`,
  `user_ids`, `public_keys`, `key_quorum_ids: []`, never `display_name`) and `request_expiry`; `listIntents` reads
  every page of `intents.list` by `resource_id`, `status` and `intent_type` (more than 1,000 intents is refused);
  `authorizeIntent` takes one member, a `userJwt` or an `authorizationKeyRef`, exactly one (`INVALID_SIGNING_REQUEST`
  otherwise). Every intent answer needs an ID, a resource, a known status and a numeric `expires_at` (milliseconds). A
  `RAW_SIGN` intent's executed answer carries its signature at `action_result.response_body.data.signature`; a
  `KEY_QUORUM` `PATCH` whose body holds only an update's fields is a key-quorum update (executed only with a 2xx
  `action_result.status_code`); anything else (a wallet or policy intent, a key-quorum delete, a body with other
  fields) is an `OTHER` record, which never matches a ticket. A malformed answer is `PRIVY_INVALID_RESPONSE`, never a
  closed intent. Privy may report the owner quorum as one approval entry whose single member is the `key_quorum`; its
  approvals are read through to that quorum's ID, threshold and members, and name who signed (user IDs, key members'
  public keys).
- An organization quorum of exactly one authorization key and nobody else reads as a single-key owner, so a
  `keyQuorum` wallet refuses it (fail-safe).
- What ran live is apiv2's own organization adapter, not `/privy-node`: it verified on Privy's DevNet the request
  shapes and these response facts: the signature at `action_result.response_body.data.signature`, `expires_at` in
  milliseconds equal to the requested expiry, intent type `RAW_SIGN`, the approvals read through the owner
  `key_quorum` entry, the quorum-owned policy shape and key-quorum create deduplication. `/privy-node` itself,
  including the synchronous quorum `rawSign` and the key-reference `authorizeIntent`, is tested against a fake Privy
  only until it runs on DevNet.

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
rules match the commands node-sdk builds from 0.0.286 on. The `/node-sdk` entry needs `@fairmint/canton-node-sdk`
0.0.301 or later (the first release whose `./external-parties` directory, which `createNodeSdkPartyPort` uses, throws
canton-protocol's `CantonProtocolError`); the peer range is `>=0.0.301 <0.1.0`. `npm run check:node-sdk-compat` defaults to the pinned node-sdk and imports it only through its
public entry points (never its `build/` files); it checks that node-sdk's `LedgerJsonApiClient` fits
`createNodeSdkLedgerPort`, constructs `createNodeSdkCantonPrivyServer`, and runs both wallet kinds through the real
wallets (set `CANTON_NODE_SDK_VERSION` to check another version).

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
  accepted through `createNodeSdkCantonPrivyOrganizationTokenWallet`, and a signers change on the same party (the
  one-signer example adds a backup signer; the 2-of-3 example replaces a member). Privy (`InMemoryPrivyOrganizations`,
  a stand-in for `/privy-node`'s adapter), the participant and the registry are simulated; the backend and every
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
prepared-transaction hash itself and read the transaction's metadata. It depends on no Canton client. For the optional `/node-sdk` entry, also install its peer:

```bash
npm install @fairmint/canton-node-sdk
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
npm run check:node-sdk-compat # the /node-sdk entry against the devDependency pin (or CANTON_NODE_SDK_VERSION)
npm run smoke:package
```

See [Demo](#demo) for the hosted simulation and local run instructions.
