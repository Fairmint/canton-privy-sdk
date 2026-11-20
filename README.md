# canton-privy-sdk

TypeScript helpers for Canton parties whose Ed25519 key is a Privy wallet, as CIP-0103 (Canton dApp API) providers.

The package has three entry points:

- `@fairmint/canton-privy-sdk`: shared types and pure helpers (wire protocol, signing intents, keys, errors)
- `@fairmint/canton-privy-sdk/browser`: the `user-signed` wallet kind (the provider, party onboarding and the fetch
  client)
- `@fairmint/canton-privy-sdk/server`: the CIP-0103 backend, the `privy-managed` wallet kind (the provider and party
  onboarding) and linked-identity checks

The browser entry never imports server code; a managed provider is server-only. See [`package.json`](package.json)
and [`src/index.ts`](src/index.ts) for the exact public surface.

## Quick start (opinionated defaults)

Server: one backend on your participant, one POST route.

```ts
import {
  assertPrivyIdentityLinkedSolanaKey,
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
  createNodeSdkCip103Ledger,
} from "@fairmint/canton-privy-sdk/server";

const backend = await createCantonPrivyCip103Backend<VerifiedPrivyIdentity>({
  audience: "my-app",
  secret: process.env.CANTON_BINDING_SECRET!, // 32+ bytes, the same on every instance
  replayStore: createInMemoryCantonPrivyReplayStore(),
  // canton-node-sdk's LedgerJsonApiClient and the participant user that prepares and executes.
  ledger: createNodeSdkCip103Ledger({ ledgerClient, userId }),
  synchronizerId,
  resolveAccount: async (identity, claimed) => {
    assertPrivyIdentityLinkedSolanaKey({
      verifiedIdentity: identity,
      publicKeyBase64: claimed.publicKeyBase64,
    });
    return claimed; // the party's namespace is the key's fingerprint; add your own key-to-party record if you keep one
  },
  onError: (event) => logger.warn("canton-privy backend", event), // the real cause, server logs only
});

app.post("/api/canton", rateLimit, async (req, res) => {
  const { status, body } = await backend.handle(
    req.body,
    await verifyPrivySession(req),
  );
  res.status(status).json(body);
});
```

Browser: a CIP-0103 provider for the user's Privy wallet, and node-sdk's token wallet on top.

```ts
// node-sdk 0.0.286's wallets entry (it has no ./wallets export yet).
import { createWallet } from "@fairmint/canton-node-sdk/build/src/wallets/index.js";
import { describeCantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyCip103Provider,
  createCantonPrivyFetchClient,
} from "@fairmint/canton-privy-sdk/browser";

const provider = await createCantonPrivyCip103Provider({
  wallet: {
    kind: "user-signed",
    privyWallet,
    signMessage, // Privy's useSignMessage (Solana)
    approval: {
      mode: "privy-prompt",
      prompt: describeCantonPrivySigningIntent,
    },
  },
  audience: "my-app",
  partyId,
  networkId: "canton:devnet",
  backend: createCantonPrivyFetchClient({ url: "/api/canton", getHeaders }),
});
const tokenWallet = createWallet({ provider, partyId, network: "devnet" });
```

What the defaults guarantee:

| Default                                                       | Guarantee                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authorizeCommand` left out: `cantonPrivyTokenWalletPolicy()` | Only node-sdk's token-wallet actions are prepared (transfer, accept/reject/withdraw a transfer offer, accept/reject a mint offer, request/cancel a burn, create/remove a transfer preapproval), each only in node-sdk's exact shape and for the caller's own party (transfer sender, burn holder, preapproval receiver and withdraw actor = the party; a transfer and a burn name their inputs). A preapproval the party already holds is refused. |
| Ledger deduplication on every execute                         | The backend asks the participant to deduplicate each signed command for `ttlMs` + 5 minutes, which covers the token's whole life. A replay on another instance (or after a restart) is refused by the ledger (`DUPLICATE_COMMAND`, reported as -32002), whatever that instance's replay store remembers. `createNodeSdkCip103Ledger` forwards it; a custom port must.                                                                              |
| In-memory replay store                                        | A fast first line on one instance: the same operation is accepted once per process.                                                                                                                                                                                                                                                                                                                                                                |
| `describeCantonPrivySigningIntent`                            | Every token-wallet action is shown with its amount, instrument and admin, the full counterparty, the memo or burn reference; anything else is shown as raw JSON. Text is stripped of control and bidi characters.                                                                                                                                                                                                                                  |
| Errors                                                        | Short messages, a bounded `data.category` (and Canton's error ID) in every ledger failure, ledger refusals mapped to their CIP-0103 codes, and the real cause only to `onError`.                                                                                                                                                                                                                                                                   |

### Production checklist

- **Replays across instances.** Use `createNodeSdkCip103Ledger`, or forward `deduplicationPeriodMs` from your own port,
  and keep the participant's maximum deduplication duration (Canton's default is 7 days) above `ttlMs` + 5 minutes.
  With that, the in-memory replay store is enough. You still need a shared store (a unique-key row, Redis `SET NX`
  without expiry) when your port cannot forward the period, or when one participant user is not used for both prepare
  and execute.
- **Rate limits.** Every write costs your participant traffic. Limit `prepare` and `execute` per account (and
  `allocateParty`, which is not deduplicated), per user, not per IP, and on a shared store when you run several
  instances. Refuse request bodies over a few MiB before parsing.
- **Identity.** `resolveAccount` must prove the caller owns the key (`assertPrivyIdentityLinkedSolanaKey`) from your
  session, never from the request body.
- **Secret.** One `secret` of 32+ random bytes for every instance; rotating it voids pending operations only.
- **CSP.** The page runs Privy and your wallet code: a strict `Content-Security-Policy` (`script-src` your origin and
  Privy's, no inline scripts) and `frame-ancestors` matter most in `app-confirm` mode, where any script in the page could
  call your confirm.
- **Logs.** Log `onError` events server-side; they carry the ledger's real error, which `data` deliberately does not.

### Account model

The SDK serves one party per provider, and the backend checks only that the caller owns the party's key. Which parties a
Privy identity may hold is the app's choice: apiv2 allows one Canton party per Privy identity (per network), so a second
"receiver" wallet needs a second Privy user. If you allow several, keep the mapping in your own records and check it in
`resolveAccount`.

### The approval UI belongs to Privy

In `privy-prompt` mode the approval window is Privy's: its markup, wording and test selectors change without notice
(between 19 and 20 November 2026 it moved from an in-page dialog to an iframe titled "Approve Canton transaction").
Do not automate it in end-to-end tests. Test with `app-confirm`, where your own dialog (fed by
`describeCantonPrivySigningIntent(intent).details`) is the approval, and keep `privy-prompt` for users.

## Two kinds of Privy wallet

| `kind`          | Who holds the key                                                              | Who approves each signature                                                  | Entry      | Provider reaches the backend |
| --------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------- | ---------- | ---------------------------- |
| `user-signed`   | The user's Privy embedded wallet, in the browser                               | The user: Privy's modal (`privy-prompt`) or the app's own UI (`app-confirm`) | `/browser` | Over HTTP (the fetch client) |
| `privy-managed` | Privy, for the app's server, under an application policy and authorization key | The app's policy (`PrivyManagedCantonPolicy.authorize`); no user in the loop | `/server`  | In-process, with its `auth`  |

- `wallet.kind` is required by every provider and onboarding call, and checked: a missing, unknown or wrongly cased
  kind is refused with `WALLET_KIND_UNSUPPORTED`, and so is the other kind (`/browser` refuses `privy-managed`,
  `/server` refuses `user-signed`).
- Both kinds return the same `CantonPrivyCip103Provider` type and run the same CIP-0103 path: backend `prepare`, the
  approval of the prepared operation (the user, or the policy), a Privy Ed25519 signature that the provider verifies,
  backend `execute`; and the same reads, `ledgerApi` and `signMessage`. So any `@fairmint/canton-node-sdk` wallet works
  on either.
- Party onboarding (topology signing) is outside CIP-0103: `onboardCantonPrivyParty` is the one other call, takes the
  same `wallet` and runs the same prepare, approve, sign, verify and submit steps.
- Every approval comes after the backend prepared the operation, so the approver sees exactly what will be signed, and
  approval spends the prepared operation's lifetime (5 minutes by default, `ttlMs` on the backend).

## The app server is the Canton node

The app's server hosts every party on its participant. `createCantonPrivyCip103Backend` from `/server` is the one
backend for both kinds. Mount its `handle(body, auth)` on one POST route; a managed provider calls the same backend
in-process, so both kinds pass the identical prepare, verify and execute checks.

```ts
import {
  assertPrivyIdentityLinkedSolanaKey,
  cantonPrivyTokenWalletPolicy,
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
  createNodeSdkCip103Ledger,
} from "@fairmint/canton-privy-sdk/server";

type Auth =
  | { readonly type: "session"; readonly identity: VerifiedPrivyIdentity }
  | { readonly type: "managed"; readonly publicKeyBase64: string };

const ledger = createNodeSdkCip103Ledger({ ledgerClient, userId });
// The whole token wallet for users; mint acceptance only for the managed wallet.
const userRules = cantonPrivyTokenWalletPolicy({ ledger });
const managedRules = cantonPrivyTokenWalletPolicy({
  actions: ["acceptMintOffer"],
});

const backend = await createCantonPrivyCip103Backend<Auth>({
  audience: "my-app",
  secret, // at least 32 bytes, shared by every instance
  replayStore: createInMemoryCantonPrivyReplayStore(), // the ledger's deduplication guards other instances
  ledger, // CantonPrivyCip103Ledger, below
  resolveAccount: async (auth, claimed, { op }) => {
    if (auth.type === "managed") {
      return auth.publicKeyBase64 === claimed.publicKeyBase64 ? claimed : null;
    }
    assertPrivyIdentityLinkedSolanaKey({
      verifiedIdentity: auth.identity,
      publicKeyBase64: claimed.publicKeyBase64,
    });
    // Onboarding creates the party, so only the key's ownership is checked.
    if (op === "prepareParty" || op === "allocateParty") return claimed;
    return (await partyOfKey(claimed.publicKeyBase64)) === claimed.partyId
      ? claimed
      : null;
  },
  // Pass the whole input on: the rules also refuse a packageIdSelectionPreference.
  authorizeCommand: (input) =>
    input.auth.type === "managed" ? managedRules(input) : userRules(input),
  synchronizerId: "global-domain::1220...",
  onboarding: {
    ledger: partyLedger, // CantonPrivyPartyLedger, below
    authorizeParty: ({ auth, partyHint }) => mayCreate(auth, partyHint),
  },
});

// The HTTP route: only the session's auth, never anything from the request body.
// Refuse bodies over a few MiB (for example 4 MiB) before parsing them.
const { status, body } = await backend.handle(await request.json(), {
  type: "session",
  identity: verifiedPrivyIdentity,
});
```

- `auth` is how the backend tells the kinds apart. Never derive a managed `auth` from request input: the HTTP route
  passes only session auth, and only the server-side managed provider passes `{ type: "managed", ... }`.
- `authorizeCommand` is optional: left out, it is `cantonPrivyTokenWalletPolicy({ ledger })`. It receives `auth`; keep
  managed rules at least as narrow as user-signed rules (a managed wallet has no user to notice a bad command). It also
  receives the requested `synchronizerId` and `packageIdSelectionPreference`. A preference can pin which vetted package
  version a `#pkg:Module:Entity` reference runs, so `allowCantonPrivyCip103Choices` refuses any non-empty one
  (canton-node-sdk wallets never send one); a custom policy should do the same unless it checks the package IDs. The
  signing intent carries both fields too.
- `cantonPrivyTokenWalletPolicy({ actions, rules, ledger, authorize })`: `actions` narrows the token wallet (for example
  without `requestBurn`), `rules` adds the app's own rules, `ledger` turns on the preapproval coverage read, and
  `authorize` is a last async check (a feature flag, the app's own ledger read). Each published rule
  (`CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES`) carries an `allows` predicate; an app rule can too. A rule without
  `allows` accepts every argument, so do not add one for a choice a published rule already covers.
- `parseCantonPrivyTokenWalletCommand(command)` (root entry) reads a command back as `{ action, ... }` with its amount,
  parties and instrument, or null: the same reader the rules and the describer use.
- `resolveAccount` receives `{ op }`. For `prepareParty` and `allocateParty` it checks key ownership only (the
  identity-linked key for user-signed callers, the SDK-resolved key for managed ones), since the party does not exist
  yet.
- `onboarding` is optional; without it `prepareParty` and `allocateParty` answer -32601. `authorizeParty` is deny by
  default (-32000).

`createNodeSdkCip103Ledger({ ledgerClient, userId })` is the transaction port, ready made, over
`@fairmint/canton-node-sdk`'s `LedgerJsonApiClient` (structurally: `getApiUrl`, `makeGetRequest`, `makePostRequest`, so
this package does not depend on node-sdk and needs no casts). It posts the interactive prepare and `executeAndWait`
itself. To write your own port instead, map it onto the same client:

- `prepareSubmission` → `prepareExternalTransaction` with one fixed participant `userId` (the same for execute, or
  command deduplication breaks), `actAs: [partyId]`, `readAs: []`, `hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2"`;
  return the base64 `preparedTransactionHash` as hex.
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
- `CantonPrivyPartyLedger.generateTopology` → `generateExternalPartyTopology` for the DER key; return its `partyId`,
  the multi-hash as hex and the topology transactions. `allocate` → `allocateExternalParty` with the signed
  multi-hash; report a party that already existed as `already-existed`, including for a repeat of the same signed
  topology and `submissionId`. `allocate` also receives `partyHint`, the DER `publicKeyBase64` and the signed
  `multiHashHex`, so an existing allocation pipeline can re-check the party against the key and the multi-hash.

What the backend enforces, and what the app must add:

- Every call carries the account it acts as; `resolveAccount` must prove the caller owns it. The backend also checks
  the party's namespace is the key's fingerprint.
- `prepare` acts as that party only, after `authorizeCommand` allows the command (deny by default; -32000 otherwise).
  Writes cannot move assets without the party's signature; the risks are traffic the app's participant pays for (add
  rate limits) and unattended signing (`app-confirm`, and every managed wallet).
- `execute` and `allocateParty` accept only the party's own prepared operation, with a valid signature and an
  unexpired binding token. `execute` accepts each operation once: the replay store's claims are permanent, since the
  signature covers only the payload, and the same payload for the same party and purpose is the same operation under
  any request ID. The in-memory store protects one process only; across instances the ledger refuses the replay,
  since every execute carries a deduplication period covering the token's life (`ttlMs` +
  `CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS`) and a replay is the same command ID, participant user and party. `allocateParty` is not claimed: allocating the same
  party again is harmless, and the same topology may get the same multi-hash (so the same operation), so a repeat
  reaches `allocate`, which must be idempotent and report `already-existed`. Because repeats are not deduplicated,
  one prepared and signed topology can reach `allocate` as often as the caller sends it until its binding token
  expires, so rate-limit `allocateParty` per account as well as `prepare`.
- `ledgerApi` forwards only `GET /v2/state/ledger-end` and `POST /v2/state/active-contracts-page` and
  `/v2/state/active-contracts`, with a rebuilt body filtered to the caller's party alone. This check is the only tenant
  isolation: the participant user usually reads every party it hosts. Every active-contracts read names
  `activeAtOffset`; pages are capped by `maxPageSize` (default 1000), and the unpaged read (node-sdk's fallback) by
  the participant's `http-list-max-elements-limit`, so keep that limit at its default for this participant user.
- A command is at most 256 KiB of JSON and 64 levels deep; disclosed contracts are at most 100, and their
  `createdEventBlob`s 2 MiB together.
- The binding token is MAC'd, not encrypted: it carries the prepared transaction to the browser, which may see what it
  signs. The backend puts no secrets in it.

## User-signed (browser)

```ts
import { createWallet } from "@fairmint/canton-node-sdk/build/src/wallets/index.js";
import { useSignMessage } from "@privy-io/react-auth/solana";
import { describeCantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyCip103Provider,
  createCantonPrivyFetchClient,
  onboardCantonPrivyParty,
  type CantonPrivyCip103Provider,
} from "@fairmint/canton-privy-sdk/browser";

const { signMessage } = useSignMessage();
const wallet = {
  kind: "user-signed",
  privyWallet, // the user's Privy Solana embedded wallet
  signMessage,
  approval: { mode: "privy-prompt", prompt: describeCantonPrivySigningIntent },
} as const;
const backend = createCantonPrivyFetchClient({
  url: "/api/canton",
  getHeaders,
});

// Once per user: create the party (the user approves the topology in Privy).
const { partyId } = await onboardCantonPrivyParty({
  wallet,
  audience: "my-app",
  backend,
  requestId, // an idempotency key the app stores
  partyHint: "alice",
});

// The provider is async; useMemo cannot await, so create it in an effect and keep it in state.
const [provider, setProvider] = useState<CantonPrivyCip103Provider | null>(
  null,
);
useEffect(() => {
  let cancelled = false;
  void createCantonPrivyCip103Provider({
    wallet,
    audience: "my-app",
    partyId,
    networkId: "canton:devnet",
    backend,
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

Approval modes (CIP-0103 has no prompt parameter, so the wallet is configured with one; both receive the
`CantonPrivySigningIntent`, with the prepared operation for a transaction or a party):

- `{ mode: "privy-prompt", prompt }`: Privy's own modal shows the prompt (`showWalletUIs: true`).
- `{ mode: "app-confirm", confirm }`: the app asks the user in its own UI (`confirm` resolves true only after they
  agreed), then Privy signs without its UI (`showWalletUIs: false`, apiv2's "auto" signing). Only the Privy embedded
  wallet supports this, so it is refused for other wallets. `confirm: async () => true` lets any script in the page
  sign unattended.

## Privy-managed (server)

```ts
import { createWallet } from "@fairmint/canton-node-sdk/build/src/wallets/index.js";
import {
  createCantonPrivyCip103Provider,
  onboardCantonPrivyParty,
} from "@fairmint/canton-privy-sdk/server";

const wallet = {
  kind: "privy-managed",
  resourceKey: "devnet/treasury", // one managed wallet per resource key and chain
  chainType: "stellar",
  displayName: "Treasury",
  authorizationKey, // { keyRef, publicKeyDerBase64 }: the stage's P-256 authorization key
  privy, // PrivyManagedWalletAdapter over Privy's server API
  policy: {
    id: "treasury-v1",
    privyPolicyIds: ["<privy policy id>"],
    // Judge the intent: the prepared transaction, the party topology or the message. Deny anything unrecognized.
    authorize: async (intent) =>
      // The treasury party onboarding below, and mint acceptances; nothing else.
      (intent.kind === "party" && intent.partyHint === "treasury") ||
      (intent.kind === "transaction" &&
        isMintAccept(intent.command) &&
        intent.packageIdSelectionPreference === undefined)
        ? { allow: true, decisionId: crypto.randomUUID() }
        : { allow: false, reason: "not a treasury action" },
  },
} as const;
// Called only after the managed wallet passed its checks, so it carries the key checked against Privy.
const auth = (account) => ({
  type: "managed",
  publicKeyBase64: account.publicKeyBase64,
});

// Once: find the managed wallet (or create it, allowCreate: true) and create its party.
const { partyId } = await onboardCantonPrivyParty({
  wallet,
  allowCreate: true,
  audience: "my-app",
  backend, // the same backend the HTTP route serves
  auth,
  requestId: "treasury-party",
  partyHint: "treasury",
});

const provider = await createCantonPrivyCip103Provider({
  wallet,
  audience: "my-app",
  partyId,
  networkId: "canton:devnet",
  backend,
  auth,
});
await createWallet({ provider, partyId, network: "devnet" }).acceptMintOffer(
  mintOfferCid,
);
```

- Onboarding finds the wallet by its external ID (derived from `resourceKey` and `chainType`, then any
  `legacyExternalIds`) and checks it exactly: key, chain, address, external ID, owner authorization key and policy set.
  `allowCreate` is required: true only for a new lifecycle; false for any legacy or uncertain resource, where a
  missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY` and never replaced.
- The provider never creates a wallet, and `partyId`'s namespace must be the wallet key's fingerprint
  (`WALLET_PUBLIC_KEY_MISMATCH` otherwise).
- A policy denial is 4001 with `data.backendCode: "MANAGED_POLICY_DENIED"` (node-sdk reports it as
  `rejected-by-user`); a policy that throws or answers malformed is -32000. Its status is `providerType: "remote"`
  and `walletKind: "privy-managed"`.
- `signMessage` is denied unless `allowMessage` allows the message and the policy authorizes it.
- Its optional `signal` disconnects it. An abort before the signed `execute` was handed to the backend (including from a
  `txChanged` `"signed"` listener) is 4900; once `execute` is handed over it is -32002, because the execute keeps
  running. Only the SDK's own clients (the fetch client and the in-process client) can tell that their `execute` was not
  yet sent; an abort a custom `CantonPrivyCip103Client` reports from `execute` is -32002, like its other `execute`
  failures, unless it carries `data.submitted: false` (-32000) or is a ledger rejection (-32003).
- Raw-sign idempotency keys cover the wallet, the operation, the policy, the payload and its expiry, so a re-prepared
  operation is signed anew.

## Errors

`request` rejects with a `CantonPrivyCip103Error` (`ProviderRpcError`). One code means one thing:

| Code   | When                                                                                                                                                                                                                                                                                                                                             | Submitted?                          |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------- |
| 4001   | The user declined (in the app's confirm or in Privy), or the managed policy denied it (`data.backendCode: "MANAGED_POLICY_DENIED"`)                                                                                                                                                                                                              | No                                  |
| 4900   | `disconnect` (or the managed provider's `signal`) aborted the request before the signed `execute` was sent to the backend (with a custom client, before the provider called its `execute`)                                                                                                                                                       | No                                  |
| -32602 | Invalid parameters (including `actAs`/`readAs` naming another party)                                                                                                                                                                                                                                                                             | No                                  |
| -32000 | Refused before the backend executed it: another request is awaiting approval, the command policy, a managed policy failure, a backend, network, rate-limit or Privy failure, or a backend `execute` refusal found before the ledger was asked (bad signature or token, another account's operation); `data.backendCode` keeps the backend's code | No                                  |
| -32003 | The ledger rejected the transaction                                                                                                                                                                                                                                                                                                              | Yes, and rejected: nothing happened |
| -32002 | The outcome is unknown (the backend handed it to the ledger, could not be reached or was aborted after the signature was sent, or found the operation already claimed or expired, or its replay store failed, so it may have executed earlier)                                                                                                   | Maybe: never resubmit automatically |

Every not-submitted failure also carries `data.submitted: false`. A ledger failure also carries `data.category`
(`not-allowed`, `invalid-command`, `ledger-rejected`, `duplicate`, `rate-limited`, `timeout`, `unavailable`, `schema`
or `unknown`), Canton's error ID as `data.cantonErrorId` when the participant answered one (for example
`CONTRACT_NOT_FOUND`), and its HTTP `data.status`; never the ledger's message. At prepare, an invalid command is
-32602 and a ledger refusal -32003 at the backend (the provider reports both as not submitted); at execute, a ledger
refusal is -32003 and a duplicate -32002. The backend's `onError` hook receives every error with its `op`, `partyId`
and the real `cause`, for server logs. `@fairmint/canton-node-sdk` reports 4001 as
`rejected-by-user`, -32602, -32000 and -32003 as `failed`, and -32002 and 4900 as `unknown`. `signMessage` signs only
text of 64 to 8192 bytes without control characters (so never a transaction hash or a topology multi-hash), which
node-sdk's `proveWalletOwnership` message satisfies.

Onboarding rejects with a `CantonPrivyError` (for example `USER_REJECTED`, `MANAGED_POLICY_DENIED`,
`PRIVY_SIGNATURE_INVALID`, `SIGNING_REQUEST_EXPIRED`) or the backend's `CantonPrivyCip103Error`. A failure after the
signed `allocateParty` was sent (a cancellation, a lost connection, a timeout) is -32002 outcome unknown, since the party
may have been allocated: onboard the same wallet again, which reports `already-existed` if it was. The backend lets
that retry reach the ledger even when the topology's multi-hash, and so the operation, is the same as before.

## canton-node-sdk version

These examples and `npm run check:node-sdk-compat` target `@fairmint/canton-node-sdk` 0.0.286, whose one
`createWallet` offers the CIP-56 actions with any registry and DA's mint, burn and preapproval actions with DA's
registry. The token-wallet rules match the commands 0.0.286 builds, and `npm run check:node-sdk-compat` checks that
node-sdk's `LedgerJsonApiClient` fits `createNodeSdkCip103Ledger` (also with `CANTON_NODE_SDK_VERSION=0.0.286`, for the
type check; its runtime smoke still drives 0.0.280's `createWallet`, whose options differ).

## Developer documentation

- [Project wiki](https://github.com/Fairmint/canton-privy-sdk/wiki) — integration flow, security
  boundary, exported API map, and testing guidance

The [demo](demo/) is a simulation of the two wallet kinds and an integrator reference for the provider and
node-sdk's token wallet. It is not evidence of production identity, policy, key-storage, persistence, or replay
guarantees.

## Demo

The [demo](demo/) is an integrator reference for both wallet kinds, run against the SDK's real backend over a
simulated participant. No real Privy account, Canton node or registry is contacted, and every key and record lives
in memory. The `user-signed` tab walks the four steps of a real integration:

1. **Sign in (simulated):** a WebCrypto Ed25519 key stands in for the user's Privy embedded Solana wallet.
2. **Create the party:** `onboardCantonPrivyParty`, the one call outside CIP-0103.
3. **Connect the CIP-0103 provider:** `createCantonPrivyCip103Provider`, with buttons for `status`,
   `getPrimaryAccount`, `ledgerApi` reads (ledger end, the party's active contracts) and a custom-template
   `prepareExecuteAndWait` (a note).
4. **Use the wallet:** `@fairmint/canton-node-sdk`'s `createWallet` over the provider: `loadState`, accept a mint
   offer, preview and send a transfer and withdraw it, accept or reject an incoming transfer, and prove wallet
   ownership (`proveWalletOwnership`). A collapsible panel shows the same code for a real app (browser and server).

The **approval toggle** switches the wallet between Privy's modal (`privy-prompt`) and auto-sign (`app-confirm`:
the app's own dialog, then Privy signs with no UI). Auto-sign is the smoother UX, but the app's dialog becomes the
only consent boundary; see the approval modes under [User-signed (browser)](#user-signed-browser). The
`privy-managed` tab has no approval UI: the Privy policy and `authorizeCommand` are the consent.

What is real: the SDK's backend (`createCantonPrivyCip103Backend` with
`CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES` plus the demo's note rule), the provider and party onboarding, the binding,
signature and replay checks, and node-sdk's `createWallet`, `proveWalletOwnership` and (on the local server)
`verifyWalletOwnership`. What is simulated: the Privy wallet (its key, a stand-in modal, and
`isPrivyWallet: true`), the participant (it runs only the demo's commands, and refuses the paged ACS read as Canton
3.5 does, so node-sdk falls back to the unpaged one), DA's Utility Registry (a stand-in client that uses DA's
template names only because the command rules match on them), and the faucets (a simulated registrar and a
simulated "alice" act outside CIP-0103).

- **Hosted:** <https://privy.canton.fairmint.com/> — a static build that runs the `user-signed` kind with the
  backend in the page, with a throwaway binding secret and an in-memory replay store, which a real app never does.
  The ownership proof is checked in the page, which proves nothing; a real app verifies it on its server. The
  `privy-managed` kind is server-only, so it is not available there.
- **Local:** `npm --prefix demo install && npm --prefix demo run dev`. This runs the Node simulation server: the
  backend on `/api/canton`, the faucets on `/api/faucet/*`, the ownership challenge and verification on
  `/api/ownership/*`, and the `privy-managed` onboarding and provider behind `/api/managed/*`.

The demo depends on `@fairmint/canton-node-sdk` 0.0.280 (bump it together with the default of
`check:node-sdk-compat`); the SDK package does not. The page imports only node-sdk's browser-safe wallets entry.

Fairmint publishes a static GitHub Pages build of the in-browser simulation on every push to
`main`; to host your own copy, see [`.github/workflows/pages.yml`](.github/workflows/pages.yml) and
`DEMO_BASE_PATH`.

## Install

```bash
npm install @fairmint/canton-privy-sdk
```

## Repository checks

```bash
npm install --package-lock=false
npm run validate
npm run check:boundaries
npm run check:node-sdk-compat # @fairmint/canton-node-sdk 0.0.280 or later (CANTON_NODE_SDK_VERSION)
npm run smoke:package
```

See [Demo](#demo) for the hosted simulation and local run instructions.
