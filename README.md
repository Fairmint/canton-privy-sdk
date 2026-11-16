# canton-privy-sdk

TypeScript helpers for binding Privy-backed Ed25519 signing to prepared Canton operations.

The package has three supported entrypoints:

- `@fairmint/canton-privy-sdk` — shared request, receipt, key, validation, and error types
- `@fairmint/canton-privy-sdk/browser` — the CIP-0103 provider and browser-approved Privy Solana signing
- `@fairmint/canton-privy-sdk/server` — the CIP-0103 backend, operation binding, linked-identity checks and
  policy-managed signing

See [`package.json`](package.json) and [`src/index.ts`](src/index.ts) for the exact public surface.

## CIP-0103 provider

`createCantonPrivyCip103Provider` from `/browser` is a CIP-0103 (Canton dApp API) provider whose party key is the
user's Privy Solana wallet. It drops into `@fairmint/canton-node-sdk` (0.0.278 or later) wallets unchanged:

```ts
import { createTokenWallet } from "@fairmint/canton-node-sdk/build/src/wallets/index.js";
import { useSignMessage } from "@privy-io/react-auth/solana";
import {
  createCantonPrivyCip103FetchClient,
  createCantonPrivyCip103Provider,
  describeCantonPrivyCip103Request,
} from "@fairmint/canton-privy-sdk/browser";

const { signMessage } = useSignMessage();
const provider = createCantonPrivyCip103Provider({
  audience: "my-app", // the backend issuer's audience
  wallet: privyWallet, // the user's Privy Solana wallet
  signMessage,
  partyId, // the external party onboarded for this wallet (namespace = the key's fingerprint)
  networkId: "canton:devnet",
  backend: createCantonPrivyCip103FetchClient({
    url: "/api/canton",
    getHeaders,
  }),
  approval: { mode: "privy-prompt", prompt: describeCantonPrivyCip103Request },
});
const tokenWallet = createTokenWallet({ provider, registry });
await tokenWallet.acceptMintOffer(mintOfferCid);
```

It answers `getPrimaryAccount`, `listAccounts`, `status`, `connect`, `disconnect`, `isConnected`, `getActiveNetwork`,
`prepareExecuteAndWait`, `signMessage` and `ledgerApi`. A write is: approval, backend `prepare`, a Privy Ed25519
signature over the prepared transaction hash, backend `execute`. One code means one thing:

| Code   | When                                                                                                                                                                                                                                                                                                                   | Submitted?                          |
| ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| 4001   | The user declined (in the app's confirm or in Privy)                                                                                                                                                                                                                                                                   | No                                  |
| 4900   | `disconnect` aborted the request before the backend executed it                                                                                                                                                                                                                                                        | No                                  |
| -32602 | Invalid parameters (including `actAs`/`readAs` naming another party)                                                                                                                                                                                                                                                   | No                                  |
| -32000 | Refused before the backend executed it: another request is awaiting approval, the command policy, a backend, network, rate-limit or Privy failure, or a backend `execute` refusal found before the ledger was asked (bad signature or token, another account's operation); `data.backendCode` keeps the backend's code | No                                  |
| -32003 | The ledger rejected the transaction                                                                                                                                                                                                                                                                                    | Yes, and rejected: nothing happened |
| -32002 | The outcome is unknown (the backend handed it to the ledger, could not be reached after the signature was sent, or found the operation already claimed or expired, or its replay store failed, so it may have executed earlier)                                                                                        | Maybe: never resubmit automatically |

Every not-submitted failure also carries `data.submitted: false`. `@fairmint/canton-node-sdk` reports 4001 as
`rejected-by-user`, -32602, -32000 and -32003 as `failed`, and -32002 and 4900 as `unknown`.
`signMessage` signs only text of 64 to 8192 bytes without control characters (so never a transaction hash), which
node-sdk's `proveWalletOwnership` message satisfies.

### Approval modes

CIP-0103 has no prompt parameter, so the provider is configured with one:

- `{ mode: "privy-prompt", prompt }`: Privy's own modal shows the prompt (`showWalletUIs: true`).
- `{ mode: "app-confirm", confirm }`: the app asks the user in its own UI (`confirm` resolves true only after they
  agreed), then Privy signs without its UI (`showWalletUIs: false`, apiv2's "auto" signing). Only the Privy embedded
  wallet supports this, so it is refused for other wallets. `confirm: async () => true` lets any script in the page
  sign unattended.

### Backend

The provider needs the app's server, which hosts the party on its participant. `createCantonPrivyCip103Backend` from
`/server` gives a `handle(body, auth)` to mount on one POST route:

```ts
const backend = createCantonPrivyCip103Backend({
  issuer, // createCantonPrivyOperationIssuer({ audience: "my-app", secret, replayStore })
  ledger, // CantonPrivyCip103Ledger, below
  resolveAccount: async (identity, claimed) => {
    assertPrivyIdentityLinkedSolanaKey({
      verifiedIdentity: identity,
      publicKeyBase64: claimed.publicKeyBase64,
    });
    return (await partyOfKey(claimed.publicKeyBase64)) === claimed.partyId
      ? claimed
      : null;
  },
  authorizeCommand: allowCantonPrivyCip103Choices(
    CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  ),
  synchronizerId: "global-domain::1220...",
});
// Refuse bodies over a few MiB (for example 4 MiB) before parsing them.
const { status, body } = await backend.handle(
  await request.json(),
  verifiedPrivyIdentity,
);
```

The ledger port maps onto `@fairmint/canton-node-sdk`'s Ledger JSON API client:

- `prepareSubmission` → `prepareExternalTransaction` with one fixed participant `userId` (the same for execute, or
  command deduplication breaks), `actAs: [partyId]`, `readAs: []`, `hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2"`;
  return the base64 `preparedTransactionHash` as hex.
- `executeSubmissionAndWait` → `executeExternalTransactionAndWait` with `partySignatures` `{ party, signatures: [{
signature, signedBy: publicKeyFingerprint, format: "SIGNATURE_FORMAT_RAW", signingAlgorithmSpec:
"SIGNING_ALGORITHM_SPEC_ED25519" }] }`; throw `{ code: -32003, message }` when the ledger rejected it.
- `read` → the app's authenticated request to the constant resource it receives, with the body it receives. Throw the
  HTTP error with its `status`: 404, 405 and 501 become 4200, so node-sdk falls back from the paged read to the
  unpaged one (Canton 3.5 serves the paged read as GET only); 429 becomes -32005. Or throw `{ code }` with a CIP-0103
  code.

What the backend enforces, and what the app must add:

- Every call carries the account it acts as; `resolveAccount` must prove the caller owns it (Privy identity linked to
  the key, and the app's own key-to-party record). The backend also checks the party's namespace is the key's
  fingerprint.
- `prepare` acts as that party only, after `authorizeCommand` allows the command (deny by default; -32000 otherwise).
  Writes cannot move assets without the party's signature; the risks are traffic the app's participant pays for (add
  rate limits) and unattended signing in `app-confirm` mode.
- `execute` accepts only the party's own prepared operation, once. The replay store's claims are permanent; the
  in-memory store protects one process only, so serverless or multi-instance deployments need a shared store (or rely
  on ledger command deduplication).
- `ledgerApi` forwards only `GET /v2/state/ledger-end` and `POST /v2/state/active-contracts-page` and
  `/v2/state/active-contracts`, with a rebuilt body filtered to the caller's party alone. This check is the only tenant
  isolation: the participant user usually reads every party it hosts. Every active-contracts read names
  `activeAtOffset`; pages are capped by `maxPageSize` (default 1000), and the unpaged read (node-sdk's fallback) by
  the participant's `http-list-max-elements-limit`, so keep that limit at its default for this participant user.
- A command is at most 256 KiB of JSON and 64 levels deep; disclosed contracts are at most 100, and their
  `createdEventBlob`s 2 MiB together.
- The binding token is MAC'd, not encrypted: it carries the prepared transaction to the browser, which may see what it
  signs. Never put secrets in issuer state.

## Party onboarding

Topology signing is outside CIP-0103, so creating the external party stays custom: the backend prepares the topology
multi-hash and wraps it with `createCantonPrivyOperationIssuer(...).issue(...)`; the browser signs it with
`createPrivyBrowserCantonSigner({ wallet, signMessage, approval })` through
`createCantonPrivyBrowserClient(...).createParty(...)`; the backend checks it with `issuer.verifySubmission(...)` and
allocates the party. The browser signer signs topology (`external-party-topology`) only and refuses anything else:
transactions go through the CIP-0103 provider. The signature covers only the payload, and re-issuing the same payload for the same party and purpose gives the
same operation ID under any request ID, so one signature is accepted once and replay claims must never lapse.

## Developer documentation

- [Project wiki](https://github.com/Fairmint/canton-privy-sdk/wiki) — integration flow, security
  boundary, exported API map, and testing guidance

The [demo](demo/) is a simulation of browser-approved and managed signing. It is not evidence of
production identity, policy, key-storage, persistence, or replay guarantees.

## Demo

The [demo](demo/) illustrates where browser and backend signing responsibilities split. It is a
simulation only — no real Privy account, Canton node, or backend is contacted, and every key and
record lives in memory.

- **Hosted:** <https://privy.canton.fairmint.com/> — a static, in-browser build that runs the whole
  simulation client-side with no server.
- **Local:** `npm --prefix demo run dev` after installing its dependencies. This runs the Node
  simulation server, which exposes the `/api/*` routes and performs Ed25519 verification server-side
  for the fullest local walkthrough.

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
npm run check:node-sdk-compat # @fairmint/canton-node-sdk 0.0.278 or later (CANTON_NODE_SDK_VERSION)
npm run smoke:package
```

See [Demo](#demo) for the hosted simulation and local run instructions.
