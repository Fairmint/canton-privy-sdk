# Final pass: README to-do

Working list for the final pass. Delete this file before 1.0.

## Blocks skipped by `npm run docs:typecheck`

Each block carries a `<!-- docs-typecheck: skip ... -->` marker. Remove the marker once its APIs are merged, run
`npm run docs:typecheck`, then drop `continue-on-error: true` from the `docs-typecheck` job in
`.github/workflows/ci.yml`.

| Block (README section)                     | Waiting for                                                                                                                                                                                            |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| "The server" (server setup)                | H1: `ledgerApi`, `userId` on `createCantonPrivyServer`. H3: `verifyPrivyRequest`, `privyServerWallets`. Add `@canton-network/wallet-sdk` 1.7.0 as an exact devDependency so `LedgerProvider` resolves. |
| "Flow 2: a server wallet"                  | H3: `server.serverWallet({ resourceKey, policy })` (today the spec also needs `kind`, `displayName`, `authorizationKey`) and its signer policy type.                                                   |
| "Flow 3: organization approvals" (server)  | H3: `server.organization({ wallet, partyId })` with `propose`, `approve`, `status`, `approvalRequest`.                                                                                                 |
| "Flow 3: organization approvals" (browser) | H3: `signCantonPrivyOrganizationApproval` in `/browser`.                                                                                                                                               |

A skipped block also needs its free names declared once it is checked: add a
`<!-- docs-typecheck: prelude ... -->` marker (as the browser quick start does) for `appId`, `appSecret`, `baseUrl`,
`accessTokenProvider`, `participantUserId`, `authorizationKey`, `isAllowedToTrade`, `server`, `treasuryPolicy`,
`payout`, `acme`, `action`, `submission`, `saveTicket`, `member`, `signature`, `timestamp`, `ticket`, `intent`,
`walletId`, `partyId`, `showPrompt`, `request` and `generateAuthorizationSignature`.

## Names the README uses that are not verified

- `createLedgerApiFetch({ url, token })` exported from `/server` (H1; the entry is a guess).
- canton-node-sdk's `LedgerJsonApiClient` passed directly as `ledgerApi` (H1's node-sdk PR adds its `request`).
- The sentence "Switching to canton-node-sdk changes only the `ledgerApi` line": check it against
  `examples/devnet-reference` (H1 deliverable 9).
- `verifyPrivyRequest`'s caller shape `{ subject, identity }`, and that `identity` fits
  `assertPrivyIdentityLinkedCantonKey({ verifiedIdentity })` (H3).
- The identity-token header `privy-id-token`, used by the browser quick start and by `useCantonPrivy` (H3's
  `verifyPrivyRequest` default).
- `tokenStandardPolicy()` as the default command policy, covering `DEFAULT_TOKEN_ACTIONS` (H2).
- `org.status` states `pending`, `executed`, `rejected`, `expired`, `failed` (H3).
- `useAuthorizationSignature` as the source of `generateAuthorizationSignature` (H3, Privy react-auth).

## Link targets that do not exist yet

- `docs/README.md`, `docs/integration-guide.md`, `docs/supported-versions.md`, `docs/versioning.md`,
  `docs/mainnet-checklist.md`, `docs/differences-from-grant.md`, `docs/devnet-evidence.md` (H4 docs stream).
- `docs/ledger-clients.md` (H1); `docs/organizations.md`, `docs/privy-setup.md` (H3).
- `examples/react-user-wallet`, the browser page of `examples/organization-approvals` (H4);
  `examples/organization-approvals/server.ts` (H3); `examples/devnet-reference` (H1);
  `examples/wallet-sdk-server-wallet` (H3).
- `docs/integration-guide.md` must hold the minimum React Native setup (TextEncoder/TextDecoder,
  `react-native-get-random-values`, `installCantonPrivyExpoCrypto()`); the README points there.

## Moved out of the README: make sure a doc covers it

The old README (2,009 lines) held these facts. The README now links to docs for them.

- Production checklist: several instances (shared `limits.limiter` and `replayStore`, the participant's maximum
  deduplication duration above `ttlMs` + 5 minutes), rate limits per `subject`, one 32-byte secret for every
  instance, a strict CSP and `frame-ancestors`, `onError` logging. Target: `docs/integration-guide.md`.
- Account model (one party per Privy identity is the app's choice), hashing schemes V2 and V3 and how
  `maxRecordTime` bounds the operation, the 24-hour `requestedAt` clamp for transfers. Target: integration guide and
  `docs/wire-spec.md`.
- Organizations: who owns what, "one signer is discouraged", departed signers, what the ticket check verifies and its
  limits (it needs `crypto.subtle.digest`; it loads canton-protocol's `/transaction` entry, about 47 kB gzip), the
  setup steps. Target: `docs/organizations.md` (H3).
- Privy facts: policy rule name at most 50 characters (policy name 100), a key-quorum update is a `PATCH`,
  authorization keys are base64 DER SPKI returned byte for byte, the app secret alone gets 401 (403 on an owner
  change), rejecting an intent needs a JSON body (415 otherwise). Target: `docs/privy-setup.md` (H3).
- Why `@privy-io/react-auth` starts at 3.51.4 (the first `signRawHash` that runs Privy's MFA step) and the pinned
  versions the types are tested against. Target: `docs/supported-versions.md`.
- The playground's real-versus-simulated list and its organization command-line examples. Target: `demo/README.md`.
- `CHANGELOG.md`, "Fixed: live checks on DevNet", says the README's organization section lists what was verified. The
  README keeps a short "Verified on DevNet" list under "Flow 3"; update that sentence if the list moves to
  `docs/organizations.md`.
