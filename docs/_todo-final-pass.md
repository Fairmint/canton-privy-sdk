# Final-pass TODO (delete before 1.0)

Names and facts in `README.md`, `docs/` and the H4 examples that could not be verified against the code on the H4
integration branch, because H1, H2 and H3 had not merged yet. Each line says where the name is
used and what the code has today. The final pass checks each one against the merged code, fixes the doc, and deletes
this file.

## H1: ledger-neutral core

- [ ] `createCantonPrivyServer({ ledgerApi, userId, ... })`: used in `integration-guide.md` and `mainnet-checklist.md`.
      Today the option is `ledger: CantonLedgerPort` (plus `parties: CantonPartyPort`); `ledgerApi` and `userId` do
      not exist.
- [ ] `createLedgerApiFetch({ url, token })` from `/server`: `integration-guide.md`, `supported-versions.md`,
      `differences-from-grant.md` (f). Not exported today.
- [ ] `new LedgerProvider({ baseUrl, accessTokenProvider })` from `@canton-network/wallet-sdk` 1.7.0, assigned to
      `ledgerApi` with no glue: `integration-guide.md`, `supported-versions.md`. The import path, the
      `accessTokenProvider` shape, and assignability to `CantonLedgerApi` are H1's task 2 (UNVERIFIED in H1's contract).
- [ ] node-sdk "through its `request()` port" (`supported-versions.md`, ledger clients table): depends on H1's node-sdk
      PR.
- [ ] `/node-sdk` entry removed: `versioning.md` lists entries without it, and `differences-from-grant.md` (f) says it
      is gone. Today `package.json` still exports `./node-sdk`, `api/node-sdk.api.md` exists, and
      `@fairmint/canton-node-sdk` is still an optional peer and devDependency.
- [ ] `createCantonPrivyProviderAdapter` (`differences-from-grant.md` (g)): not exported today. It should take
      `CantonPrivySessionLike`.
- [ ] Docs linked from `docs/README.md` and others that do not exist yet: `ledger-clients.md`, `cip-0103.md`,
      `replay-stores.md`, `devnet-funding.md`.
- [ ] Examples linked from `docs/README.md` that do not exist yet: `examples/devnet-reference/`,
      `examples/dapp-sdk-browser/`.
- [ ] "Ledger API" JSON endpoints in `supported-versions.md` (`/v2/interactive-submission/prepare`, `/execute`,
      `/v2/parties/external/*`): match against H1's built-in port.
- [ ] Multi-command `prepare` (`commands`, 1 to 8): if it lands, check the "Prepare and execute" steps in
      `integration-guide.md`.
- [ ] Demo off canton-node-sdk (H4 deliverable 10, only partly met): H1 moves `demo/server` off
      `@fairmint/canton-node-sdk` and `@fairmint/canton-privy-sdk/node-sdk` (`organization/acceptMintOffer.ts`,
      `simulationService.ts`, `ownershipChallenges.ts`, `runtime.ts`, `simulatedRegistry.ts`, `tokenWallet.test.ts`;
      also the `/node-sdk` alias in `demo/vite.config.ts` and both demo tsconfigs). Then H4 drops
      `@fairmint/canton-node-sdk` from `demo/package.json`, fixes the two CHANGELOG "Demo" lines, and re-runs the demo
      `npm install --package-lock=false`, `npm test` and `npm run build` after H1's merge.

## H2: protocol and semantics

- [ ] `describeSigningIntent` (`differences-from-grant.md` (b)): today the root exports
      `describeCantonPrivySigningIntent`.
- [ ] `buildCntnRegistryCommand` (`integration-guide.md`, "Using the provider"): not exported today.
- [ ] Token standard **V2** support (`supported-versions.md`, Splice table): today `src/internal/token-wallet.ts` names
      `splice-api-token-transfer-instruction-v1` only.
- [ ] `amuletDevNetTapPack` (`supported-versions.md`, `mainnet-checklist.md`): not in the code today.
- [ ] Disclosed-contract rule declarations and `replaceDisclosedContracts` (`differences-from-grant.md` (d)):
      `DISCLOSED_CONTRACT_REFUSED` exists in `src/core/errors.ts`; the per-rule template declaration is H2's.
- [ ] canton-protocol 0.2.0: `supported-versions.md` lists `@fairmint/canton-protocol` 0.1.0 and
      `@canton-network/core-ledger-proto` 1.17.0 as runtime dependencies. When H2's `decodePreparedTransaction` lands,
      core-ledger-proto leaves `dependencies`: update the dependency table and re-run `npm run docs:sizes` for
      `differences-from-grant.md` (e). If canton-protocol 0.2.0 verifies Ed25519 without WebCrypto (D2), drop the
      `@noble/curves` row and the Ed25519 half of `installCantonPrivyExpoCrypto` from `supported-versions.md`.
- [ ] Docs linked that do not exist yet: `signing-boundary.md`, `prompts.md`, `token-standard.md`.
- [ ] "Expected disclosed templates per rule" wording in `differences-from-grant.md` (d): check against H2's
      `CantonChoiceRule.disclosed`.

## H3: Privy capabilities

- [ ] `verifyPrivyRequest({ client })` from `/privy-node` and its caller shape `{ subject, identity }`
      (`integration-guide.md`, `mainnet-checklist.md`): not exported today. Its default identity-token header must be
      `privy-id-token`, which `useCantonPrivy` sends.
- [ ] `privyServerWallets(client, { authorizationKey })` (`integration-guide.md`): not exported today; `/privy-node`
      has `createPrivyNodeServerWalletAdapter`.
- [ ] `server.serverWallet({ resourceKey, policy })` (`integration-guide.md`): today the spec also requires
      `kind: "server"`, `displayName` and `authorizationKey`. The example keeps today's `PrivyServerWalletPolicy`
      shape (`id`, `privyPolicyIds`, `authorize` returning `{ allow, decisionId }`) and the `caller` option.
- [ ] `server.organization(...)` with `propose`, `status`, `approvalRequest` and the status union
      (`integration-guide.md`): today the facade has `proposeTransaction`, `openIntent`, `approveTransaction` and the
      rest, one method per kind and step.
- [ ] `signCantonPrivyOrganizationApproval({ request, generateAuthorizationSignature })` from `/browser`
      (`integration-guide.md`): not exported today.
- [ ] Where the member's browser gets the Privy `intent` for `verifyCantonPrivyOrganizationTicket` (H3's
      `listIntents`, or the app's API): `integration-guide.md` passes `intent` without saying.
- [ ] H3's minimum `@privy-io/node` for the peer range in `supported-versions.md` (still `>=0.42.0 <0.43.0`).
- [ ] Docs linked that do not exist yet: `privy-setup.md`, `organizations.md`, `recovery.md`; `wallet-gateway.md`
      stays "coming" (appendix A).
- [ ] Example linked that does not exist yet: `examples/wallet-sdk-server-wallet/`, `examples/organization-approvals/`.
- [ ] `useCantonPrivy` does not expose `grantCantonPrivyServerSigner` or `signCantonPrivyOrganizationApproval`.
- [ ] `examples/organization-approvals/tsconfig.browser.json` excludes `browser/main.tsx` (the page that signs the
      approval) until `signCantonPrivyOrganizationApproval` lands in `/browser`. Remove the exclude, run
      `npm run examples:typecheck`, and drop the "checked once H3's ... lands" sentence from the CHANGELOG examples
      line.
- [ ] Ticket v1 and external-ID / default-hint golden vectors (H4 deliverable 4): when H3's `test/vectors/` ticket-v1
      and derivation cases land, add them to `scripts/docs-vectors.mjs` (new `docs/vectors/organization-ticket.json`
      and `docs/vectors/derivations.json`), list them in `wire-spec.md`'s vectors table, and remove its "land with H3"
      sentence.
- [ ] The `delegated` wallet kind: `versioning.md` says "the kinds 1.0 adds"; name it once it exists.

## H4: this handoff

- [ ] `devnet-evidence.md`: fill the five browser user-wallet rows (Connect, party allocation, CC receive, CC send,
      non-CC choice) from a browser run; add how an outside reviewer checks an update ID without access to a hosting
      participant (a public DevNet explorer or Scan, if it shows these updates).
- [ ] `devnet-evidence.md` "Not verified live yet": record the result of check 8 (record-time tolerance, due 1 Dec 2026
      20:25:53Z to 20:55:52Z) and of apiv2 live check 10 (reject JSON body).
- [ ] CHANGELOG contradiction: the "Fixed: live checks on DevNet" section says of `rejectIntent` "Verified live on
      DevNet: a rejected intent reads back `rejected`", while the handoff, `1-0-plan.md` and the README say the reject
      JSON body has not run live. `devnet-evidence.md` follows the handoff. Resolve one way.
- [ ] `differences-from-grant.md` line references: computed as `ref-grant-filed.md` line minus 15 (its front matter).
      The handoff's own refs agree for (b), (c) and the M1/M2 lines, but give 60-63 for (a) (computed 61-64), 85-86 for
      (e) (computed 86-88) and 118-120 for (g) (computed 134). Check against the filed file itself.
- [ ] `versioning.md` policy choices that need the owner's word: "we do not backport to older minors", and the support
      window wording ("at least 12 months after Milestone 3 is accepted").
- [ ] `supported-versions.md`: React 18 is in the peer range but untested; `@privy-io/react-auth` 3.51.4 passed except
      the pin-equality guard.
- [ ] `differences-from-grant.md` (e): re-run `npm run docs:sizes` after every merge and update the table.
- [ ] `mainnet-checklist.md` traffic and validator-fee wording: review with whoever runs Fairmint's validator.
- [ ] `npm run docs:typecheck` skips four blocks of `docs/integration-guide.md`: the app backend (H1 `ledgerApi`,
      `userId`; H3 `verifyPrivyRequest`, `privyServerWallets`; needs `@canton-network/wallet-sdk` 1.7.0), the server
      wallet (H3 `server.serverWallet`), and the organization server and browser blocks (H3). Remove each skip marker
      once its APIs merge and add a prelude for its free names.
- [ ] dev-docs task doc: copy `differences-from-grant.md` into "Where we differ".

## Link targets owned by H1, H2 and H3 that do not exist yet

Every other relative link in `README.md`, `docs/`, `demo/README.md` and `examples/` resolves. These are linked ahead
of their handoff's merge. Run a link check after the merge.

| Target                                                      | Owner | Linked from                                                                             |
| ----------------------------------------------------------- | ----- | --------------------------------------------------------------------------------------- |
| `docs/ledger-clients.md`                                    | H1    | `README.md`, `docs/README.md`, integration guide, supported versions, differences       |
| `docs/cip-0103.md`                                          | H1    | `docs/README.md`, integration guide, differences                                        |
| `docs/replay-stores.md`                                     | H1    | `docs/README.md`, integration guide, MainNet checklist                                  |
| `docs/devnet-funding.md`                                    | H1    | `docs/README.md`, integration guide, MainNet checklist                                  |
| `examples/devnet-reference/`                                | H1    | `README.md`, `docs/README.md`, `examples/react-user-wallet/README.md` (text)            |
| `examples/dapp-sdk-browser/`                                | H1    | `docs/README.md`                                                                        |
| `docs/signing-boundary.md`                                  | H2    | `docs/README.md`, integration guide, differences                                        |
| `docs/prompts.md`                                           | H2    | `docs/README.md`, integration guide, differences                                        |
| `docs/token-standard.md`                                    | H2    | `docs/README.md`, integration guide, supported versions                                 |
| `docs/privy-setup.md`                                       | H3    | `README.md`, `docs/README.md`, integration guide, supported versions, MainNet checklist |
| `docs/organizations.md`                                     | H3    | `README.md`, `docs/README.md`, integration guide                                        |
| `docs/recovery.md`                                          | H3    | `docs/README.md`, MainNet checklist                                                     |
| `examples/wallet-sdk-server-wallet/`                        | H3    | `README.md`, `docs/README.md`                                                           |
| `examples/organization-approvals/server.ts`, `package.json` | H3    | the browser page and its README assume its routes                                       |

## README (from the README stream)

### Blocks skipped by `npm run docs:typecheck`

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

### Names the README uses that are not verified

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

### Moved out of the README: make sure a doc covers it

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
