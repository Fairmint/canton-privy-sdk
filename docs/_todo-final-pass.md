# Final-pass TODO (delete before 1.0)

Names and facts in `README.md`, `docs/` and the H4 examples that could not be verified against the code on the H4
integration branch, because H1, H2 and H3 had not merged yet. Each line says where the name is
used and what the code has today. The final pass checks each one against the merged code, fixes the doc, and deletes
this file.

## H1: ledger-neutral core

H1 merged (PR 111). Its names in the docs were checked against the merged code; two items remain.

- [ ] Client-side timeouts surface as `BACKEND_REFUSED` (category `unknown`, not retryable). In
      `src/core/rpc-errors.ts` (`codeForRpc` / `toCantonPrivyError`), map a `CantonProviderError` -32603 whose
      `data.transport` is `"timeout"` to `TRANSPORT_FAILED`, category `timeout`, retryable for a read. The config
      GET (`src/browser/connection.ts`, `configTimeoutError`) reuses that mapping, so GET and POST timeouts keep
      matching. Then update `TIMEOUT` in `test/unit/browser/connection.test.ts`, `docs/errors.md` and the
      "Retry and timeout" bullet in `docs/wire-spec.md`. (PR 110 review: Bugbot, config GET timeout.)

- [x] Demo and canton-node-sdk (H4 deliverable 10): by owner decision (Nick, 1 Dec 2026) the playground keeps
      `@fairmint/canton-node-sdk`, now as one of two token-wallet paths. `demo/integrations/node-sdk/` uses it and
      `demo/integrations/wallet-sdk/` uses DA's wallet-sdk 1.7.0; the shared simulation and page (`demo/server`,
      `demo/src`) import neither, which `demo/scripts/check-integrations.mjs` enforces. The package itself has no
      canton-node-sdk dependency. See "Two SDK paths" in `demo/README.md`.
- [ ] `tokenStandardPolicy` and `src/internal/token-wallet.ts` describe the accepted commands as "exactly node-sdk's
      shape". DA wallet-sdk 1.7.0's transfer, accept, reject and withdraw commands pass that policy unchanged
      (`demo/integrations/wallet-sdk/walletSdk.test.ts`, `demo/integrations/tokenWallet.test.ts`), so reword it as
      "the CIP-56 shape both SDKs build".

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
      (`README.md` entry table and "Security", `integration-guide.md` "Using the provider", `mainnet-checklist.md`):
      not exported today. Its default identity-token header must be `privy-id-token`, which `useCantonPrivy` sends.
      Once it lands, replace the inline `authenticate` (Privy identity token only, as `examples/devnet-reference`
      does today) in README "The server" and the integration guide's "The app backend" with it.
- [ ] `privyServerWallets(client, { authorizationKey })` (`README.md` entry table): not exported today;
      `/privy-node` has `createPrivyNodeServerWalletAdapter`. Add the `privy` option to the server examples of
      Flow 2 and the integration guide's server-wallet section once it lands.
- [ ] `server.serverWallet({ resourceKey, policy })` (`integration-guide.md`): today the spec also requires
      `kind: "server"`, `displayName` and `authorizationKey`. The example keeps today's `PrivyServerWalletPolicy`
      shape (`id`, `privyPolicyIds`, `authorize` returning `{ allow, decisionId }`) and the `caller` option.
- [ ] `server.organization(...)` with `propose`, `status`, `approvalRequest` and the status union
      (`integration-guide.md`): today the facade has `proposeTransaction`, `openIntent`, `approveTransaction` and the
      rest, one method per kind and step.
- [ ] `signCantonPrivyOrganizationApproval({ request, verified, generateAuthorizationSignature })` from `/browser`
      (`integration-guide.md`): not exported today.
- [ ] The member's browser reads the Privy `intent` from Privy with its own access token (`GET /v1/intents/<id>`;
      `examples/organization-approvals/browser/privy-intent.ts`), never from the app's API. Confirm live on the DevNet
      app that Privy allows that call from a browser origin (CORS), and that it scopes a user token as `@privy-io/node`
      0.42's `intents.get` documents (only intents the user created, must approve, or has signed; others 404). The
      README of the example and `integration-guide.md` state the scope as documented, not observed. If either fails,
      decide on an SDK helper or a documented alternative, and update `integration-guide.md` and the example together.
- [ ] H3's minimum `@privy-io/node` for the peer range in `supported-versions.md` (still `>=0.42.0 <0.43.0`).
- [ ] Docs linked that do not exist yet: `privy-setup.md`, `organizations.md`, `recovery.md`; `wallet-gateway.md`
      stays "coming" (appendix A).
- [ ] Example linked that does not exist yet: `examples/wallet-sdk-server-wallet/`, `examples/organization-approvals/`
      (its server).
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
- [ ] `npm run docs:typecheck` skips three blocks of `docs/integration-guide.md`: the server wallet (H3
      `server.serverWallet`) and the organization server and browser blocks (H3). Remove each skip marker once its
      APIs merge and add a prelude for its free names. (The app backend block typechecks since H1's merge;
      `@canton-network/wallet-sdk` resolves through a shim in `scripts/docs-typecheck.mjs` to the `LedgerProvider`
      of `@canton-network/core-provider-ledger`, a devDependency.)
- [ ] dev-docs task doc: copy `differences-from-grant.md` into "Where we differ".

## Link targets owned by H2 and H3 that do not exist yet

Every other relative link in `README.md`, `docs/`, `demo/README.md` and `examples/` resolves. These are linked ahead
of their handoff's merge. Run a link check after the merge.

| Target                                                      | Owner | Linked from                                                                             |
| ----------------------------------------------------------- | ----- | --------------------------------------------------------------------------------------- |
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

| Block (README section)                     | Waiting for                                                                                                                                          |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| "Flow 2: a server wallet"                  | H3: `server.serverWallet({ resourceKey, policy })` (today the spec also needs `kind`, `displayName`, `authorizationKey`) and its signer policy type. |
| "Flow 3: organization approvals" (server)  | H3: `server.organization({ wallet, partyId })` with `propose`, `approve`, `status`, `approvalRequest`.                                               |
| "Flow 3: organization approvals" (browser) | H3: `signCantonPrivyOrganizationApproval` in `/browser`.                                                                                             |

A skipped block also needs its free names declared once it is checked: add a
`<!-- docs-typecheck: prelude ... -->` marker (as the browser quick start and "The server" do) for
`authorizationKey`, `server`, `treasuryPolicy`,
`payout`, `acme`, `action`, `submission`, `saveTicket`, `member`, `signature`, `timestamp`, `ticket`, `intent`,
`walletId`, `partyId`, `showPrompt`, `request` and `generateAuthorizationSignature`.

### Names the README uses that are not verified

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
