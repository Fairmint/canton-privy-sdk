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
- [ ] `tokenStandardPolicy` and `src/internal/rules.ts` describe the accepted commands as "exactly node-sdk's
      shape". DA wallet-sdk 1.7.0's transfer, accept, reject and withdraw commands pass that policy unchanged
      (`demo/integrations/wallet-sdk/walletSdk.test.ts`, `demo/integrations/tokenWallet.test.ts`), so reword it as
      "the CIP-56 shape both SDKs build".

## H2: protocol and semantics

H2 merged (PR 113) with canton-protocol 0.2.0 (PR 115). Its names in the docs were checked against the merged code:
`describeCantonPrivySigningIntent` (the docs no longer say `describeSigningIntent`), `tokenStandardPolicy` and the
packs, `CantonRule.disclosed` and `replaceDisclosedContracts`, `docs/signing-boundary.md` and `docs/token-standard.md`
(their code blocks typecheck), and the canton-protocol 0.2.0 rows and sizes. These H2 deliverables were deferred and
the docs say so; each needs its doc line updated when it lands:

- [x] `buildCntnRegistryCommand` (D9): canton-protocol 0.6.0's `./token-standard` builder, which the root entry
      wraps (its `INVALID_INPUT` as `INVALID_SIGNING_REQUEST`); `integration-guide.md` and `token-standard.md` name it.
- [x] Token standard **V2** rules (D8, D11): the default policy (`tokenStandardPack`) allows V1 and V2 transfers and
      transfer-instruction answers, and the describers show V2 (accounts, actors) and allocations;
      `supported-versions.md` lists V1 and V2. The organization actions stay V1 (the CNTN builders build V1).
- [x] `allocationPack` (D10): opt-in, `token-standard.md` ("Allocations"). Its rules expect the same registry
      disclosures as the transfers (`AMULET_REGISTRY_DISCLOSURES`, `DA_UTILITY_REGISTRY_DISCLOSURES`). Checked on
      DevNet: DA's real V2 allocations (`utility-registry-app-v0` `AllocationFactory`) carry `InstrumentConfiguration`,
      `Credential` and `TransferRule` contracts in their choice context, all already in
      `DA_UTILITY_REGISTRY_DISCLOSURES`. Owner decisions on the rules: a V2 allocation with no `settlementDeadline` is
      allowed (DA's real ones have none), V1's `settleBefore` need not follow `allocateBefore`, and the leg sides are
      bounded by the reader's `MAX_TOKEN_LIST_LENGTH` (100), not by privy.
- [x] canton-protocol's reader refused DA's real V2 allocation commands on DevNet (allocation `meta` not empty,
      empty `transferLegSides` funded by `nextIterationFunding`, `0.0` funding amounts). canton-protocol 0.7.0 reads
      them (PR 13), pinned here; `test/unit/internal/token-wallet-allocation-iterated.test.ts` has a command in the
      real DevNet shape (fake parties and contracts), allowed by `allocationPack` and refused by default, and the
      describers show every metadata entry, a V1 settlement's extra executors and an allocation with no legs yet.
- [ ] `amuletDevNetTapPack`: not built. `supported-versions.md` (Amulet row) and `mainnet-checklist.md` (funding row)
      say the tap is not allowed.
- [x] D2, Ed25519 without WebCrypto: canton-protocol 0.8.0 verifies with `@noble/curves` where WebCrypto has no
      Ed25519. `installCantonPrivyExpoCrypto` dropped its Ed25519 half (it fills SHA-256 `digest` only, and its result
      has no `ed25519` field), `@noble/curves` is no longer a peer, and its row of
      `supported-versions.md` is gone.
- [x] Handoff 02b questions 3, 4 and 6, closed by the owner:
  - Q3, the `disclosedContracts` hook: it keeps replacing the default check and gets the defaults to reuse (`defaults.accepts`), since only a replacing hook can drop or swap contracts; disclosure grants no authority and the participant authenticates each blob (`token-standard.md`, "The disclosedContracts hook").
  - Q4, template references: by package name (`#name:Module:Entity`) in the SDK's own code, docs, examples, demo and tests; the package-id form stays accepted for disclosed contracts but only as a real package id (64 lowercase hex characters, canton-protocol's `parseTemplateId`), matched on `Module:Entity`. The `0123abcd:...` fixture was the SDK's own organization-wallet test (from #109), now a refused case; canton-node-sdk has none.
  - Q6, describer scope: nothing is reserved. An app describer may describe any exercise command (Splice, Amulet, the token standard and the DA Utility Registry included) and takes precedence over the SDK's description; the reserved labels are gone, and an app's title, button, labels and values may be any text without hidden or control characters. Released as 0.3.0. The SDK still adds its own lines and shows every value losslessly.
- [x] Approval prompt notes: no generated `docs/prompts.md`; a hand-written "What the user sees" section in
      `signing-boundary.md` shows a Canton Coin transfer's prompt from DA wallet-sdk's fixture, checked by
      `test/unit/core/what-the-user-sees.test.ts`. `docs/README.md` no longer lists a prompts page;
      `integration-guide.md` ("The dialog") and `differences-from-grant.md` (b) link the section.

## H3: Privy capabilities

H3 merged into the H4 docs on the H3 branch (merge of `main` into PR 112). Done there:

- [x] `verifyPrivyRequest({ client })` (`/privy-node`, caller `{ subject, identity }`, identity token from
      `privy-id-token` by default) replaces the inline `authenticate` in README "The server" and the integration
      guide's "The app backend".
- [x] `privyServerWallets(client, { authorizationKey })` and the `privy` option: README Flow 2 and the integration guide.
- [x] `server.serverWallet({ resourceKey, policy, auth })` (the spec needs `auth`, a function of the account or a
      value; `kind` and `displayName` are optional and the authorization key comes from `privyServerWallets`): README
      Flow 2 and the integration guide typecheck.
- [x] `server.organization({ wallet, partyId, auth })` with `propose`, `status` (`state`), `approve`,
      `approvalRequest`: README Flow 3 and the integration guide typecheck.
- [x] `signCantonPrivyOrganizationApproval({ request, verified, userId, generateAuthorizationSignature })`: README,
      integration guide, `docs/organizations.md`, and `examples/organization-approvals/browser/main.tsx` (no longer
      excluded from `examples:typecheck`). The page reads `GET /proposals/:id/review` of `../server.ts` and sends both
      Privy tokens.
- [x] Docs `privy-setup.md`, `organizations.md`, `recovery.md` exist; their TypeScript blocks typecheck (one skip:
      canton-node-sdk's `wallet.prepare`, not a dependency here).
- [x] Examples `wallet-sdk-server-wallet/` and `organization-approvals/server.ts` exist.
- [x] `docs:typecheck` is blocking in CI.
- [ ] The member's browser reads the Privy `intent` from Privy with its own access token (`GET /v1/intents/<id>`;
      `examples/organization-approvals/browser/privy-intent.ts`), never from the app's API. Confirm live on the Privy dev
      app that Privy allows that call from a browser origin (CORS), and that it scopes a user token as `@privy-io/node`
      0.42's `intents.get` documents (only intents the user created, must approve, or has signed; others 404). If
      either fails, decide on an SDK helper or a documented alternative, and update `integration-guide.md` and the
      example together.
- [ ] H3's minimum `@privy-io/node` for the peer range in `supported-versions.md` (still `>=0.42.0 <0.43.0`).
- [ ] `useCantonPrivy` does not expose `grantCantonPrivyServerSigner` or `signCantonPrivyOrganizationApproval`.
- [ ] Ticket v1 and derivation golden vectors: `wire-spec.md` links `test/vectors/tickets/` and
      `test/vectors/derivations/`; copy them into `docs/vectors/` through `scripts/docs-vectors.mjs` if the wire spec
      should carry them.
- [ ] The `delegated` wallet kind: `versioning.md` says "the kinds 1.0 adds"; name it.
- [ ] `docs/README.md` lists the Wallet Gateway page as "coming": the driver (`privySigningDriverMethods`, `/privy-node`)
      exists; write `wallet-gateway.md` or keep the row as is.

## H4: this handoff

- [ ] CHANGELOG contradiction: the "Fixed: live checks on DevNet" section says of `rejectIntent` "Verified live on
      DevNet: a rejected intent reads back `rejected`", while the handoff, `1-0-plan.md` and the README say the reject
      JSON body has not run live. Resolve one way.
- [ ] `differences-from-grant.md` line references: computed as `ref-grant-filed.md` line minus 15 (its front matter).
      The handoff's own refs agree for (b), (c) and the M1/M2 lines, but give 60-63 for (a) (computed 61-64), 85-86 for
      (e) (computed 86-88) and 118-120 for (g) (computed 134). Check against the filed file itself.
- [ ] `versioning.md` policy choices that need the owner's word: "we do not backport to older minors", and the support
      window wording ("at least 12 months after Milestone 3 is accepted").
- [ ] `supported-versions.md`: React 18 is in the peer range but untested; `@privy-io/react-auth` 3.51.4 passed except
      the pin-equality guard.
- [ ] `differences-from-grant.md` (e): re-run `npm run docs:sizes` after every merge and update the table.
- [ ] `npm run docs:typecheck` skips three blocks of `docs/integration-guide.md`: the server wallet (H3
      `server.serverWallet`) and the organization server and browser blocks (H3). Remove each skip marker once its
      APIs merge and add a prelude for its free names. (The app backend block typechecks since H1's merge;
      `@canton-network/wallet-sdk` resolves through a shim in `scripts/docs-typecheck.mjs` to the `LedgerProvider`
      of `@canton-network/core-provider-ledger`, a devDependency.)
- [ ] dev-docs task doc: copy `differences-from-grant.md` into "Where we differ".

## Link targets owned by H3

All exist since the H3 merge (`docs/privy-setup.md`, `docs/organizations.md`, `docs/recovery.md`,
`examples/wallet-sdk-server-wallet/`, `examples/organization-approvals/server.ts` and `package.json`). Run a link check.

## README (from the README stream)

### Blocks skipped by `npm run docs:typecheck`

None in the README since the H3 merge; `docs/organizations.md` skips one block (canton-node-sdk's `wallet.prepare`, not a
dependency here).

### Names the README uses that are not verified

Checked against the H3 code at the merge: `verifyPrivyRequest`'s caller `{ subject, identity }` fits
`assertPrivyIdentityLinkedCantonKey({ verifiedIdentity })`; its default identity-token header is `privy-id-token`;
`org.status` answers `state` `pending`, `executed`, `rejected`, `expired` or `failed` (and `claimed` from a concurrent
resume). Still from Privy's docs only: `useAuthorizationSignature` as the source of `generateAuthorizationSignature`.

### Moved out of the README: make sure a doc covers it

The old README (2,009 lines) held these facts. The README now links to docs for them.

- Production checklist: several instances (shared `limits.limiter` and `replayStore`, the participant's maximum
  deduplication duration above `ttlMs` + 5 minutes), rate limits per `subject`, one 32-byte secret for every
  instance, a strict CSP and `frame-ancestors`, `onError` logging. Target: `docs/integration-guide.md`.
- Account model (one party per Privy identity is the app's choice), hashing schemes V2, V3 and V4 (external calls) and how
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
