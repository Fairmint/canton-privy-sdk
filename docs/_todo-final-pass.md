# Final-pass TODO (delete before 1.0)

Names and facts in `docs/` that could not be verified against the code on branch `h4/p3-docs` (base
`claude/elegant-bell-45muss` at `53a6fe3`), because H1, H2 and H3 had not merged yet. Each line says where the name is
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
- [ ] The `delegated` wallet kind: `versioning.md` says "the kinds 1.0 adds"; name it once it exists.

## H4: this handoff

- [ ] `examples/react-user-wallet/` is linked from `docs/README.md` and does not exist yet.
- [ ] README rewrite (still names removed APIs and the private wiki). `docs/README.md` says the docs replace the wiki.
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
- [ ] Typecheck the TypeScript blocks in `docs/integration-guide.md` with the README-blocks job once H1 to H3 merge.
- [ ] dev-docs task doc: copy `differences-from-grant.md` into "Where we differ".
