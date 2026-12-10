# Final-pass TODO (delete before 1.0)

The final pass ([ENG-3377](https://linear.app/fairmint/issue/ENG-3377)) checked the names and facts in `README.md`,
`docs/` and the examples against the merged H1 to H4 code. What it settled is below; what it could not settle from
code and docs alone is the list at the bottom. Delete this file once that list is empty.

## Settled

- The traffic and fee wording in `mainnet-checklist.md`, checked against Canton's synchronizer traffic and local
  traffic management docs: `execute` and party allocation are sequenced, `prepare` is not; base rate first, then CC
  bought at a USD price per MB. No MainNet run needed: it quotes no figures.
- A browser transport timeout or network failure is `TRANSPORT_FAILED` (category `timeout` or `unavailable`),
  retryable only when nothing was submitted: a provider's prepare (reported as -32000, keeping `data.transport`), its
  `ledgerApi` reads, onboarding's prepare and lookups, the config `GET`, a call never sent. A timed-out `execute` is
  -32002, `LEDGER_OUTCOME_UNKNOWN` (`src/core/rpc-errors.ts`, `src/provider/`, `errors.md`, `wire-spec.md` "Retry and
  timeout").
- `tokenStandardPolicy`, `TOKEN_WALLET_ACTIONS` and `token-standard.md` say the rules accept the shape node-sdk's
  wallet builds; only the four CIP-56 transfer actions are also the shape DA's wallet SDK builds (the DA Utility
  Registry and Amulet actions are not).
- No tap pack: `token-standard.md` and `supported-versions.md` say an app adds its own tap rule, as the DevNet
  reference does (`devnet-funding.md`).
- `@privy-io/node`: the code needs 0.41.0 (the `canton` chain type; 0.40.0 does not typecheck), the range starts at
  the tested 0.42.0 (`supported-versions.md`).
- `useCantonPrivy` does not wrap `grantCantonPrivyServerSigner` or `signCantonPrivyOrganizationApproval`; the
  integration guide says to call them from `/browser` with Privy's hooks.
- Ticket v1 vectors: `wire-spec.md` links `test/vectors/tickets/`. Derivation vectors are recomputed into
  `docs/vectors/derivations/` (`scripts/docs-vectors.mjs`).
- `versioning.md` names the wallet kinds: `user`, `server`, `delegated`.
- CHANGELOG 0.2.0 no longer claims the reject JSON body ran live.
- `differences-from-grant.md`: every line reference matches `ref-grant-filed.md` minus its 15 front-matter lines;
  the sizes table is refreshed (rolldown 1.4.0).
- `docs:typecheck` skips no integration-guide block; the one skip left is canton-node-sdk's `wallet.prepare` in
  `organizations.md` (not a dependency).
- The README's moved-out facts are covered: production checklist (`integration-guide.md`, `mainnet-checklist.md`),
  account model and hashing (`wire-spec.md`), organizations (`organizations.md`), Privy facts (`privy-setup.md`),
  react-auth 3.51.4 (`supported-versions.md`), the playground (`demo/README.md`).
- Relative links and anchors in every Markdown file resolve.
- `versioning.md` (owner, 10 December 2026): fixes land on the latest release only; getting a fix may mean upgrading,
  across a major version too; no backports to older minors or majors. The 12-month maintenance line stays.
- `@privy-io/node` 0.43.0 and `@privy-io/expo` 0.81.1 passed the `privy-compat` job (with `@privy-io/react-auth`
  3.53.0); the peer ranges are `>=0.42.0 <0.44.0` and `>=0.80.0 <0.82.0` (`supported-versions.md`).

## Still open

- Live run on the Privy dev app: a member's browser reads `GET /v1/intents/<id>` with its own token (CORS, and the
  user-token scoping of `intents.get`); on failure, decide a helper or an alternative and update
  `integration-guide.md` and `examples/organization-approvals/browser/privy-intent.ts`. Checked by the manual CI job
  `live-privy-browser` (`scripts/live-privy-browser-checks.mjs`); open until it runs green. A local run (no app secret)
  showed CORS lets `http://127.0.0.1:5173` read the answer and Privy takes the member's token (a made-up intent: 404;
  a made-up token: 401); reading a real pending intent, and an outsider's refusal, need the job.
- Live run on the Privy dev app: the reject JSON body reaching `rejected` (`reject-body` in
  `scripts/live-privy-checks.ts`); then update CHANGELOG, `privy-setup.md` and `wire-spec.md` "Verified against
  Privy".
- Live run in a browser: `useAuthorizationSignature` as the source of `generateAuthorizationSignature` (from Privy's
  docs only). Checked by `live-privy-browser` (Privy accepts the browser's signature and executes the intent); open
  until it runs green. A local run showed the hook signs the SDK helper's request headless (a DER signature) but not
  that Privy accepts it.
- Test run: React 18 in CI (the `privy-compat` job `react-18`; it passed locally on 18.3.1) and
  `@privy-io/react-auth` 3.51.4's pin-equality guard (`supported-versions.md`).
- Live run: an approval near Canton's 24-hour record-time tolerance (only a lowered 180-second tolerance ran, on
  LocalNet; `wire-spec.md` "Verified against Privy").
- dev-docs (Nick): copy `differences-from-grant.md` into the task doc's "Where we differ".
- Every merge: re-run `npm run docs:sizes` and update the table in `differences-from-grant.md` (e).
