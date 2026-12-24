# Contributing

Setup, checks and rules for changing this SDK. Report security problems privately, as [`SECURITY.md`](SECURITY.md)
describes.

## Setup

You need Node 22.12 or newer and npm 11 or later. CI uses Node 22.14 and npm 11.21.3.

```bash
(cd ~ && npm install --global npm@11)   # Node 22 ships npm 10; run it outside the checkout
npm install --package-lock=false
npm run validate                        # formatting, types and tests; no secret, Privy app or Canton node needed
```

- `package.json` refuses npm 10 (`devEngines`): its peer-dependency resolver crashes on this tree. The refusal covers
  every npm command inside the checkout, so upgrade npm from another directory.
- Do not use `--legacy-peer-deps`. It drops the Privy SDKs' own peer dependencies, so your tree would differ from the
  one CI tests.
- There is no lockfile, on purpose. Do not commit `package-lock.json` and always pass `--package-lock=false`. Every
  dependency is pinned to an exact version in `package.json` (`.npmrc` sets `save-exact`), and CI installs the same
  way.
- `demo/` and `examples/*` are separate packages. Install inside the folder, for example
  `npm --prefix demo install --package-lock=false`.

## Find the code

New to the code? Read [`docs/concepts.md`](docs/concepts.md) for the words and the integration guide's [How the pieces
fit](docs/integration-guide.md#how-the-pieces-fit) for the path of a signature, then start from the entry file you use:
`src/index.ts`, `src/browser.ts`, `src/server.ts`, `src/privy-node.ts`, `src/react.ts` or `src/expo.ts`. Each only
re-exports what is public.

| Folder                                 | What is there                                                                                                                                      |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/core`                             | Errors, the wire protocol's types, signing intents and their descriptions. Safe in a browser                                                       |
| `src/internal`                         | Checks both sides share: prepared transactions, topologies, binding tokens, the token-standard rules                                               |
| `src/provider`                         | The CIP-0103 provider, the same for every wallet kind                                                                                              |
| `src/browser`, `src/react`, `src/expo` | The user's wallet, the transport, the approval queue, the session (`src/browser/session`) and the hooks over it                                    |
| `src/server`                           | The RPC (`handler.ts`, `backend`), the Ledger API ports (`ledger`), server and delegated wallets (`managed`), key-quorum wallets (`organization`)  |
| `src/privy-node`                       | Everything that calls Privy's server API                                                                                                           |
| `test`                                 | `unit` mirrors `src`; `integration` runs a provider against a server; `types` checks types; `support` holds the fake ledger, Privy and React hooks |
| `docs`, `docs/vectors`                 | The guides, and the generated wire vectors other backends test against                                                                             |
| `examples`, `integrations`, `demo`     | Runnable apps, the Wallet Gateway driver, and the playground. Each installs on its own                                                             |

While you work, run one test file, or watch it:

```bash
npx vitest run test/unit/browser/confirm-queue.test.ts
npx vitest test/unit/browser
```

## Checks

Run `npm run verify` before leaving draft. It runs most of what CI runs on a pull request, read-only (no `--fix` or
`--write`), and excludes `test/live/**`, so credentials in your environment never trigger live Privy calls.

It leaves out the Python conformance stub, the per-example installs, the replay recipes, the Example DAR (needs
`dpm`), the LocalNet job, the latest-Privy compatibility run (it rewrites `package.json`) and the live Privy checks
(they need secrets or infra). The table lists each check on its own.

| Command                        | What it checks                                                                                   |
| ------------------------------ | ------------------------------------------------------------------------------------------------ |
| `npm run validate`             | Prettier, typecheck of `src` and `test`, and the unit and integration tests                      |
| `npm run check:boundaries`     | Each entry point imports only what it may (the browser entry never imports server code)          |
| `npm run api:check`            | Every exported name and its declaration still match the snapshot in `api/`                       |
| `npm run pack:check`           | What `npm pack` would publish                                                                    |
| `npm run smoke:package`        | Installs the packed tarball in a scratch project and checks every entry's exports                |
| `npm run check:attw`           | Type resolution of the packed package (Are the types wrong?)                                     |
| `npm run check:publint`        | `package.json` metadata (publint)                                                                |
| `npm run check:docs-dts`       | Every type a public signature names is exported, and every `{@link}` in TSDoc resolves (typedoc) |
| `npm run docs:typecheck`       | Every `ts` and `tsx` block in `README.md` and `docs/` compiles against the built package         |
| `npm run docs:vectors:check`   | `docs/vectors` and the generated tables of `docs/errors.md` and `docs/wire-spec.md` are current  |
| `npm run conformance:ts`       | The server passes the wire protocol's conformance runner                                         |
| `npm run examples:typecheck`   | The React example and the organization example's browser code compile                            |
| `npm run check:api-version`    | A change of `api/` since the latest release sets a minor or major version                        |
| `npm run check:version`        | `src/core/version.ts` matches `package.json`                                                     |
| `npm run check:gateway-driver` | The Wallet Gateway driver in `integrations/` typechecks and passes its tests (CI, not required)  |

`npm run format:fix` rewrites formatting, and `npm run docs:vectors` the generated files.

### Green checks on a pull request from a fork

You need no secret, no Privy app and no Canton node. Work on a branch of your fork, run `npm run verify`, and open the
pull request against `main`.

- **What runs:** every job of `ci.yml` but the live and LocalNet ones, and both jobs of `privy-compat.yml`. They use a
  read-only token and no secrets, so they answer the same for a fork as for a branch of this repository.
- **What must be green:** all of them, except "Wallet Gateway driver (not required)". GitHub blocks the merge until they
  are, because every merge publishes.
- **Nothing started?** GitHub can hold the workflows of a first contribution until a maintainer approves the run. Ask in
  the pull request.
- **`latest` (Privy compatibility) is red and you did not touch that code?** It tests against the newest Privy releases,
  so one of them may have broken it. Say so in the pull request; you do not have to fix it.
- **Live and LocalNet checks** never block you. A maintainer adds the `localnet` label, or runs the live checks on a
  branch of this repository, when a change needs them.

## Rules

- **The public API is `exports` in `package.json`.** If you change an export, its signature, a type or an option on
  purpose, run `npm run api:update` and commit the changed files in `api/`. Read that diff before you ask for a review: a
  removed name or member, a new required option or a narrower union is a breaking change
  ([what counts](docs/versioning.md#what-each-version-number-means)). A comment never changes `api/`. A new version of
  `@fairmint/canton-protocol` can, in `api/canton-protocol.api.md`. Types from Privy and other packages are listed by
  name only, so a change inside them does not show.
- **No aliases or shims.** Rename or remove a name outright. Internal code can change at any time.
- **Document what you export.** Give an exported type, option or method one true sentence in TSDoc, with its default and
  unit, unless the name already says it. Examples in `docs/` must compile, and none may resubmit after an unknown
  outcome or trust a party ID the client sent.
- **Do not hand-edit `src/core/version.ts`.** `npm run build` writes it from `package.json`.
- **Every merge to `main` publishes.** CI publishes `package.json`'s version when it is new, else the next patch (the
  next candidate after a release candidate; `.github/workflows/publish.yml`, `scripts/prepare-release.mjs`). Set
  `version` in `package.json` only for a minor or major release.
- **Set the version yourself for a minor or major change**
  ([which is which](docs/versioning.md#what-each-version-number-means)): in the same pull request, set `version` in
  `package.json` and run `npm run build`, which updates `src/core/version.ts`. Skip it when `main` already holds such a
  version that is not published yet. `npm run check:api-version` fails when `api/` changed and
  neither the minor nor the major did. It cannot see a changed default or a rollout step.
- **Keep entries separate.** The root and `./browser` run in browsers: no Node imports. Optional peers
  (`react`, `@privy-io/*`) are imported only by the entries that need them.
- **Strict TypeScript.** No `any`. Avoid `unknown` unless the value really is unknown at that point.
- **Tests do not call the network.** Use the fakes in `test/support`. Never put real party IDs, keys, tokens or
  amounts in a test, a fixture or a doc.
- **No real Canton network in CI or the playground.** The playground simulates Canton and this repository's checks run
  on LocalNet. Nothing here reaches DevNet, TestNet or MainNet; those are networks an integrator points the SDK, or an
  example, at with their own validator. End-to-end DevNet runs belong to the apps that use the SDK.
- **Dependencies.** Ask before you add a runtime dependency. Dev dependencies are exact versions.

## Live checks

Maintainers run these. A contribution from a fork does not need them.

The unit and integration tests never touch the network. The live checks run the SDK against a real Privy app and a
Canton LocalNet, in this repository's own CI. You can test a change live without a pull request in an app that uses the
SDK.

| Check                                                                                                                                    | Command                                        | CI                                                                                |
| ---------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- | --------------------------------------------------------------------------------- |
| Server wallets: raw sign, key-quorum intents, DENY export, delegated override, archive, webhooks                                         | `npx vitest run test/live`                     | `live-privy` (`ci.yml`): every push to `main`, weekly, manual runs                |
| User wallets, by a test account's email OTP: browser signer, provider, token checks, approvals, access-token subject                     | `npm run live:privy-user`                      | `live-privy-user` (`ci.yml`): manual runs only (Privy's login limits)             |
| Test member's Canton wallet when that user has none (idempotent; does not create a user)                                                 | `npm run live:pregenerate-wallet`              | `pregenerate` (`pregenerate-test-canton-wallet.yml`): manual runs only            |
| A member's browser (Chromium, Privy's React SDK): reads its intent from Privy with its own token, signs with `useAuthorizationSignature` | `npm run live:privy-browser`                   | `live-privy-browser` (`ci.yml`): manual runs only, after `live-privy-user`        |
| Owner checks: live facts 3 to 7 as regressions, and open questions (delegated owner, DENY export, override policy, reject body…)         | `node scripts/live-privy-checks.ts`            | `live-privy-owner` (`ci.yml`): manual runs only                                   |
| A party on two LocalNet participants: pending, accepted by the second host, found, and a transaction both confirm                        | `npm --prefix demo run localnet:party-hosting` | The same job, before the record-time check                                        |
| Record-time tolerance on LocalNet: an organization's late approval, inside and outside the tolerance and past a V3/V4 `maxRecordTime`    | `npm --prefix demo run localnet:record-time`   | `localnet-record-time` (`ci.yml`): manual runs, pull requests labelled `localnet` |

### Run them locally

Each command's header (`test/live/support.ts`, `scripts/live-privy-user-checks.mjs`,
`scripts/live-privy-browser-checks.mjs`, `scripts/pregenerate-test-canton-wallet.mjs`,
`demo/scripts/localnet-record-time.ts`) lists what it reads.

- Without its secrets, `test/live` skips. A script exits 2 on a missing secret or a required setting that is still
  `null`.
- The public, non-secret configuration is in code: [`test/live/config.json`](test/live/config.json) (the Privy app id;
  `null` means not configured) and `demo/privy.config.json` (the playground's app id). `PRIVY_APP_ID` overrides the
  file, so a local run can use another dev app.
- Never put a secret, or any login email or OTP, in those files.
- To test a branch before it merges, a maintainer pushes it to this repository and starts the workflow on it (Actions,
  CI, "Run workflow"). Anyone can run the command locally against their own dev app.

<details>
<summary><b>Secrets</b></summary>

They live in the `live-checks` GitHub environment (Settings, Environments), which holds nothing else:
`PRIVY_APP_SECRET`, `PRIVY_AUTHORIZATION_KEY`, `PRIVY_TEST_EMAIL`, `PRIVY_TEST_OTP` and, optionally,
`PRIVY_WEBHOOK_SECRET`. They belong to the SDK's own Privy dev app, never to a production app. No `pull_request` job
uses the environment, and pull requests from forks never get secrets.

`live-privy-browser` also checks that a user outside a quorum is refused. That account comes only from
`PRIVY_TEST_OUTSIDER_EMAIL` and `PRIVY_TEST_OUTSIDER_OTP` (both together); without them the check is skipped.

</details>

<details>
<summary><b>Pregenerate the test Canton wallet</b></summary>

`live-privy-user` requires the test member to have a `canton` embedded wallet and never creates it. Run
`npm run live:pregenerate-wallet` once to create it, then run CI.

- In CI, run the manual workflow **Pregenerate test Canton wallet** (Actions, "Run workflow"). It uses the
  `live-checks` environment and never runs on a push or pull request.
- With both inputs empty, it finds the user by `PRIVY_TEST_EMAIL`. Set `email` for another address, or `user_id` to
  skip the lookup (the email is then ignored).
- It needs `PRIVY_APP_SECRET`, not the OTP.
- It does not create a user: an unknown email fails. An existing personal `canton` wallet is returned, not replaced.
  Organization `canton` wallets linked to the member are ignored.
- It prints the app id, user id, wallet id and Canton address (the party fingerprint) only.

</details>

<details>
<summary><b>Owner checks</b></summary>

`node scripts/live-privy-checks.ts` (Node 24, after `npm run build`) is the `live-privy-owner` job. With no check
named it runs all but the two `window-*` checks; that pair needs a day between its two runs, so run it locally.

- Each run creates users, key quorums, policies and `canton` wallets on the dev app that Privy cannot delete. Start it
  when a change needs it, not routinely.
- It exits 1 when a check does not complete or a regression check prints `FAILED`.
- The open questions are reported in the job's output (artifact `live-privy-owner`), never failed.

</details>

<details>
<summary><b>LocalNet</b></summary>

The Canton checks run on LocalNet: the reference backend's smoke (`npm run smoke:localnet` in
[`examples/devnet-reference`](examples/devnet-reference), the opt-in `devnet-reference-localnet` job in `ci.yml`) and
the record-time check. The record-time check needs no Privy app or secret. It needs LocalNet started with an
override that lowers the record-time tolerance to 180 seconds:

```sh
CANTON_LOCALNET_AUTH_MODE=shared-secret \
CANTON_LOCALNET_COMPOSE_OVERRIDE="$PWD/.github/localnet/record-time.compose.yaml" \
  npx --yes @fairmint/canton-dev-tools@0.2.1 start
npx --yes @fairmint/canton-dev-tools@0.2.1 readiness
# A fresh LocalNet is created with the lowered tolerance. One that ran before without the override (teardown keeps
# its volumes) gets it from Splice's reconciler within a minute; there, wait for this line first:
#   docker logs splice 2>&1 | grep "Successfully reconciled DynamicSynchronizerParameters"
npm --prefix demo run localnet:record-time
npx --yes @fairmint/canton-dev-tools@0.2.1 teardown
```

It shows, at minute scale, what the SDK's 24-hour lifetime cap assumes of a network's tolerance (Splice's default is 24
hours). It says nothing about the tolerance a given network runs.

</details>

### Rules for live checks

- Every resource gets a run-id name, and every account an `example.com` email. Privy cannot delete what they create.
  Policies are the exception: Privy caps them per app, so the checks reuse fixed-name policies owned by the app's key
  (`sharedPolicy` and `allowOnlyPolicy` in `test/live/support.ts`).
- Print statuses, ids and SDK error codes only: never a token, key, OTP, signature or Privy error body. Run a direct
  `PrivyClient` call through `privyCall` (`test/live/support.ts`), which rethrows with the status and code only.
- A live fact a check relies on (a status Privy answers, a body it needs) also gets a test against the fake Privy in
  `test/support`, so the default run catches a regression.

## Documentation

Documentation has one home per fact: link to it instead of repeating it. `llms.txt` and `docs/README.md` list every page, so
add a new one to both.

## Changelog

Add a line for every user-visible change under `## Unreleased` in [`CHANGELOG.md`](CHANGELOG.md), in one or two
sentences: under `Added`, `Changed` or `Fixed`, for the area you changed. When an integrator must act on it, also add a
line to the `Upgrading` list at the top: who is affected, and what to do. A line that matters only to people developing
the SDK goes under `### Internal`; leave out changes to tests and docs. Do not add a version heading: the release owner
does, from the git tags.

## Pull requests

- Keep a change focused, and explain why in the description.
- Open the pull request as a draft until the checks above pass locally.
- A reviewer may ask you to split a change that mixes an API change with an unrelated fix.
