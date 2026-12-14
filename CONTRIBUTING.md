# Contributing

Thanks for helping. This page covers setup, the checks, and the rules a change has to follow. Report security
problems privately, as [`SECURITY.md`](SECURITY.md) describes.

## Setup

You need Node 22.12 or newer and npm 11 or later. CI uses Node 22.14 and npm 11.21.3.

```bash
(cd ~ && npm install --global npm@11)   # Node 22 ships npm 10; run it outside the checkout
npm install --package-lock=false
npm run build
```

`package.json` refuses npm 10 (`devEngines`): its peer-dependency resolver crashes on this tree. That refusal covers
every npm command inside the checkout, the npm upgrade itself included, so upgrade from another directory. Do not use
`--legacy-peer-deps`: it leaves out the Privy SDKs' own peer dependencies, so your tree would not be the one CI tests.

There is no lockfile, on purpose. Do not commit `package-lock.json` (it is in `.gitignore`) and always pass
`--package-lock=false`. Every dependency is pinned to an exact version in `package.json` instead
(`.npmrc` sets `save-exact`). CI installs the same way.

`demo/` and `examples/*` are separate packages. Install inside the folder:
`npm --prefix demo install --package-lock=false`.

## Checks

Run `npm run verify` before leaving draft; it runs what required CI runs, read-only (no `--fix` or `--write`). It excludes `test/live/**`, so credentials in your environment never trigger live Privy calls.
It leaves out the Python conformance stub, the per-example installs, the replay recipes, the Example DAR (needs
`dpm`), the LocalNet job, the latest-Privy compatibility run (it rewrites `package.json`) and the live Privy checks (need
secrets or infra). The table lists each check on its own.

| Command                        | What it checks                                                                                  |
| ------------------------------ | ----------------------------------------------------------------------------------------------- |
| `npm run validate`             | Prettier, typecheck of `src` and `test`, and the unit and integration tests                     |
| `npm run check:boundaries`     | Each entry point imports only what it may (the browser entry never imports server code)         |
| `npm run api:check`            | The public API still matches the snapshot in `api/`                                             |
| `npm run pack:check`           | What `npm pack` would publish                                                                   |
| `npm run smoke:package`        | Installs the packed tarball in a scratch project and checks every entry's exports               |
| `npm run check:attw`           | Type resolution of the packed package (Are the types wrong?)                                    |
| `npm run check:publint`        | `package.json` metadata (publint)                                                               |
| `npm run check:docs-dts`       | TSDoc in the public declarations parses (typedoc)                                               |
| `npm run check:version`        | `src/core/version.ts` matches `package.json`                                                    |
| `npm run check:gateway-driver` | The Wallet Gateway driver in `integrations/` typechecks and passes its tests (CI, not required) |

`npm run format:fix` rewrites formatting.

## Rules

- **The public API is `exports` in `package.json`.** If you add, rename or remove an export on purpose, run
  `npm run api:update` and commit the changed files in `api/`. `smoke:package` fails when the packed package and
  `api/` disagree.
- **No backward compatibility.** Rename or remove a thing outright. Do not leave an alias, a deprecated name or a
  shim.
- **Do not hand-edit `src/core/version.ts`.** `npm run build` writes it from `package.json`.
- **Every merge to `main` publishes.** CI publishes `package.json`'s version when it is new, else the next patch (the
  next candidate after a release candidate; `.github/workflows/publish.yml`, `scripts/prepare-release.mjs`). Set
  `version` in `package.json` only for a minor or major release.
- **Keep entries separate.** The root and `./browser` run in browsers: no Node imports. Optional peers
  (`@fairmint/canton-node-sdk`, `@privy-io/*`) are imported only by the entries that need them.
- **Strict TypeScript.** No `any`. Avoid `unknown` unless the value really is unknown at that point.
- **Tests do not call the network.** Use the fakes in `test/support`. Never put real party IDs, keys, tokens or
  amounts in a test, a fixture or a doc.
- **No real Canton network in CI or the playground.** The playground simulates Canton, and this repository's checks
  run Canton on LocalNet; none of them, and no configuration here, reaches DevNet, TestNet or MainNet. DevNet and MainNet appear only as networks an integrator points the SDK, or an example, at with
  their own validator. End-to-end DevNet runs belong to the apps that use the SDK.
- **Dependencies.** Adding a runtime dependency needs a maintainer's agreement. Dev dependencies are exact versions.

## Live checks

The unit and integration tests never reach the network. The live checks do: they run the SDK against a real Privy app
and a Canton LocalNet, and they run in this repository's own CI. Testing a change live needs no pull request in an
app that uses the SDK.

| Check                                                                                                                                    | Command                                      | CI                                                                                |
| ---------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- | --------------------------------------------------------------------------------- |
| Server wallets: raw sign, key-quorum intents, DENY export, delegated override, archive, webhooks                                         | `npx vitest run test/live`                   | `live-privy` (`ci.yml`): every push to `main`, weekly, manual runs                |
| User wallets, by a test account's email OTP: browser signer, provider, token checks, approvals, access-token subject                     | `npm run live:privy-user`                    | `live-privy-user` (`ci.yml`): manual runs only (Privy's login limits)             |
| Test member's Canton wallet when that user has none (idempotent; does not create a user)                                                 | `npm run live:pregenerate-wallet`            | `pregenerate` (`pregenerate-test-canton-wallet.yml`): manual runs only            |
| A member's browser (Chromium, Privy's React SDK): reads its intent from Privy with its own token, signs with `useAuthorizationSignature` | `npm run live:privy-browser`                 | `live-privy-browser` (`ci.yml`): manual runs only, after `live-privy-user`        |
| Owner checks: live facts 3 to 7 as regressions, and open questions (delegated owner, DENY export, override policy, reject body…)         | `node scripts/live-privy-checks.ts`          | `live-privy-owner` (`ci.yml`): manual runs only                                   |
| Record-time tolerance on LocalNet: an organization's late approval, inside and outside the tolerance and past a V3/V4 `maxRecordTime`    | `npm --prefix demo run localnet:record-time` | `localnet-record-time` (`ci.yml`): manual runs, pull requests labelled `localnet` |

The Canton checks run on LocalNet: the reference backend's smoke (`npm run smoke:localnet` in
[`examples/devnet-reference`](examples/devnet-reference), the opt-in `devnet-reference-localnet` job in `ci.yml`) and
the record-time check. The record-time check needs LocalNet started with its override, which lowers the tolerance to
180 seconds, and no Privy app or secret:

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

It shows at minute scale what the SDK's 24-hour lifetime cap assumes of a network's tolerance (Splice's default is 24
hours); it says nothing about the tolerance a given network runs.

Each command's header (`test/live/support.ts`, `scripts/live-privy-user-checks.mjs`,
`scripts/live-privy-browser-checks.mjs`, `scripts/pregenerate-test-canton-wallet.mjs`,
`demo/scripts/localnet-record-time.ts`) lists what it reads. The public,
non-secret configuration is in code: [`test/live/config.json`](test/live/config.json) (the Privy app id, `null` meaning
not configured) and, for the playground's app id, `demo/privy.config.json`.
`PRIVY_APP_ID` overrides the file, so a local run can point at another dev app. The outsider account `live-privy-browser` uses to check that a user outside a quorum is refused comes
from the secrets `PRIVY_TEST_OUTSIDER_EMAIL` and `PRIVY_TEST_OUTSIDER_OTP` only (both together); without them that check
is skipped. Never put a secret, or any login email or OTP, in the file. Without its secrets
`test/live` skips; a script exits 2 on a missing secret or a required setting that is still `null`.

`npm run live:pregenerate-wallet` (`scripts/pregenerate-test-canton-wallet.mjs`) gives the live-checks test member a
`canton` embedded wallet when that account has none. `live-privy-user` requires the wallet and never creates it. The
manual workflow **Pregenerate test Canton wallet** (Actions, that workflow, "Run workflow") runs the script in the
`live-checks` environment and never on a push or a pull request. Leave both inputs empty to resolve `PRIVY_TEST_EMAIL`
through Privy's server API. Set `email` to use another address, or `user_id` to skip the email lookup (the email is
then ignored). It needs `PRIVY_APP_SECRET` and does not read the OTP. It does not create a user: an unknown email
fails. An existing personal `canton` wallet is returned, not replaced. Organization `canton` wallets linked to that
member are ignored. Run it once for that member, then run CI. It prints the app id, the user id, the wallet id and the
Canton address (the party fingerprint) only.

`scripts/live-privy-checks.ts` (Node 24, after `npm run build`) runs every check but the two `window-*` ones when no
check is named, as `live-privy-owner` does; the `window-*` pair needs a day between its two runs and stays a local run.
Each run creates users, key quorums, policies and `canton` wallets on the dev app that Privy cannot delete, so start it
when a change needs it, not routinely. It exits 1 when a check does not complete or a regression check prints `FAILED`;
the open questions are reported in the job's output (artifact `live-privy-owner`), never failed.

The secrets live in the `live-checks` GitHub environment (Settings, Environments), and it holds nothing else:
`PRIVY_APP_SECRET`, `PRIVY_AUTHORIZATION_KEY`, `PRIVY_TEST_EMAIL`, `PRIVY_TEST_OTP`
(optional: `PRIVY_WEBHOOK_SECRET`). They belong to the SDK's own Privy dev app, never to a production app. No `pull_request` job uses the environment, and pull
requests from forks never get secrets. To test a branch live before it merges, push it to this repository and start
the workflow on it with "Run workflow" (Actions, CI), or run the command locally against your own dev
app.

Rules for live checks:

- Every resource gets a run-id name, and every account an `example.com` email. Privy cannot delete what they create.
  Policies are the exception: Privy caps them per app, so the checks reuse fixed-name policies owned by the app's key
  (`sharedPolicy` and `allowOnlyPolicy` in `test/live/support.ts`).
- Print statuses, ids and SDK error codes only: never a token, key, OTP, signature or Privy error body. Run a direct
  `PrivyClient` call through `privyCall` (`test/live/support.ts`), which rethrows with the status and code only.
- A live fact a check relies on (a status Privy answers, a body it needs) gets a test against the fake Privy in
  `test/support` too, so the default run catches a regression.

## Changelog

Add a line for every user-visible change under `## Unreleased` in [`CHANGELOG.md`](CHANGELOG.md), under the heading for
the area you changed. Say what changed and what a user must do. Do not add a version heading: the release owner does.

## Pull requests

- Keep a change focused, and explain why in the description.
- Open the pull request as a draft until the checks above pass locally.
- A reviewer may ask you to split a change that mixes an API change with an unrelated fix.
