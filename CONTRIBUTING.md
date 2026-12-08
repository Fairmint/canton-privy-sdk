# Contributing

Thanks for helping. This page covers setup, the checks, and the rules a change has to follow. Report security
problems privately, as [`SECURITY.md`](SECURITY.md) describes.

## Setup

You need Node 22.12 or newer. CI uses Node 22.14 and npm 11.12.1.

```bash
npm install --package-lock=false
npm run build
```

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

| Command                    | What it checks                                                                          |
| -------------------------- | --------------------------------------------------------------------------------------- |
| `npm run validate`         | Prettier, typecheck of `src` and `test`, and the unit and integration tests             |
| `npm run check:boundaries` | Each entry point imports only what it may (the browser entry never imports server code) |
| `npm run api:check`        | The public API still matches the snapshot in `api/`                                     |
| `npm run pack:check`       | What `npm pack` would publish                                                           |
| `npm run smoke:package`    | Installs the packed tarball in a scratch project and checks every entry's exports       |
| `npm run check:attw`       | Type resolution of the packed package (Are the types wrong?)                            |
| `npm run check:publint`    | `package.json` metadata (publint)                                                       |
| `npm run check:docs-dts`   | TSDoc in the public declarations parses (typedoc)                                       |
| `npm run check:version`    | `src/core/version.ts` matches `package.json`                                            |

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
  amounts in a test, a fixture or a doc. The one exception: `test/live/config.json` names Fairmint's public DevNet
  issuer party and DevNet endpoints, by owner decision (3 December 2026). Nothing from MainNet goes in it.
- **Dependencies.** Adding a runtime dependency is an owner decision. Dev dependencies are exact versions.

## Live checks

The unit and integration tests never reach the network. The live checks do: they run the SDK against a real Privy app
and a real Canton network, and they run in this repository's own CI. Testing a change live needs no pull request in an
app that uses the SDK.

| Check                                                                                                                | Command                                                                           | CI                                                                    |
| -------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Server wallets: raw sign, key-quorum intents, DENY export, delegated override, archive, webhooks                     | `npx vitest run test/live`                                                        | `live-privy` (`ci.yml`): every push to `main`, weekly, manual runs    |
| User wallets, by a test account's email OTP: browser signer, provider, token checks, approvals, access-token subject | `npm run live:privy-user`                                                         | `live-privy-user` (`ci.yml`): manual runs only (Privy's login limits) |
| An organization transaction approved 23.5 hours after it was proposed still executes on Canton DevNet                | `npm run live:devnet-record-time -- propose --state <file>`, then `approve` later | `live-devnet.yml`: twice daily, manual runs                           |
| A party topology generated for a RAW Ed25519 key: accepted, the key format stored, canton-protocol's reading         | `npm run live:devnet-raw-key`                                                     | `live-devnet.yml` (`raw-key`): weekly, manual runs                    |

Each command's header (`test/live/support.ts`, `scripts/live-privy-user-checks.mjs`,
`scripts/live-devnet-record-time.ts`, `scripts/live-devnet-raw-key.ts`) lists what it reads. The public, non-secret configuration is in code:
[`test/live/config.json`](test/live/config.json) (the Privy app id, the DevNet endpoints, user, synchronizer and CNTN
issuer party; `null` means not configured) and, for the playground's app id, `demo/privy.config.json`. Environment
variables of the same setting (`PRIVY_APP_ID`, `CANTON_LEDGER_API_URL` and the other `CANTON_*` names in the
`live-devnet-record-time.ts` header) override the file, so a local run can point at another dev app or network. Never
put a secret, a login email or an OTP in the file. Without its secrets `test/live` skips; a script exits 2 on a
missing secret or a required setting that is still `null`.

The DevNet validator in `test/live/config.json` answers only source IPs its operator allows: its proxy refuses anyone
else with a plain `403 Forbidden`, GitHub-hosted runners included. The DevNet scripts check that first, before they
create anything, and exit 4 ("blocked") when refused. To run the DevNet jobs, set the repository variable
`LIVE_DEVNET_RUNNER` (Settings, Variables) to the label of a runner whose egress IP is allowed; they run on
`ubuntu-latest` without it.

The secrets live in the `live-checks` GitHub environment (Settings, Environments), and it holds nothing else:
`PRIVY_APP_SECRET`, `PRIVY_AUTHORIZATION_KEY`, `PRIVY_TEST_EMAIL`, `PRIVY_TEST_OTP` and `CANTON_OAUTH_CLIENT_SECRET`
(optional: `PRIVY_WEBHOOK_SECRET`). They belong to the SDK's own Privy dev app and a DevNet validator user, never to a
production app or MainNet. No `pull_request` job uses the environment, and pull
requests from forks never get secrets. To test a branch live before it merges, push it to this repository and start
the workflow on it with "Run workflow" (Actions, CI or Live DevNet), or run the command locally against your own dev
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
