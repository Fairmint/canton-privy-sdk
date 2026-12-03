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

Run the checks that match your change. CI runs all of them.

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
  amounts in a test, a fixture or a doc.
- **Dependencies.** Adding a runtime dependency is an owner decision. Dev dependencies are exact versions.

## Changelog

Add a line for every user-visible change under `## Unreleased` in [`CHANGELOG.md`](CHANGELOG.md), under the heading for
the area you changed. Say what changed and what a user must do. Do not add a version heading: the release owner does.

## Pull requests

- Keep a change focused, and explain why in the description.
- Open the pull request as a draft until the checks above pass locally.
- A reviewer may ask you to split a change that mixes an API change with an unrelated fix.
