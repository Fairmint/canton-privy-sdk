# Versioning and support

What counts as a breaking change, how Privy updates are handled, how releases are tagged, and what support to expect.
`@fairmint/canton-privy-sdk` follows [semantic versioning](https://semver.org/): from 1.0.0, a change that breaks a
working integration goes in a new major version, with a migration note. Today's versions are [before 1.0](#before-10).

## Before 1.0

A 0.x release can break a working integration. Install an exact version, and read the
[changelog](../CHANGELOG.md) from your version to the new one before you upgrade:

```bash
npm install --save-exact @fairmint/canton-privy-sdk
```

- **A change you must act on raises the minor version** (0.4.x to 0.5.0): anything the table below calls Major, and
  anything an operator must do during a rollout. Its changelog entry says what to do, after "Upgrading".
- **Other changes are patches**, new exports and options included.
- **Releases up to 0.4.14 did not follow this rule.** Some 0.4.x patches changed defaults or added required options, and
  a `^0.4.0` range accepts them all. Read each 0.4.x section of the changelog.

## What the 1.0 API covers

These are frozen for 1.x. They may grow; nothing in them is renamed or removed within 1.x.

- **Entry points**: `.`, `./browser`, `./server`, `./privy-node`, `./react`, `./expo`, and every name each exports.
  The names, with the signature, members and options of each, are in [`api/`](../api/). `npm run api:check` fails in CI
  when the build and `api/` disagree, so every change to them shows in a pull request.
- **The wire protocol** `canton-privy-rpc` version 1 ([wire-spec.md](wire-spec.md)) and its
  [vectors](vectors/). A backend written against v1 keeps working with every 1.x browser. A 1.x page, or an installed
  app, keeps working with a newer 1.x server while the server's options stay the same. When you turn on an option that
  changes what the browser is asked to sign, deploy the pages first
  ([how version 1 grows](wire-spec.md#how-version-1-grows)).
- **Error codes, categories, outcomes and phases** ([errors.md](errors.md)). Each list only grows; a new value goes at the end.
- **Wallet kinds** (`CantonPrivyWalletKind`: `user`, `server`, `delegated`). An organization's wallet is a `server`
  wallet whose owner is a key quorum.
- **Unions the SDK returns or passes to your hooks** (intent, ticket, status, action and event kinds). A minor release
  may add a member, and a `switch` that names every member may then stop compiling. Keep a default branch. In a hook or
  a policy, refuse what you do not know.
- **Port and transport interfaces** an app implements: the ledger transport, the replay store, the rate limiter, the
  storage the browser session uses.
- **Derivations**: stable IDs, operation IDs, external IDs and default party hints. A change would move a user to a
  different Privy wallet or party, so it is never made within 1.x.

Not covered: anything under `src/internal`, names not exported from an entry, the exact text of error messages, and
the playground.

## What each version number means

From 1.0.0. Until then, see [Before 1.0](#before-10).

| Change                                                                                                                                                                | Version |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| A bug fix, or a stricter check that refuses something already documented as refused                                                                                   | Patch   |
| A new export, option, error code, wire field or value added [as the wire spec allows](wire-spec.md#how-version-1-grows), or supported Canton, Splice or Privy version | Minor   |
| A removed or renamed export, a new required option, a changed default that alters what is signed or allowed                                                           | Major   |
| A new member of a union the SDK returns or passes to a hook, or a new field on an object it returns                                                                   | Minor   |
| A new optional member of an interface the app implements                                                                                                              | Minor   |
| A new required member of an interface the app implements                                                                                                              | Major   |
| A new wire protocol version a v1 backend cannot serve                                                                                                                 | Major   |
| Dropping a Canton, Splice, Privy or Node version that 1.x supports                                                                                                    | Major   |

There are no deprecated aliases. When a name changes in a major version, the old name is removed and the
[changelog](../CHANGELOG.md) says what to use instead.

## Privy changes

A Privy change that breaks signing is never a silent break. The
[Privy compatibility workflow](../.github/workflows/privy-compat.yml) runs the suite against the latest
`@privy-io/node`, `@privy-io/react-auth` and `@privy-io/expo` every week and on every pull request. Then:

| Result on a new Privy version                                           | What we do                                                                                                            |
| ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Passes, and the version is outside the peer range                       | The weekly run fails until we widen the peer range in a new release.                                                  |
| Breaks signing, and the SDK can absorb it (a request or response shape) | Fix in a patch or minor on 1.x, and widen the range.                                                                  |
| Cannot be absorbed without changing the SDK's API                       | Release 2.0 with a migration note. 1.x keeps its peer range, so an app that stays on its Privy version keeps working. |

The supported ranges are in [supported-versions.md](supported-versions.md#privy).

## Releases and npm tags

- A stable version is published with the npm tag `latest`. A prerelease (`1.1.0-rc.0`) is published with `next`.
- Every merge to `main` is published from CI: `package.json`'s version when it is new, else the next patch (after a
  release candidate, the next candidate). A candidate becomes stable only when a person sets the stable version.
- A pull request that needs a new minor or major version sets it in `package.json`. The automatic patch cannot tell that
  a change is breaking.
- The [changelog](../CHANGELOG.md) lists every user-visible change, and ships in the package. A change stays under
  `Unreleased` until the release owner moves it under the version that published it, with the date of that version's git
  tag.

## Fixes and upgrades

- Fixes, security fixes included, go into the latest release only. There are no backports: to get a fix, upgrade (across
  a major version when the latest release is one). See [SECURITY.md](../SECURITY.md).
- Fairmint will maintain the latest release for at least 12 months after 1.0: security fixes, Canton and Splice
  compatibility, Privy API changes, and integrator questions.

## Contact

- **Questions and bugs:** open an issue on [GitHub](https://github.com/Fairmint/canton-privy-sdk/issues).
- **Security problems:** report privately as [SECURITY.md](../SECURITY.md) describes. Do not open a public issue.
- **Maintainer:** Fairmint, Inc.
