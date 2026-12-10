# Versioning and support

`@fairmint/canton-privy-sdk` follows [semantic versioning](https://semver.org/). From 1.0.0, a change that breaks a
working integration goes in a new major version, with a migration note.

## What the 1.0 API covers

These are frozen for 1.x. They may grow; nothing in them is renamed or removed within 1.x.

- **Entry points**: `.`, `./browser`, `./server`, `./privy-node`, `./react`, `./expo`, and every name each exports.
  The exact list is in [`api/`](../api/); `npm run smoke:package` fails when the packed package and `api/` disagree.
- **The wire protocol** `canton-privy-rpc` version 1 ([wire-spec.md](wire-spec.md)) and its
  [vectors](vectors/). A backend written against v1 keeps working with every 1.x browser.
- **Error codes, categories and outcomes** ([errors.md](errors.md)). Each list only grows; a new value goes at the end.
- **Wallet kinds** (`CantonPrivyWalletKind`: `user`, `server`, `delegated`). An organization's wallet is a `server`
  wallet whose owner is a key quorum.
- **Port and transport interfaces** an app implements: the ledger transport, the replay store, the rate limiter, the
  storage the browser session uses.
- **Derivations**: stable IDs, operation IDs, external IDs and default party hints. A change would move a user to a
  different Privy wallet or party, so it is never made within 1.x.

Not covered: anything under `src/internal`, names not exported from an entry, the exact text of error messages, and
the playground.

## What each version number means

| Change                                                                                                           | Version |
| ---------------------------------------------------------------------------------------------------------------- | ------- |
| A bug fix, or a stricter check that refuses something already documented as refused                              | Patch   |
| A new export, option, error code, wire field the server may ignore, or supported Canton, Splice or Privy version | Minor   |
| A removed or renamed export, a new required option, a changed default that alters what is signed or allowed      | Major   |
| A new wire protocol version a v1 backend cannot serve                                                            | Major   |
| Dropping a Canton, Splice, Privy or Node version that 1.x supports                                               | Major   |

There are no deprecated aliases. When a name changes in a major version, the old name is removed and the
[changelog](../CHANGELOG.md) says what to use instead.

## Privy changes

Privy ships often, and some changes break signing. The rule, from the grant:

> Breaking Privy signing changes are handled in a minor or patch on the 1.x line, or documented as a 2.0 with a
> migration note, not as a silent break.

In practice:

- The [Privy compatibility workflow](../.github/workflows/privy-compat.yml) runs the suite against the latest
  `@privy-io/node`, `@privy-io/react-auth` and `@privy-io/expo` every week and on every pull request.
- When a new Privy version passes, we widen the peer range in a minor release.
- When it breaks signing and the SDK can absorb it (a request shape, a response field), we fix it in a patch or minor
  on 1.x and widen the range.
- When it cannot be absorbed without changing the SDK's API, we release 2.0 with a migration note. 1.x keeps its
  peer range, so an app that does not upgrade Privy keeps working.

The supported ranges are in [supported-versions.md](supported-versions.md).

## Releases and npm tags

- A stable version is published with the npm tag `latest`. A prerelease (`1.1.0-rc.0`) is published with `next`.
- Every merge to `main` is published from CI: `package.json`'s version when it is new, else the next patch (or, after
  a release candidate, the next candidate: a candidate becomes stable only when a person sets the stable version).
- The package is private on npm (`publishConfig.access` is `restricted`) until the owner decides to make it public.
- The [changelog](../CHANGELOG.md) lists every user-visible change. Changes published in automatic patches stay under
  `Unreleased` until the release owner gives them a version heading.

## Support window

- Fairmint maintains the package for at least 12 months after the grant's adoption milestone (Milestone 3) is
  accepted. That covers security fixes, Canton and Splice compatibility, Privy API changes, and integrator questions.
- Fixes, security fixes included, land on the latest release only. See [SECURITY.md](../SECURITY.md).
- Getting a fix may mean upgrading, across a major version when the latest release is one. We do not backport to
  older minors or majors.

## Contact

- **Questions and bugs:** open an issue on [GitHub](https://github.com/Fairmint/canton-privy-sdk/issues).
- **Security problems:** report privately as [SECURITY.md](../SECURITY.md) describes. Do not open a public issue.
- **Maintainer:** Fairmint, Inc.
