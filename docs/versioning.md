# Versioning

`@fairmint/canton-privy-sdk` follows [semantic versioning](https://semver.org/). Use the latest release.

## Fixes and upgrades

Fixes, security fixes included, go into the latest release only. Earlier versions are not patched: to get a fix, upgrade.
The [changelog](../CHANGELOG.md) says what changed, and what to do about it, for every release.

The package signs transactions, so pin an exact version (`npm install --save-exact`) and read the changelog before you
move.

## What each version number means

| Change                                                                                       | Version |
| -------------------------------------------------------------------------------------------- | ------- |
| A fix, or a stricter check of something already documented as refused                        | Patch   |
| Something new: an export, an option, an error code, a wire field, a value of a type you read | Minor   |
| Something that breaks a working integration: a removed export, a new required option         | Major   |

When a name changes in a major version, the old one is gone, with no alias.

<a id="what-the-10-api-covers"></a>

## What the public API is

The names each [package entry](../README.md#package-entries) exports, as listed in [`api/`](../api/), and the wire
protocol in the [wire spec](wire-spec.md). Everything else can change in any release: `src/internal`, the text of error
messages, the examples and the playground.

- **Types grow.** A minor release may add a member to a type the SDK returns or passes to your code. Keep a default
  branch in a `switch`, and in a policy or a hook refuse what you do not know.
- **Types that mirror Privy** (`PrivyNode*`, `CantonPrivyServerWalletAdapter`) follow Privy's releases, in minor versions
  too.
- **A new Ledger API path** may appear in any release. If a gateway in front of your participant allows paths one by one,
  compare the [list](ledger-clients.md#ledger-api-paths) when you upgrade.

## Privy changes

The [Privy compatibility workflow](../.github/workflows/privy-compat.yml) runs the test suite against Privy's latest
packages. A Privy change that breaks signing is handled in a 1.x release when the SDK can absorb it, and otherwise in a
new major version with a migration note. What works today: [Supported versions](supported-versions.md#privy).

## npm tags

`latest` is the current release, and `next` a prerelease when there is one. Every merge to `main` is published.
