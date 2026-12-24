# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem.

Report it privately with GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/Fairmint/canton-privy-sdk/security/advisories/new)
(the repository's Security tab, then "Report a vulnerability").

Include what you found, the version, and steps or a test that reproduce it. Do not include real keys, tokens or
party data.

## What happens next

We look into every report. When we accept one, we fix it in the latest release and publish a GitHub security advisory.
Please give us a reasonable time to fix a problem before you disclose it.

## Supported version

The latest release. Earlier versions are not patched: to get a fix, upgrade
([versioning](docs/versioning.md#fixes-and-upgrades)). The Canton, Privy and Node versions it is tested with are in
[Supported versions](docs/supported-versions.md).

## Audits

No outside party has audited this package.

## Scope

In scope: this package's code, its wire protocol (`docs/wire-spec.md`), and how it handles Privy wallets, signatures and
authorization.

Out of scope: vulnerabilities in Privy, Canton, Splice or other dependencies (report those to their maintainers), and
problems that need an already compromised signing key or Privy app secret.
