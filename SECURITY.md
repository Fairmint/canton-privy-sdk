# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem.

Report it privately with GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/Fairmint/canton-privy-sdk/security/advisories/new)
(the repository's Security tab, then "Report a vulnerability").

Include what you found, the version, and steps or a test that reproduce it. Do not include real keys, tokens or
party data.

## What to expect

- We acknowledge your report within 3 business days.
- We give you an assessment (accepted, needs more information, or not a vulnerability) within 10 business days.
- We fix accepted reports as fast as the risk calls for, and publish a GitHub security advisory with the fix. We credit
  you unless you ask us not to.

Please give us a reasonable time to fix a problem before you disclose it.

## Supported versions

We fix security problems in the latest release only, with no backports. To get a fix, upgrade
([versioning](docs/versioning.md#fixes-and-upgrades)). The Canton, Privy and Node versions the package is tested with
are in [`docs/supported-versions.md`](docs/supported-versions.md).

## Scope

In scope: this package's code, its wire protocol (`docs/wire-spec.md`), and how it handles Privy wallets, signatures and
authorization.

Out of scope: vulnerabilities in Privy, Canton, Splice or other dependencies (report those to their maintainers), and
problems that need an already compromised signing key or Privy app secret.
