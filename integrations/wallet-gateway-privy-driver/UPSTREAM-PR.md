# Upstream pull request: Privy signing driver for canton-network/wallet

Everything the pull request to [canton-network/wallet](https://github.com/canton-network/wallet) needs. Only the
owner opens it: it is public.

The pull request is on hold (owner, 10 December 2026): the SDK stays private and pre-1.0 for now, so there is no
public release for upstream to install. The steps below apply once that changes.

| Path                          | What it is                                                                                 |
| ----------------------------- | ------------------------------------------------------------------------------------------ |
| `core/signing-privy/`         | The driver package. Copy it to `core/signing-privy/` upstream as is (upstream's format).   |
| `wallet-gateway-wiring.patch` | The other upstream changes: the provider ID, Gateway config and registration, tests, docs. |
| everything else               | The local check (`npm run check:gateway-driver` in this repository). Not copied.           |

The patch is against upstream `main` at `c93edb32c8abbed0457790e9a565afb3ff0c90e2` (9 December 2026).

## Before opening it

1. **Publish `@fairmint/canton-privy-sdk` publicly.** It is `restricted` on npm today, so upstream's `pnpm install`
   (and anyone else's) cannot fetch it. The driver needs the first public release of the SDK (`^0.4.1` here; set it to the version actually published).
2. **Wait out upstream's release-age cooldown.** pnpm refuses a version younger than its `minimumReleaseAge` (one day
   by default; upstream sets none), so `pnpm install` fails until the SDK release is a day old. The patch adds no
   `minimumReleaseAgeExclude`: upstream should not bypass its supply-chain policy for us.
3. Decide the questions at the end of this page.

## Steps

From a fork of canton-network/wallet, with Node and pnpm as its `docs/CONTRIBUTING.md` says:

```bash
git switch -c feat/core-signing-privy origin/main
cp -r <this repository>/integrations/wallet-gateway-privy-driver/core/signing-privy core/signing-privy
git apply <this repository>/integrations/wallet-gateway-privy-driver/wallet-gateway-wiring.patch
pnpm install                 # adds the driver and its catalog entries to pnpm-lock.yaml
pnpm generate:tokenstandard  # once, on a fresh clone: the Gateway build needs the token standard codegen
pnpm exec playwright install chromium-headless-shell  # once: the Gateway's browser tests
```

If `main` moved and the patch does not apply, apply it with `git apply --3way` and fix the conflicts; the changes are
small and follow the `dsrv` provider's at every place.

Then run what CI's `test-static` and `test-unit` jobs run for the changed projects:

```bash
pnpm script:cleancoding
pnpm script:check-catalog
pnpm nx sync:check
pnpm nx conformance:check
pnpm oxfmt --check
pnpm docs:update-wg-config && pnpm oxfmt   # regenerates docs/wallet-gateway/configuration/schema.md; commit it
pnpm docs:sync check
pnpm nx run-many -t build,typecheck,lint,test -p @canton-network/core-signing-privy @canton-network/core-signing-lib @canton-network/core-wallet-services @canton-network/core-wallet-ui-components @canton-network/wallet-gateway-remote
pnpm nx test @canton-network/core-signing-privy -c coverage
pnpm knip                    # fails on main too (splice codegen); check it reports nothing about signing-privy
```

Commit with a sign-off (`git commit -s`; the repository's Husky hook adds it) and a conventional commit message.

## Draft pull request

**Title:** `feat(core-signing-privy): add a Privy signing driver`

**Body:**

```markdown
Adds `@canton-network/core-signing-privy`, a signing driver for Privy server wallets, and registers it in the
Wallet Gateway as the `privy` signing provider.

- Keys are Privy `canton` wallets owned by the Gateway's Privy authorization key, one set per Gateway user, keyed by
  the SHA-256 of the exact `sub` (from any identity provider; `alice` and `did:privy:alice` are two users).
- External parties. Before signing, the driver recomputes the hash from `tx` (under the configured `hashingSchemeVersion`, V3 by default) or from the topology
  transactions, binds a transaction to the key's party and a topology to the configured participant, and verifies
  the signature. It never signs a hash it cannot recompute. Privy enforces its own policies on every signature.
- `signMessage` is not supported; `privy` is not added to `SIGN_MESSAGE_CAPABLE_SIGNING_PROVIDERS`.
- It signs transactions under one hashing scheme, `hashingSchemeVersion` (V3 unless configured; set it to
  `hashingScheme.version`), so it signs no V2 transaction unless told to.
- Config: `signingProviders.privy` (`appId`, `participantId`, `privyPolicyIds`, `appSecretEnv`,
  `authorizationKeyEnv`, `hashingSchemeVersion`). Secrets stay in the environment. The driver checks the participant
  ID and the authorization key when built; a missing or refused value leaves the provider unregistered with a
  startup warning. Not available in legacy discovery mode.

The driver wraps `privySigningDriverMethods` from `@fairmint/canton-privy-sdk` (MIT), maintained by Fairmint.

Changes outside the package follow the `dsrv` provider: `SigningProvider.PRIVY`, the transaction service's provider
switch, the Gateway config schema and registration (with tests), the example config, the README and the
signing-provider and troubleshooting docs. The config schema doc is regenerated with `pnpm docs:update-wg-config`, not taken from the patch.

Limits:

- Signed transactions are kept in the Gateway process (1,000 per user, the 1,000 most recently active users), so
  after a restart, on another replica or after eviction the Gateway cannot read a signature made before.
- One driver serves one participant.
- Every key is owned by the one authorization key and Privy lists wallets by owner, so listing a user's keys reads
  every page of all users' keys and grows with their number. Signing by public key looks the key up by its address.
- No content policy: the driver signs every transaction it can check; the Gateway user's approval is the decision, so
  a compromised Gateway can sign anything with its users' keys.

Testing: unit tests with a fake Privy client (no network). Not yet run against a live Gateway with Privy.
```

## What was verified

In a clone of upstream at the commit above (9 December 2026), with this directory copied and the patch applied
(re-run after the review fixes, with pnpm's dependency check before scripts off because of the release-age cooldown):

- `pnpm nx run-many -t build,typecheck,lint,test` for `core-signing-privy`, `core-signing-lib`,
  `core-wallet-services`, `core-wallet-ui-components` and `wallet-gateway-remote`: pass (the Gateway's 738 tests
  included, with Playwright's headless shell installed).
- Coverage of `core-signing-privy` above upstream's thresholds.
- `script:cleancoding`, `script:check-catalog`, `nx sync:check`, `nx conformance:check`, `oxfmt --check`,
  `docs:update-wg-config`, `docs:sync check`: pass. `knip` fails on upstream `main` too, on generated splice code,
  and reports nothing for this change.
- The title passes `commitlint`.
- `git apply --check` of the patch on a clean checkout of that commit.

## What was not verified

- Upstream CI itself, and its e2e suites (none of them use the Privy provider).
- A running Wallet Gateway with the driver: creating a party, signing and executing a transaction against real Privy
  and a real participant.
- Upstream's install without Fairmint's npm token (the SDK is not public yet).
- `pnpm-lock.yaml`: regenerate it with `pnpm install`; the patch leaves it out.

## Questions for the owner

The pull request is on hold (owner, 10 December 2026): the SDK stays private and pre-1.0 for now, so there is no
public release for upstream to install.

- Answered: publishing the SDK publicly on npm. Not yet; the catalog's version range (`^0.4.1`) is set when it is.
- Open: the files carry upstream's Digital Asset copyright header (its lint requires it) under Apache-2.0; the SDK
  stays MIT.
- Answered: the content policy. Keep the default: the driver allows every transaction it can check, because the
  Gateway user approves each one. A compromised Gateway can sign anything with its users' keys; that risk is accepted.
- Resolved: the 1,000-key ceiling. The SDK now reads every page when it lists a user's keys and looks a key named by
  public key up by its address, so there is no key limit. Listing a user's keys still scans every user's wallets.
- Answered: signed transactions live in memory, so a restart or a second replica loses them. Accepted, with a single
  Gateway replica.
