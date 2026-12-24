# Supported versions

The Canton, Splice, Privy and runtime versions the latest release works with. Read it before you pick versions or
size a bundle. It describes today's release and can change with any later one. "Tested" means the test suite runs against that exact version; a range wider than the tested versions
is stated as such.

The [Privy compatibility workflow](../.github/workflows/privy-compat.yml) runs the whole suite against the latest
`@privy-io/node`, `@privy-io/react-auth`, `@privy-io/expo` and `@canton-network/core-tx-hashing` weekly and on
every pull request. What happens when a Privy
release breaks signing: [Versioning](versioning.md#privy-changes).

## Canton

| Item                  | Supported                                    | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------------------- | -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Participant (Canton)  | 3.5 and later (protocol version 35 or later) | The default hashing scheme, V3, needs protocol version 35. Canton MainNet runs a later one (see [Protocol version](#protocol-version)). The backend reads an external party's topology as one `PartyToParticipant` transaction, as Canton 3.4 and later generate it; Canton 3.3 and earlier generate three, and the backend refuses that shape before anything is signed.                                                                     |
| Ledger API            | JSON Ledger API v2                           | Interactive submission (`/v2/interactive-submission/prepare` and `/executeAndWait`, with `/v2/commands/completions` after a duplicate), external parties (`/v2/parties/external/generate-topology` and `/allocate`), party reads (`/v2/parties`), the reads the provider relays (`/v2/state/*`, `/v2/updates`), and the offer an organization answers (`/v2/events/events-by-contract-id`). [Every path](ledger-clients.md#ledger-api-paths). |
| Captured vectors      | Canton 3.5.10, 3.6.4 and 3.7.2               | Prepared transactions from a 3.5.10 participant (protocol version 35) under V2 and V3, and from a 3.6.4 participant (protocol version 36) under V4 (the external-call ones with dev-version support). Party topology from a 3.7.2 participant (protocol version 37 synchronizer), both proto versions.                                                                                                                                        |
| Topology proto        | v30 and v31                                  | v31 is the default on protocol version 37; v30 comes from protocol version 36. Decoded strictly by `@fairmint/canton-protocol/topology`; anything else is refused.                                                                                                                                                                                                                                                                            |
| Hashing scheme        | `HASHING_SCHEME_VERSION_V2`, `_V3`, `_V4`    | V3 is the server default. V3 and V4 sign `maxRecordTime`, so the synchronizer refuses the transaction after its expiry. V2 is opt-in, for a synchronizer older than protocol version 35: under V2 the ledger does not bound the operation. V4: see [V4 and external calls](#v4-and-external-calls).                                                                                                                                           |
| Preparation tolerance | Canton's default, 24 hours                   | A prepared operation lives at most 24 hours (`MAX_PREPARED_TTL_MS`), inside CIP-0107's window for end-user CC transactions. See [wire-spec.md](wire-spec.md#times-expiry-clock-skew-and-deduplication).                                                                                                                                                                                                                                       |
| Command deduplication | Participant maximum above `ttl` + 5 minutes  | Canton's default maximum is 7 days. Each execute asks for `ttl` or the operation's lifetime, whichever is longer, plus 5 minutes.                                                                                                                                                                                                                                                                                                             |

### Protocol version

- **MainNet's** Global Synchronizer runs protocol version 36 (its physical
  synchronizer id ends in `::36-7`) and moves to 37 at a scheduled upgrade. DevNet runs 37.
- **V3 is the default.** It needs protocol version 35 or later, so every current Canton Network synchronizer supports
  it. The operation's expiry is signed as `maxRecordTime`, and the ledger enforces it.
- **V2 stays accepted** for an older synchronizer (Canton 3.4, protocol version 34): pass
  `hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2"`. Canton 3.4 is not a tested target.
- **`@canton-network/wallet-sdk` gets V2.** Its prepare names no scheme, so a participant answers under V2, Canton's default. A
  standalone signer's `submit` therefore expects V2 unless its `hashingSchemeVersion` names another.

### V4 and external calls

- **V4 needs protocol version 36 or later.** Digital Asset's V4 vector without external calls comes from a Canton 3.6.4
  participant on protocol version 36.
- **External calls need a dev-protocol synchronizer for now.** `@canton-network/core-ledger-proto` 1.20.0 calls V4 a
  "development-protocol-only hashing scheme", and Digital Asset's external-call vectors were captured with dev-version support.
  Production networks do not offer external calls yet; the package supports them ahead of that.
- **The approval shows every external call.** Under V4 the backend reads each one from the transaction it hashed, and
  the approval shows it in full before anything is signed. The server's `externalCalls` option refuses all of them, or
  allows only listed extensions ([wire-spec.md](wire-spec.md#external-calls)).
- **V4 is opt-in everywhere.** The server prepares under V3 unless `hashingSchemeVersion` names another scheme. The
  Wallet Gateway driver tries V3, then V2, when the gateway names no scheme, and signs under V4 only when
  `extraParams.hashingSchemeVersion` names it.

## Splice

| Item                       | Supported                                          | Notes                                                                                                                                                                                                                                                                                                                        |
| -------------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Splice                     | 0.10.x                                             | Tested on 0.10.3: the opt-in LocalNet jobs of CI start it with `@fairmint/canton-dev-tools` 0.2.1. CI runs no other Splice version.                                                                                                                                                                                          |
| Token standard (CIP-56)    | V1 and V2                                          | Transfers and transfer-instruction accept, reject and withdraw, V1 and V2, in the default policy. Allocations (V1 and V2 allocate and withdraw, V1 execute) with the opt-in `allocationPack`. Organizations take V1 and V2 too, and allocations only when the app declares them. See [token-standard.md](token-standard.md). |
| Transfer age               | Splice 0.10.x                                      | Splice 0.10.x refuses a transfer or allocation whose `requestedAt` is more than 24 hours old, so the backend ends its expiry 5 minutes before that point.                                                                                                                                                                    |
| DA Utility Registry (CNTN) | Mint offers, burn requests, transfer pre-approvals | The registry actions the default policy allows. The app fetches the registry's choice context.                                                                                                                                                                                                                               |
| Amulet                     | `lock.release`                                     | The owner releasing its own expired lock. The DevNet tap is not allowed and has no pack; an app adds its own rule ([devnet-funding.md](devnet-funding.md)).                                                                                                                                                                  |

## Privy

All Privy packages are optional peer dependencies. Install only the ones your entries use.

| Package                | Peer range         | Tested                             | Used by           | Notes                                                                                                                                                                                                                                                                                                                                                          |
| ---------------------- | ------------------ | ---------------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@privy-io/node`       | `>=0.42.0 <0.44.0` | 0.42.0, 0.43.0                     | `/privy-node`     | The range starts at 0.42.0, the version the live checks last ran on; CI runs 0.43.0. The code needs 0.41.0, which added the `canton` chain type (it typechecks and passes the unit tests on 0.41.0; 0.40.0 does not typecheck). 0.42's `intents.reject` posts no body and Privy answers 415, so the adapter sends `{}`; the compatibility job keeps that test. |
| `@privy-io/react-auth` | `>=3.51.4 <4`      | 3.54.0, 3.53.0, 3.52.1, and 3.51.4 | `/react`          | 3.51.4 is the first version whose `signRawHash` runs Privy's MFA step, so the first that can report the user cancelling it.                                                                                                                                                                                                                                    |
| `@privy-io/expo`       | `>=0.80.0 <0.82.0` | 0.81.3, 0.81.1, 0.80.0             | `/expo`           | Same extended-chains hooks as react-auth: `useCreateWallet`, `useSignRawHash`.                                                                                                                                                                                                                                                                                 |
| `react`                | `>=18.0.0 <20`     | 19.3.1, and 18.3.1                 | `/react`, `/expo` | The hooks need `useSyncExternalStore` (React 18). The compatibility workflow's `react-18` job typechecks and runs the React, Expo and browser session tests on React 18. `/expo` needs React 19 in practice: current `react-native` requires it.                                                                                                               |

Wallets must be Privy `canton` embedded wallets; the SDK refuses any other chain type or wallet client. It does not use
the legacy `@privy-io/server-auth` package. Privy's limits (intent expiry at most 72 hours, policy rule name at most 50
characters) are in [wire-spec.md](wire-spec.md#verified-against-privy) and [privy-setup.md](privy-setup.md).

**When npm refuses the install (`ERESOLVE`):**

- **`@privy-io/node` and `@privy-io/react-auth` in one `package.json`, with npm 11.** They ask for different versions of
  `@solana/kit`. Add the `overrides` entry from the [README](../README.md#1-install). Two separate packages, a server and a
  page, do not need it.
- **A Privy release newer than the peer range.** Install the newest version inside the range until it is widened.
- Do not use `--legacy-peer-deps`: it also hides real conflicts.

## Canton's official SDKs

The ones an app uses to connect a wallet, reach the ledger or build commands:

| Package                                                             | Tested                                                                                    | What it is for                             | How it is checked                                                                                                   |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| `@canton-network/dapp-sdk`                                          | 1.14.0                                                                                    | Connects a page to a wallet                | A test in CI, and [`dapp-sdk-browser`](../examples/dapp-sdk-browser/README.md), run by hand with a real Privy login |
| `@canton-network/dapp-sdk-react`                                    | 1.13.1 (React 19)                                                                         | The same, as React hooks                   | A test in CI, and [`dapp-sdk-react`](../examples/dapp-sdk-react/README.md), run by hand with a real Privy login     |
| `@canton-network/wallet-sdk`                                        | 1.9.0                                                                                     | The server's ledger client, and tokens     | [`devnet-reference`](../examples/devnet-reference/README.md) on LocalNet, on request in CI                          |
| Wallet Gateway (`@canton-network/wallet-gateway-remote`)            | Upstream commit [`6eb1dc11`](../integrations/wallet-gateway-privy-driver/UPSTREAM_COMMIT) | Runs wallets for other apps                | [`wallet-gateway-privy`](../examples/wallet-gateway-privy/README.md), a driver that keeps its keys in Privy         |
| TypeScript and Java bindings (`dpm codegen-js`, `dpm codegen-java`) | Daml SDK 3.4.11                                                                           | Typed commands for your own Daml contracts | [`daml/bindings`](../examples/daml/bindings/README.md): compared in CI, and signed and executed on LocalNet         |

`@daml/ledger` and `@daml/react` are clients of Canton 2's JSON API, so they do not work with a Canton 3 participant.

## Ledger clients

The server reaches the participant through a transport the app supplies. See [ledger-clients.md](ledger-clients.md).

| Client                                          | Version                                                                                                             |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `@canton-network/wallet-sdk` (`LedgerProvider`) | 1.9.0                                                                                                               |
| Built-in `createLedgerApiFetch`                 | Any runtime with `fetch`                                                                                            |
| `@fairmint/canton-node-sdk`                     | 0.0.329, through a small adapter over its `LedgerJsonApiClient` (`examples/devnet-reference/node-sdk-transport.ts`) |

## Runtime

| Item          | Supported                   | Notes                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Node          | 22.12 and later             | `engines.node` is `>=22.12.0`. CI runs Node 22.14; the publish job runs Node 24.                                                                                                                                                                                                                                                                                                      |
| Module format | ESM only                    | One build, no CommonJS one. CommonJS code can `require()` every entry on Node 22.12 or later, through Node's own support for requiring ES modules (22.12 prints an `ExperimentalWarning`). A tool that replaces Node's module loader may still need its ESM configuration.                                                                                                            |
| Browsers      | WebCrypto SHA-256           | The browser entry recomputes hashes with `crypto.subtle.digest`. It verifies Ed25519 signatures with WebCrypto where the browser has Ed25519, and with `@noble/curves` (inside canton-protocol) where it has not.                                                                                                                                                                     |
| React Native  | Through `/expo`             | Call `installCantonPrivyExpoCrypto()` once at startup. It fills a missing `crypto.subtle.digest` (SHA-256 only), which prepared-transaction hashing needs, and never replaces an existing implementation. Ed25519 verification needs no polyfill: canton-protocol falls back to `@noble/curves`. Also install `TextEncoder`/`TextDecoder` and `react-native-get-random-values` first. |
| TypeScript    | Built with TypeScript 7.1.2 | `npm run check:attw` checks the packed declarations under the ESM-only profile. Older compilers are not tested.                                                                                                                                                                                                                                                                       |

## Runtime dependencies

| Package                     | Version | Why                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@fairmint/canton-protocol` | 0.8.2   | Canton's formats, hashes and cryptography, the Daml-LF value checks (contract IDs, command IDs, amounts), the token-standard reader and CNTN builders (`./token-standard`) and the prepared-transaction decoder the SDK reads transactions back with. Brings `@noble/curves` (Ed25519 verification where WebCrypto has none) and DA's `@canton-network/core-tx-hashing` and `@canton-network/core-ledger-proto`. |
| `@noble/hashes`             | 2.4.0   | Synchronous SHA-256 for stable IDs.                                                                                                                                                                                                                                                                                                                                                                              |
| `zod`                       | 4.6.7   | Wire schema validation.                                                                                                                                                                                                                                                                                                                                                                                          |

The SDK depends on no Ledger API client. canton-protocol brings Digital Asset's hashing and proto libraries, so the SDK
imports no `@canton-network` package itself.

### Bundle size

Size of each entry with every runtime dependency bundled and minified, peers excluded (`npm run docs:sizes`: rolldown
1.5.1, gzip level 9, canton-protocol 0.8.2, measured with the CIP-56 V2 rules, `allocationPack` and their
descriptions):

| Entry         | Gzip     | Of which the prepared-transaction stack |
| ------------- | -------- | --------------------------------------- |
| `.` (root)    | 42.5 kB  | none                                    |
| `/browser`    | 137.9 kB | about 46 kB                             |
| `/server`     | 186.3 kB | about 53 kB                             |
| `/privy-node` | 127.5 kB | about 52 kB                             |
| `/react`      | 78.9 kB  | none                                    |
| `/expo`       | 79.2 kB  | none                                    |

The prepared-transaction stack (core-tx-hashing and core-ledger-proto) loads on three entries:

- `/server`, to recompute every hash.
- `/browser`, for the organization member's ticket check (the member reads back the transaction they approve).
- `/privy-node`, whose signers and signing driver recompute the hash of every prepared transaction before Privy signs it.

The root, `/react` and `/expo` entries do not load it.

`zod` is about 20 to 25 kB of every entry. canton-protocol 0.8's Ed25519 verify without WebCrypto (`@noble/curves`) is
about 11 kB of every entry but the root, which verifies nothing. The "of which" column is the entry's size minus its size
without core-tx-hashing, core-ledger-proto and canton-protocol's `/transaction`.
