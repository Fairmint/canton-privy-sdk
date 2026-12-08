# Differences from the grant

The SDK is funded by a Canton Development Fund grant. This page records where 1.0 differs from the proposal as filed,
and why. The filed text is `Fairmint/canton-dev-fund` at commit `945966f`; line numbers below are that file's.

Each item says what the proposal says, what 1.0 does, and why. Item (d) was a gap that 1.0 closes in code. Item (f) is half closed: 1.0 depends on no Ledger API client, but ledger calls still go through the package.

## (a) Wallet chain: Privy `canton` wallets, not Solana or Stellar

**Filed (lines 61-64, the custody-mode table):** browser-approved signing uses a "Privy embedded / linked wallet
(Solana Ed25519 in v1)"; policy-managed signing uses a "Privy managed signer (Solana or Stellar Ed25519)".

**1.0:** both modes use Privy's `canton` wallets only (chain type `canton`). The SDK refuses a wallet of any other
chain type or wallet client, and requires the wallet's address to equal its key's Canton fingerprint.

**Why:** Privy added Canton as a wallet chain after the proposal was written. A `canton` wallet's key is Ed25519 and
its address is the Canton fingerprint, so there is no key-format conversion. A key that signs for a Canton party never
also signs for a Solana or Stellar account.

## (b) Consent: the app's dialog and `signRawHash`, not Privy's `signMessage` prompt

**Filed (lines 79-80):** "Browser path: user-approved Privy `signMessage` with an operation-specific prompt."

**1.0:** the browser signs with Privy's `signRawHash` (`useSignRawHash` from the `extended-chains` entry). That call
shows no Privy UI. The consent is the app's own approval dialog (`confirm`), which runs after the backend prepared the
operation and shows it in full. Privy is asked to sign only once the dialog resolved `true`. The SDK writes the dialog's
text (`describeCantonPrivySigningIntent`, [token-standard.md](token-standard.md#describing-app-choices)); the app renders it
(`useConfirmQueue`); [signing-boundary.md](signing-boundary.md#what-the-user-sees) shows a Canton Coin transfer's prompt.
Privy may still show its own MFA step where the app enabled MFA.

**Why:** `signRawHash` is the Privy call for `canton` wallets, and it takes no UI options. The operation-specific prompt
the proposal promised exists; it is rendered by the app instead of by Privy.

## (c) The browser proposes the transaction; the backend decides

**Filed (line 80):** "The browser sends public keys and signatures only; a small fetch transport posts those to the
application backend."

**1.0:** the browser's CIP-0103 provider proposes what to prepare: the commands, disclosed contracts, synchronizer and
package preference (`prepareExecuteAndWait`). The backend's command policy decides whether to prepare it, and the
backend recomputes the prepared-transaction hash itself before anything is signed. The browser still never sets
`actAs` or `readAs`: the backend sets `actAs` to the caller's own party and `readAs` to `[]`.

**Why:** a CIP-0103 provider has to accept the dApp's commands, or it is not a CIP-0103 provider. Moving the decision
to a deny-by-default policy keeps the proposal's guarantee: a hostile browser cannot get anything prepared that the
policy does not allow. See [signing-boundary.md](signing-boundary.md).

## (d) Disclosed contracts: checked by the policy (fixed in 1.0)

**Filed (line 106):** a hostile browser cannot "set `actAs`, `readAs`, or disclosed contracts (the backend owns those)".

**1.0:** the browser may propose disclosed contracts (item c), and the command policy checks them. Each rule declares
the templates it expects disclosed (`CantonRule.disclosed`, `#pkg:Module:Entity` references; the default token
actions expect their registry's choice-context templates); any other disclosed contract is refused with
`DISCLOSED_CONTRACT_REFUSED` before the ledger is called (`data.submitted: false`). A policy may also replace the list
with the contracts it fetched itself (`replaceDisclosedContracts`, or `tokenStandardPolicy({ disclosedContracts })`).
See [token-standard.md](token-standard.md#the-disclosedcontracts-hook). A disclosed contract grants no authority: its contract ID authenticates its contents on the synchronizer.

This gap was closed in code before 1.0 (the "Protocol and semantics" work in the [changelog](../CHANGELOG.md)).

## (e) Runtime dependencies: Canton's own hashing and proto libraries

**Filed (lines 86-88):** "The signing package depends only on a hashing library and a schema validator. It does not
ship a Canton client and does not depend on one."

**1.0:** runtime dependencies are `@fairmint/canton-protocol` (Canton's formats, hashes and cryptography), `zod` (the
schema validator) and `@noble/hashes` (synchronous SHA-256). canton-protocol brings Digital Asset's
`@canton-network/core-tx-hashing` and `@canton-network/core-ledger-proto`, and decodes the transactions the SDK reads
back (its `decodePreparedTransaction`), so the SDK imports no `@canton-network` package itself. The SDK still depends
on no Canton client.

The prepared-transaction stack (core-tx-hashing and core-ledger-proto) loads on the **server** entry, to recompute
every hash, on the **browser** entry, for the organization member's ticket check (the member reads back the
transaction they approve), and on the **`/privy-node`** entry, whose signers and signing driver recompute the hash of
every prepared transaction before Privy signs it. The root, `/react` and `/expo` entries do not load it.

Size of each entry with every runtime dependency bundled and minified, peers excluded (`npm run docs:sizes`: rolldown 1.3.4, gzip level 9,
canton-protocol 0.8.0, measured with the CIP-56 V2 rules, `allocationPack` and their descriptions):

| Entry         | Gzip     | Of which the prepared-transaction stack |
| ------------- | -------- | --------------------------------------- |
| `.` (root)    | 42.4 kB  | none                                    |
| `/browser`    | 132.3 kB | about 46 kB                             |
| `/server`     | 178.7 kB | about 53 kB                             |
| `/privy-node` | 125.4 kB | about 52 kB                             |
| `/react`      | 76.0 kB  | none                                    |
| `/expo`       | 76.3 kB  | none                                    |

`zod` accounts for about 20 to 25 kB of every entry, and canton-protocol 0.8's Ed25519 verify without WebCrypto
(`@noble/curves`) for about 11 kB of every entry but the root, which verifies nothing. The "of which" column is the
entry's size minus its size with core-tx-hashing, core-ledger-proto and canton-protocol's `/transaction` left out.

**Why:** the backend must recompute the hash rather than trust the participant's (filed lines 109-113). Digital
Asset's hashing library is the one `@canton-network/wallet-sdk` ships, so the SDK uses it through canton-protocol
instead of writing its own. It needs the prepared-transaction protobuf messages to read the transaction.

## (f) Ledger calls: through a transport the app supplies

**Filed (lines 96-97):** "Ledger, validator, and scan calls never enter this package, so either SDK can be swapped for
another Ledger API client."

**1.0:** the `/node-sdk` entry is gone, and the SDK depends on no Ledger API client. The server takes a `ledgerApi`
transport from the app: DA's `LedgerProvider` from `@canton-network/wallet-sdk`, node-sdk's client (through a small adapter), or the built-in
`createLedgerApiFetch`, a thin wrapper over `fetch`. The server issues Ledger API requests (prepare, execute, party
reads and allocation) through that transport. It makes no validator or scan calls. Switching clients changes one line.
See [ledger-clients.md](ledger-clients.md).

So the filed promise holds only in part. Any Ledger API client can be swapped in (the "Ledger-neutral core" work in the
[changelog](../CHANGELOG.md)), but ledger calls do enter the package: it issues them through the transport. This
remains a difference from the filed text.

## (g) The SDK ships an in-process CIP-0103 provider

**Filed (line 134):** "This SDK is not a CIP-0103 wallet and adds no discovery protocol."

**1.0:** every wallet kind returns a CIP-0103 provider (`Cip103Provider`) that runs in the app's own page or server.
`createCantonPrivyProviderAdapter` plugs a user session (`createCantonPrivySession`, or any `CantonPrivySessionLike`) into `@canton-network/dapp-sdk` through dapp-sdk's own adapter
interface. There is still no discovery protocol, no Wallet Gateway and no WalletConnect: the provider serves only the
app that built it.

**Why:** Canton apps already speak CIP-0103 to wallets. Giving them the same interface for a Privy key means the same
app code works with this SDK and with any CIP-0103 wallet. [cip-0103.md](cip-0103.md) says when to use which.

## (h) Expiry and release order

**Expiry.** An earlier delivery plan used a 15-minute expiry. 1.0 uses:

- 5 minutes by default for a prepared operation, at most 24 hours: inside the 24-hour submission window CIP-0107
  gives end-user CC transactions (filed lines 229-230).
- At most 24 hours for an organization transaction, Canton's preparation tolerance.
- At most 72 hours for an organization's party or signers proposal. These are Privy intents, and Privy refused a
  7-day expiry on DevNet while it honoured 72 hours.

**Release order.** 1.0.0 is published as `latest` only after Fairmint's own investor app integrates the SDK on DevNet.
That is the first production-shaped consumer, and it gates the freeze.

## Unchanged

Everything else in Milestone 1 stands as filed: the public MIT repository and 1.0 freeze of `/`, `/browser` and
`/server`; the DevNet flow (the reference backend's five steps;
[`examples/devnet-reference`](../examples/devnet-reference) records a run's update IDs with `npm run evidence`; the
runs and their update IDs are kept outside this repository, which never connects to a real network); the
reference backend wired two ways; the wire spec with vectors ([wire-spec.md](wire-spec.md)); the Privy setup guide; the
integration guide; the signing-boundary and prompt documents; the non-CC example; and the four negative tests
([wire-spec.md](wire-spec.md#grant-negative-tests)).
