# Changelog

Newest first. Since 1.0.0 the package follows [semantic versioning](docs/versioning.md). Before it, any release could
break an integration: read every section between your version and the one you upgrade to. `Internal` entries are about
developing the SDK; an integrator can skip them.

## Unreleased

### Added

- **Canton's React hooks work with the Privy wallet.** `useCantonPrivy` returns `session`. Give it to
  `createCantonPrivyProviderAdapter`, and `@canton-network/dapp-sdk-react`
  [connects and submits with it](docs/cip-0103.md#with-dapp-sdk-react).
  [`examples/dapp-sdk-react`](examples/dapp-sdk-react/README.md) is a whole page.
- **An example of typed commands.** [`examples/daml/bindings`](examples/daml/bindings/README.md) builds them with Canton's
  official TypeScript and Java code generators. [Supported versions](docs/supported-versions.md#cantons-official-sdks)
  lists every official Canton SDK the package is checked with.

### Changed

- **The support statement is simpler.** Fixes go into the latest release only, as before. [Versioning](docs/versioning.md)
  and [SECURITY.md](SECURITY.md) no longer state maintenance dates, response times or lists of what a major version is
  reserved for.
- **`signer.submit` tells a rejection from an unknown outcome.** When the ledger rejects the transaction, for example
  because another one spent the same holding, `createPrivyCantonSigner(...).submit` throws `LEDGER_REJECTED` with outcome
  `rejected`. It used to throw `LEDGER_OUTCOME_UNKNOWN` for every failure of the execute step. A failure that does not
  prove a rejection is still `unknown`.
- **`onError` says why a command was refused.** For "Command not allowed.", the event's cause now names the reason: no
  rule for the template or choice, a package ID where the rule has a package name, or a rule that said no. The caller
  still gets only the refusal, and no command argument is logged.
- **The examples lead with Canton's official SDKs.** `react-user-wallet`, `dapp-sdk-browser` and `devnet-reference`
  submit through `@canton-network/dapp-sdk`, and `wallet-sdk-server-wallet` accepts waiting transfers before it pays.
- `AGENTS.md`, the guide for coding agents, is in the npm package.
- **The Wallet Gateway driver keeps signatures in the Gateway's signing store.** They used to be in memory, and a restart
  lost them. The driver is now proposed to Canton's Wallet Gateway in
  [pull request 3272](https://github.com/canton-network/wallet/pull/3272). If you built a Gateway with the driver, its
  config must name a `signingStore`, and the driver's `hashingSchemeVersion` setting is gone
  ([Wallet Gateway](docs/wallet-gateway.md)).

## 1.0.1 - 2026-12-24

### Internal

- Built on `@fairmint/canton-protocol` 0.8.2 and TypeScript 7.1.2, and tested with `@privy-io/node` 0.43.0,
  `@privy-io/react-auth` 3.54.0 and `@privy-io/expo` 0.81.3. The peer ranges are the same.

## 1.0.0 - 2026-12-24

The first stable release. From here on, [semantic versioning](docs/versioning.md) applies: only a major version may break
an integration. One method changed since 0.6.2. If you come from an earlier version, read each section between yours and
this one.

### Upgrading from 0.6.x

- **You call `connectCantonPrivy().listParties()`:** it returns `{ parties, complete, suggestedHint }`, as
  `listCantonPrivyParties` does, no longer an array. Read `parties`, and pass it to `cantonPrivyPartyChoices` if you used
  the row fields (`listed`, `current`, `stored`, `blocker`). With `complete: false` the participant's list was cut short,
  which the array could not say: do not take an empty list for "no party yet".

### Changed

- [Versioning](docs/versioning.md#what-the-10-api-covers) says what 1.x does not freeze: the members of
  `CantonPrivyServerWalletAdapter` and of the `PrivyNode*` interfaces, which you pass on and do not implement, and types
  that come from `@privy-io/node`. It also says that a minor release may read a new Ledger API path, or name a webhook
  event that is `other` today.
- The wire spec says how [organization tickets and a token's `state`](docs/wire-spec.md#how-version-1-grows) grow, and
  lists the fields of `state`.

### Fixed

- The two published transaction tickets in `test/vectors/tickets` had an old field name, and the SDK refused them. They are
  regenerated, and tested with `verifyCantonPrivyOrganizationTicket`.
- The Wallet Gateway driver's wiring patch accepts this SDK's 1.x versions too.

### Internal

- A change of `api/` can no longer be published as a patch: CI asks for a minor or major version
  (`npm run check:api-version`).

## 0.6.2 - 2026-12-23

- The Wallet Gateway driver's wiring patch applies to canton-network/wallet `6eb1dc11` and uses this SDK's 0.6 line. It
  now has the Gateway's config schema docs, and tests in the Gateway's transaction and wallet allocation suites.
- `docs/wallet-gateway.md`: a transaction that was signed but not executed before a Gateway restart cannot be signed
  again. It may already have been sent, so check the ledger before you submit the command again.
- New example `examples/wallet-gateway-privy`: a script that builds a Wallet Gateway with the Privy driver, its config,
  and a page that sends transactions through it. Not yet run on a real ledger.

## 0.6.1 - 2026-12-23

### Upgrading from 0.6.0

- **An organization has more than 200 offers and your gateway, or your own ledger port, allows paths one by one:** allow
  `POST /v2/events/events-by-contract-id` ([paths](docs/ledger-clients.md#ledger-api-paths)). Without it the SDK reads
  the whole list, as before.
- **Your own ledger port switches over every `CantonLedgerRead`:** the type has one more member, so it may no longer
  compile. Refuse a resource you do not know.
- **You retry on category `unavailable`:** a list the participant refuses for its length (HTTP 413, over 200 entries by
  default) is now `ledger-rejected`, because a retry cannot help.
- **You copied the documented `policy.organization.actor`:** the example now refuses a `kind` it does not name. Check
  yours.

### Changed

- **Creating parties from another language:** the [wire specification](docs/wire-spec.md#party-topology-checks) now
  says how to decode, check and hash a party's topology, with vectors, conformance checks and a Python example.
- Docs: [the prompts](docs/signing-boundary.md#accepting-a-transfer) for accepting a transfer and creating a party. Always
  pass `knownContracts`: without them an accept shows only the offer's contract ID.
- Docs: the tested Splice version, who pays for hosting and traffic on MainNet, and how a DevNet reviewer reads a party's
  allocation.
- **An organization with more than 200 offers can now accept and reject them** through `propose({ action })`: the SDK
  reads the one offer by its ID.
- Internal: `api/` holds the declaration of every exported name, not only the name, so `npm run api:check` fails when a
  signature, an option or a union changes.
- The wire spec says [how version 1 grows](docs/wire-spec.md#how-version-1-grows): clients ignore configuration fields
  they do not know, and the conformance check accepts them.
- [Versioning](docs/versioning.md#what-the-10-api-covers) says which unions may gain members in a minor release.
- Privy setup shows how a user [withdraws a delegated signer](docs/privy-setup.md#delegated-wallets).
- [Errors](docs/errors.md#reading-an-error) documents `phase`: frozen like the codes, and meant for logs.

## 0.6.0 - 2026-12-23

### Upgrading from 0.5.x

Act on each line that names something your app does. Everything else in this section works without a change.

- **You have an organization wallet:** its `transfer` and transfer answers now admit CIP-56 V2 commands, the default list
  included, and your rule functions see them. To stay on V1, declare your actions with
  `cantonPrivyOrganizationTokenActions` and give the rule `({ command }) => command.standard === "v1"` to each of
  `transfer`, `transfer.accept`, `transfer.reject` and `transfer.withdraw`. The type
  of `ticket.action` (`CantonPrivyOrganizationTokenAction`) gained the two allocation actions, so code that switches over
  it, or passes it on as a narrower type, may no longer compile.
- **Your command policy relied on at most 8 commands:** a transaction may carry 32. Add your own check. Deploy the server
  and the page together before you send more than 8: an earlier page refuses to show them.
- **You draw your own approval prompt, or check signing intents in a policy:** a `party` intent has `hosting` (every
  host and how many must confirm) when the server sets `partyHosting`. Show or check it.
- **You read these events from the raw webhook body because they came back as `other`:** `user.deleted`,
  `user.unlinked_account`, `user.transferred_account`, `mfa.disabled` and `wallet.recovered` now have their own `type`.
- **You call the `privyServerWallets` adapter's `rawSign` or `authorizeIntent` yourself:** pass the `keyRef` that
  `appAuthorizationKey()` returns. Any other is `AUTHORIZATION_KEY_UNAVAILABLE`.

### Added: organizations

- **CIP-56 V2 transfers**, and accepting, rejecting and withdrawing them, built by any library. The command's `actors` must
  be exactly the organization's party. The `transfer` action takes `senderAccount` and `receiverAccount`
  (`{ provider, id }`); left out, the command must use the default account.
- **Allocations** (`allocation.allocate`, `allocation.withdraw`), off until the app declares them. `allocation.allocate`
  needs a rule function, because its legs decide who is paid
  ([allocations](docs/organizations.md#allocations)).
- The window to approve a V2 accept or reject ends a minute before the offer's `executeBefore`, or its `expiresAt` when
  that is earlier.
- **`readCantonPrivyOrganizationIntent`** (`/browser`) reads a proposal's intent from Privy with the member's own token, in
  the shapes the two approval functions take. It replaces the reader each app had to write
  ([member's browser](docs/integration-guide.md#members-browser)).

### Added: parties on several participants

- **`partyHosting`** on `createCantonPrivyServer` creates parties hosted by several participants, with an explicit
  confirmation threshold ([guide](docs/integration-guide.md#parties-on-several-participants)). The SDK never contacts the
  other participants: each operator submits the signed topology. Tested on two LocalNet participants.
- Until they accept, creating the party answers -32002 with `partyPending: true`. Connect again with the same `partyHint`
  afterwards. A `policy.party.allocate` hook gets `pending` from `allocate()`, with the `signedTopology` for the other
  operators. When the ledger's answer is not known, `allocate()` rejects with `CantonPrivyPartyOutcomeUnknownError`, which
  holds it too. A party port of your own must answer `pending`.
- **Every host and the threshold are shown** when a party is created under `partyHosting`, and by `signTopology`, which
  reads them from the signed bytes. A threshold above the number of hosts that confirm is refused; observers no longer count.
- `verifyCantonPrivyOrganizationTicket` takes `partyHosting` instead of `participantUid` for such a party.
- Deploy pages with this version before you set `partyHosting`: an earlier one refuses the party. Do not change it while
  a party is pending.

### Added: server

- **`previousAuthorizationKeys`** on `privyServerWallets`: at most 3 earlier keys that may still own server wallets while
  you move them to a new one, so jobs keep running during a rotation. Everything else uses the current key only. Remove a
  key once its wallets are moved: a listed key is still trusted
  ([rotation](docs/privy-setup.md#rotate-the-secrets)).
- **`verifyPrivyWebhook` reads the events on a user's own account:** `user.deleted`, `user.unlinked_account`,
  `user.transferred_account`, `mfa.disabled` and `wallet.recovered` name the user, so you can stop signing for them. Every
  other event carries Privy's own type as `privyType`.

### Changed: server

- **A transaction may carry 32 commands**, not 8 (`MAX_COMMANDS_PER_SUBMISSION`). The approval lists every one, and the
  command policy checks every one. An organization's token action still carries exactly one.
- **An execute that was never sent, because the server got no ledger access token, is not submitted** (-32603, category
  `unavailable`) when the replay store declares `shared: true`: prepare it again (an organization's
  proposal ends `failed`: propose it again). Otherwise it stays -32002, which is not safe to repeat: look the outcome up
  first.

### Fixed: organizations

- **A proposal that was already submitted could be answered as not submitted**, which reads as safe to propose again. It
  happened when `status`, `approve` or `resumeByIntent` refused its action because the app no longer declares it, and when
  a `policy.party.allocate`, actor or signers hook refused a party another call had just submitted. Both are -32002 now.
- **A proposal whose action the app no longer declares is refused with outcome `unknown`** while it is open, not
  `not-submitted`: an instance that still declares it may execute it. Reject the proposal before you propose it again.

## 0.5.1 - 2026-12-22

Only code comments changed.

## 0.5.0 - 2026-12-22

### Upgrading from 0.4.x

Act on each line that names something your app does. Everything else in this section works without a change.

- **You rely on the approval queue answering `false` while a dialog is open:** `createCantonPrivyConfirmQueue()` queues the
  second request and asks it next. Check `getSnapshot()` before you ask when you want the refusal.
- **You call `queue.confirm` yourself:** it can reject, and nothing is signed then: `INVALID_SIGNING_REQUEST` for a request
  too large to show in full, `PRIVY_SIGNING_FAILED` (retryable) when 8 requests already wait. Catch both.
- **You pass your own `confirm` or dialog:** its `signal` also aborts when the prepared operation expires. Close the dialog
  then; the request ends with `SIGNING_REQUEST_EXPIRED` and nothing was submitted.
- **You branch on signing errors:** a provider's Privy signing failures, expiry and timeout carry `data.backendCode`,
  `data.category` and `data.retryable`. The code is `PRIVY_SIGNING_FAILED`, `PRIVY_SIGNATURE_INVALID`,
  `SIGNING_REQUEST_EXPIRED` or `SIGNING_TIMEOUT`. A command too large to show is -32602 with `submitted: false`, not 4001.
- **You read `data.backendCode` of a refused transaction:** a refusal the backend names carries that name
  (`HASHING_SCHEME_CHANGED`, `EXTERNAL_CALL_REFUSED`, `PRIVY_UNAVAILABLE`, `PRIVY_RATE_LIMITED`, `POLICY_DENIED`,
  `DISCLOSED_CONTRACT_REFUSED`) where it was a number. The provider passes on no other string, so a backend of your own
  that sends other names must use one of these, or `reason`.
- **You use the dapp-sdk adapter:** a user who declines while connecting is 4001, not 4900. Every other connect failure is
  4900, with `data.backendCode`, `data.retryable` and the failure's own `category` (a timeout is not `aborted`). When a party creation's answer was lost, its `outcome` is `unknown`
  and it has no `data.submitted`: connect again, which finds the party if it was created.
- **You treat -32002 from `execute` as the only Canton timeout or contention answer:** these final verdicts are -32003
  (`LEDGER_REJECTED`, nothing executed): `LOCAL_VERDICT_LOCKED_CONTRACTS`, `INACTIVE_CONTRACTS`,
  `LEDGER_TIME_OUT_OF_BOUND`, `PREPARATION_TIME_OUT_OF_BOUND`, `MAX_RECORD_TIME_EXCEEDED`, `LOCAL_VERDICT_TIMEOUT`,
  `MEDIATOR_SAYS_TX_TIMED_OUT` and `NOT_SEQUENCED_TIMEOUT`.
- **You set a transport `timeoutMs`:** it covers `getHeaders` on every `POST` too. Raise it if fetching tokens is slow.
- **You call `session.connect()`:** it rejects `PRIVY_UNAVAILABLE` (retryable) when Privy is not ready within 30 seconds.
  Offer a retry.
- **You pass a new `storage` object to `useCantonPrivy` to start a new session:** it no longer does. Change `storageKey` or
  `url`.
- **You have your own rate limiter:** `execute` and `allocateParty` use a second key per subject (`execute`, a U+001F
  separator, then the subject; at most 264 characters). Use the key whole: do not trim or split it.
- **You read `CantonChoiceDescriber.choice`:** the type is a union, and a describer of a create has no `choice`.
- **You copied the sweep of `examples/organization-approvals`:** wrap each `resumeByIntent` in its own `try`/`catch`, so one
  failing proposal does not stop the others.
- **You test the exact arguments of a ledger port:** they may include a `signal`.

### Added: server

- **`previousSecrets`** (at most 3, each at least 32 bytes) verifies operations prepared under a secret that `secret`
  replaced, so rotating it no longer refuses operations in flight.
- **`partyListing`** (with `ledgerApi`) sets the built-in party listing's `pageSize`, `maxPages`, `timeoutMs` and `cacheMs`.
  Raise the bounds for a participant with more than 10,000 parties.
- **`verifyPrivyRequest({ identityToken: false })`** authenticates with the access token alone, for an app without Privy
  identity tokens.
- **`onError` says why:** a 401 from `verifyPrivyRequest`, a refused signed submission, and a failure to issue a prepared
  transaction or topology carry a `cause`. An event also carries `backendCode` when the answer does, so an alert can tell
  `HASHING_SCHEME_CHANGED` from a failed check.
- **Ledger ports get the caller's `AbortSignal`** for reads and prepares (the command policy's reads included), so they can
  stop once the caller is gone. `executeSubmissionAndWait` and `allocate` never get it. A failure of an aborted request has
  the category `aborted`.

### Added: browser and React

- **New `useCantonPrivy` options:** `maxPreparedTtlMs` (default 5 minutes; at least the server's `ttlMs`), `timeoutMs`
  (unbounded by default), `describers` and `knownContracts` for the built-in approval queue, `hintBase` for a new party's
  hint, and `partyPolicy` for the party your server stored. An `execute` that times out after it was sent is outcome
  unknown: do not resubmit it.
- **`excludedWalletAddresses: null`** tells `useCantonPrivy` that your server has not answered yet: no wallet is selected,
  created or restored, and nothing is signed, until it is a list.
- **`maxPreparedTtlMs`** on `createCantonPrivySession` and `connection.onboard`, so a new party follows a longer server
  `ttlMs` too.
- **An approval request carries its `intent`**, so a dialog can render its own view of what is signed.
- **`CantonProviderError.cause`** holds what threw, for local logs. It is not enumerable and never sent.

### Added: organizations and policy

- **A describer or an `allowChoices` rule can describe a create:** `{ templateId, create: true, describe }`, with the create
  arguments. A `CreateAndExerciseCommand` and an `ExerciseByKeyCommand` always show raw.
- **`verifyCantonPrivyOrganizationTicket({ describers })`** shows members your own wording for your own templates.
- **`tokenStandardPolicy({ disclosed })`** and the `commandPolicy({ disclosed })` of `cantonPrivyOrganizationTokenActions`
  allow the contracts another CIP-56 registry discloses, without turning off the check.

### Added: package

- **CommonJS code can `require()` every entry** on Node 22.12 or later: each has a `default` export condition. The package is
  still ESM only.
- **Every type a public signature names is exported**, for example `CantonPrivyServerCommonOptions`,
  `CantonPrivyServerLedgerApiOptions` and `PrivyPolicyIds` from `/server`, and `CantonHashingScheme` from `/browser` too.
  The public options, results and errors have doc comments.
- The package holds `CHANGELOG.md` and `THIRD_PARTY_NOTICES.md`; `LICENSE` is the MIT text only. The license has not
  changed.

### Changed: server

- **`limits.writesPerMinute` counts prepares and executes apart**, so the default of 10 allows 10 transactions a minute, not
  5, and preparing cannot use up the budget for submitting what a user signed.
- **A Privy outage or rate limit is HTTP 503**, with `retry-after` when Privy gave one, when `authenticate`, a policy hook
  or `organization.keyQuorum` throws it. It read as a signed-out or refused caller, or as a server error. At
  `execute` it is -32002 when `policy.commands` throws it and the replay store does not declare `shared: true`.
- **A refused `execute` of an organization's operation that was already claimed is -32002**, whatever refuses it now (the
  actor policy, the command policy, the signers, a Privy outage). It read as "nothing was submitted", although the first
  call may have executed it. This needs a replay store with `isClaimed`.
- **A changed `hashingSchemeVersion` refuses operations prepared under the old one** with its own message,
  and `data.backendCode: "HASHING_SCHEME_CHANGED"`, in the server's answer and in the browser provider's error. An
  operation the replay store already claimed is -32002: look its outcome up. So is every such operation, and one with an
  external call no longer allowed, when the store does not declare `shared: true` (the in-memory default): the server may
  have executed it before the restart. An organization's operation needs only a store with `isClaimed`.
- **`server.serverWallet` accepts operations up to the server's `ttlMs`** when `maxPreparedTtlMs` is left out, for server and
  delegated wallets, so raising `ttlMs` no longer makes it refuse its own server's operations.
- **Clearer errors:** missing options and a short `secret` at startup, `handle` given a Node or Express request, a body that
  cannot be read (400, `submitted: false`), and each way a KMS authorization key can fail its probe.

### Changed: browser and React

- **Approval requests wait in line:** up to 8, first in, first out. When the open one closes, `getSnapshot()` is null for
  600 ms before the next opens, one made in that moment included, so a double click cannot approve it unread.
- **An approval left open ends when its operation expires** (5 minutes by default), not only when the user answers.
- **`/react` starts with `"use client"`**, so a Next.js server component can render a component that uses it.
- **Failures say what to fix:** a failing `getHeaders`, each way reading the route's config can fail (401, 404, another
  service's answer, an answer that is not JSON), and an operation that outlives `maxPreparedTtlMs`.
- **An `execute` refused by a rate limit keeps `retryAfterMs`.**
- **The `CantonProviderError` constructor takes `outcome: "unknown"`**, for a failure whose code alone reads as not
  submitted.

### Changed: organizations

- `WALLET_OWNERSHIP_MISMATCH` says to resume the ticket of a change the signers just approved, when that is the likely cause.
- A describer gets a copy of the command's argument, so changing it has no effect.

### Fixed

- **`session.connect()` never creates a second party for a key** when the participant's party list was cut short: it scans
  once more, then rejects with `STATE_CONFLICT` (retryable), as `onboard` does. Pass `partyHint`, set
  `partyPolicy.storedPartyId`, or raise `partyListing`.
- `session.connect()` connects again after the dApp sent the provider a CIP-0103 `disconnect`.
- Two `connect()` calls at once share the setup; the second no longer fails with `STATE_CONFLICT`.
- **A cancelled `submit` of the browser signer never executes.** Its `signal` was ignored while Privy signed. Aborting now
  ends the call at once, also when Privy never answers.
- **`connect({ signal })` stops when it aborts**, also while a step runs: an open approval closes and no party is created.
  Once a creation was sent, the error's `outcome` is `unknown`: connect again, which finds the party.
- A `connect()` rejects when its user logs out or another logs in, so it never asks the next user. A `createWallet()`
  waiting for a shared latch ends too.
- `restore()` waits for its retry when the shared latch was busy, instead of answering null. The dapp-sdk forgot the
  connection on that null.
- The dapp-sdk adapter's `teardown()` ends a connect still running, and no longer says nothing was submitted when a party
  may exist.
- `useCantonPrivy` reads the backend's config again when it had joined the previous user's read and that one failed.
- **Failures keep their category and `retryable` through a provider:** a Privy or KMS outage while a server wallet signs, and
  a prepare refused with an HTTP status alone (429, 502) or for an expired login, no longer read as invalid input.
- An aborted approval or party creation is `SIGNING_ABORTED`, never the user declining or an outage to retry.
- The approval queue's "too many waiting" error stays retryable through the browser signer, the key export and the signer
  grant.
- The `error` of `useCantonPrivy` clears on a login, a logout and a recovery.
- `LEDGER_OUTCOME_UNKNOWN` (-32002) is never `retryable`.
- A participant that never answers its ID no longer blocks onboarding for good: the read gives up after 10 seconds and is
  asked again.
- A Privy raw-sign intent over `bytes`, opened outside the SDK, no longer fails `listIntents`, the sweep, the adoption of a
  signers change or the Wallet Gateway driver's `getTransactions({ publicKeys })`. It is left out.

### Examples

- `examples/outcome-lookup`: records each payment before it is signed and looks its outcome up on the ledger, so a lost
  answer does not lead to a second payment
  ([when the outcome is unknown](docs/integration-guide.md#when-the-outcome-is-unknown)).
- `examples/devnet-reference`: the Postgres and Redis replay stores take `shared: true`, off by default. Set it only when
  every condition in [replay stores](docs/replay-stores.md#when-to-set-shared-true) holds.
- `examples/devnet-reference`: the page's development proxy follows a `PORT` set in `.env`, not only an exported one.

### Internal

- `package.json` no longer sets `publishConfig`, so a publish keeps the access level the package has on npm.
- The publish workflow builds and tests in a job that cannot publish or write, then publishes and tags in two jobs that run
  no dependency code. It retries npm's `E409` conflict, and refuses to publish from a commit that does not contain the
  latest release.
- The LocalNet smoke runs `examples/outcome-lookup` against a real participant.
- CI jobs get a read-only token, and checkout does not leave it on disk.
- The weekly Privy compatibility run fails, after its tests pass, when a latest Privy release is outside the peer range.
- `check:docs-dts` also fails on a type a public signature names but no entry exports, and on a `{@link}` that does not
  resolve.
- An issue form, a pull request template, and how a contributor from a fork gets green checks (`CONTRIBUTING.md`).

## 0.4.14 - 2026-12-16

### Examples

- `examples/devnet-reference`: evidence an outside reviewer can check. Each page `EVIDENCE` line now carries the
  wallet's raw Ed25519 `publicKey` and the step's `signatures` (the bytes signed and Privy's signature). The recorder
  adds a `signer` block to each row (the key's fingerprint against the party ID's namespace, each signature verified
  with `node:crypto`) and, for a party step, `scanHosting` from Scan's public participant-id lookup. A logged key or
  signature that does not check out fails the run; logs from before this change still parse (`absent`). The checks
  live in `scripts/evidence.ts`, with unit tests. The README's Evidence section says how to check a run without
  access to the participant.

## 0.4.13 - 2026-12-15

### Fixed: execute ignores a replacement list, and keeps a coverage read's cause

- At `execute`, a `replaceDisclosedContracts` an allowing command policy returns is ignored and no longer checked, so an
  invalid one no longer refuses a signed submission with `-32603`. `prepare` still checks it.
- An organization's `execute` refused because the default policy's preapproval coverage read failed now passes that
  failure to `onError` as the refusal's cause, as `prepare` and a personal `execute` already did.

## 0.4.12 - 2026-12-15

### Changed: the command policy decides again at `execute`

- **`execute` asks the command policy again for every operation**, not only an organization's, with
  `operation: "execute"`. `prepare` now keeps the commands, the caller's disclosed contracts,
  synchronizer and package preference in the binding token's state, and `execute` asks the policy in force then about
  them. A rule that changed since `prepare` (a switch turned off, a caller no longer allowed) refuses an operation that
  was already signed: `-32000`, `category: "not-allowed"`, `submitted: false`, with the policy's `code` and `reason`.
  Nothing reaches the ledger. The refusal first claims the operation: a retry of one already accepted (its answer
  lost) answers `-32002`, never `submitted: false`, and a first claim closes it, so the refusal is final and the dApp
  prepares again once the rule allows (an organization operation's refusal still leaves it unclaimed for an allowed
  actor). That `submitted: false` needs a `replayStore` that declares `shared: true` (new, optional: set it only on a
  store every instance shares, that survives restarts and that holds every claim whose payload the ledger could still
  accept: moving to it from another store, copy those claims or leave `shared` unset; likewise
  across an `audience` change, which changes every operation ID). With any other store, the in-memory default included, the
  refusal is `-32002` (outcome unknown) with the same `category`, `backendCode` and `reason`, since another instance
  or an earlier process may have executed it. The provider keeps the policy's `backendCode` and `reason` on this refusal, as
  it does at `prepare`. At
  `execute` a `replaceDisclosedContracts` is checked but not used: the transaction was prepared already, and
  `tokenStandardPolicy`'s `disclosedContracts` hook is not called there (only the commands are decided again).
  This narrows the window between a rule changing and signed operations stopping from the prepared lifetime to the
  policy's own reads plus the submission. It does not reach a transaction already on the ledger.
  **Upgrading:** a policy whose checks are slow or only make sense before signing (a price quote, for example) can
  branch on `input.operation`. Keep execute checks fast: the policy runs before the expiry is checked again, so a slow
  one can carry an operation near its end past expiry (`-32002`). A policy that throws or cannot read the ledger at
  `execute` refuses an operation already signed, as it would at `prepare`. A token issued by an earlier version
  carries no commands and is refused at `execute`, not as a permission refusal: with a `shared: true` store, on a
  first claim, `4100`, `submitted: false`, message "prepare it again", so prepare it again; otherwise (the in-memory
  default, or the operation already claimed) `-32002`, outcome unknown, so reconcile it on the ledger (its command
  ID's completion) before preparing again. Binding tokens are larger by the commands and disclosed
  contracts: a submission whose prepared transaction, commands and disclosed contracts do not fit one token (1 MiB) is
  refused with `-32602`, `submitted: false` (before the participant when the commands and contracts alone cannot fit),
  where an oversized token was a generic `-32603` before.
  **Rolling deployments:** until every instance runs this version, an older instance keeps issuing tokens without
  commands, which upgraded instances refuse (as above: `4100` "prepare it again", or `-32002` to reconcile first), and an `execute` routed to an older instance
  skips the new check, so an operation a rule now denies can still reach the ledger there. Expect those refusals for
  the rollout plus one prepared lifetime, and rely on the new check only once older instances are drained; route by
  version or pause write traffic for the rollout where either matters.

## 0.4.11 - 2026-12-15

### Internal

- Settings of the automated pull request review. No change to the package.

## 0.4.10 - 2026-12-15

### Internal

- The playground uses Fairmint's colors. No change to the package.

## 0.4.9 - 2026-12-15

### Changed: the Wallet Gateway driver has no transaction limit

- **`privySigningDriverMethods`' `getTransactions` returns every transaction** it is asked for, not at most 100: every
  named `txId`, and for `publicKeys` every page of Privy's raw-sign intents of each matching key (it read only the first
  page). The Gateway's interface has no cursor, so the driver pages through Privy itself. A listing whose cursor repeats
  answers `PRIVY_INVALID_RESPONSE`. `subscribeTransactions` likewise watches every `txId` it is given.

## 0.4.8 - 2026-12-15

### Documented: shorter pages

- README, `docs/` and the example READMEs are restructured for easier reading. No change to the package's code.

## 0.4.7 - 2026-12-14

### Documented: latest-release-only fixes, MainNet traffic

- `docs/versioning.md`: older versions get no fixes and no backports; to get a fix, upgrade to the latest release.
  Fairmint's maintenance covers the latest release only.
- `docs/mainnet-checklist.md`: confirmation responses cost no traffic (since Splice 0.5.11); Canton's optional per-party
  traffic accounts can refuse a submission; the traffic values are read from Scan.

### Internal

- Manual workflow **Pregenerate test Canton wallet** (`.github/workflows/pregenerate-test-canton-wallet.yml`,
  `npm run live:pregenerate-wallet`) gives the `live-checks` test member their own Privy `canton` embedded wallet, so
  `live-privy-user` can log that account in. It never runs on a push or a pull request. It resolves `PRIVY_TEST_EMAIL`
  (or an optional `email` / `user_id` input), does not create a user, and returns an existing personal `canton` wallet
  instead of making a second. Organization `canton` wallets linked to the member are ignored (`CONTRIBUTING.md`).

## 0.4.6 - 2026-12-14

### Changed: hashing scheme V3 is the server's default

- **The server prepares and signs under `HASHING_SCHEME_VERSION_V3` by default** (was V2). Every prepare now sends
  the operation's expiry as `maxRecordTime`, the transaction must carry it, and the signature covers it, so the
  synchronizer refuses the transaction after the operation expires. V3 needs protocol version 35 (Canton 3.5) or later.
  Canton MainNet runs protocol version 36 and DevNet runs 37, so every current Canton Network synchronizer supports it.
  The supported participant floor is now Canton 3.5 (`docs/supported-versions.md`). V2 is still accepted.
  **Upgrading:** an app on a synchronizer older than protocol version 35 passes
  `hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2"`. Operations prepared under V2 before the upgrade fail closed at
  `execute` (their scheme differs from the backend's); prepare them again. A custom `CantonLedgerPort` forwards
  `maxRecordTime` to the participant's prepare. The standalone signers' `submit` (DA's wallet SDK names no scheme)
  still expects V2 by default.

### Changed: a member's browser checks the whole approval request

- **`signCantonPrivyOrganizationApproval` compares the whole relayed request** with the intent's request as the member
  read it from Privy, not only its intent ID and hash. It takes two new required options: `intentRequest` (the intent's
  `request_details` method, URL and body, and `String(expires_at)` as `requestExpiry` for an intent with a custom
  expiry; the new `CantonPrivyOrganizationIntentRequest` type) and `appId` (your Privy app ID). A request whose URL, body
  or expiry header differ is refused with `SIGNER_PARTY_MISMATCH` (`safeContext.reason` `"request"`), and one that names
  another app with `SIGNER_PARTY_MISMATCH` (`"app"`), before anything is signed. A body with the right hash and an extra
  field is now refused too. **Upgrading:** pass the `request_details` you already read from Privy for
  `verifyCantonPrivyOrganizationTicket`, and your app ID. The organization-approvals example shows both.

### Documented: choices the app makes

- **Organization wallets on the user route.** README and `docs/mainnet-checklist.md`: with `verifyPrivyRequest`'s
  default `personalWalletsOnly: false`, a member whose signature alone satisfies an organization's key quorum can act
  for the organization's party through the user route. The default is unchanged; the app chooses.
- **Token packages.** `docs/mainnet-checklist.md`: transfer and allocation commands run the token factory contract's own
  code, so vet on your participant only the token packages you trust.

### Internal

- **Working on the SDK needs npm 11 or later**: `devEngines` refuses npm 10 with `EBADDEVENGINES` instead of its
  resolver crash, and CI pins npm 11.21.3. Consumers are unaffected: `devEngines` applies only to the SDK's own checkout.

## 0.4.5 - 2026-12-11

### Changed: `@fairmint/canton-protocol` 0.8.1

- `@fairmint/canton-protocol` is 0.8.1 (was 0.8.0). No change to the API.
- `examples/devnet-reference` uses `@fairmint/canton-node-sdk` 0.0.316 and `@fairmint/canton-protocol` 0.8.1.

## 0.4.4 - 2026-12-10

### Internal

- `scripts/live-privy-browser-checks.mjs`: A second account outside the quorum must be refused the pending intent (404 or
  403): the dev app's documented Playground test account, from `test/live/config.json` (not a secret), so the CI job
  checks it with no extra secret. The check page creates no embedded wallet on login. No change to the package.

## 0.4.3 - 2026-12-10

### Documented: checked live on Privy, 10 December 2026

- **The reject JSON body ran live**: `rejectIntent`'s empty JSON body is answered `rejected`; `@privy-io/node`'s
  `intents().reject(id)` without a body is refused with 415. A member's browser reads its pending intent with its own
  token (CORS allows it), and Privy accepts a `useAuthorizationSignature` approval (`docs/privy-setup.md`, Verified
  against Privy).

### Fixed: organization rule changes on live Privy

- **A `rule.create` change works on live Privy** (was `PRIVY_INVALID_RESPONSE`): Privy answers it with an empty
  `resource_id` and a `policy` object (seen live on DevNet, 10 December 2026). A rule intent is read as its policy's:
  the `policy` object and the request URL must name the same policy, a rule update's or delete's `resource_id` must be
  the URL's rule, and only a rule create may have none; anything else is still `PRIVY_INVALID_RESPONSE`. An executed
  rule create may instead name the rule it made, when the intent's `policy` object lists that rule (not yet seen live;
  the new `rule-create-executed` live check, run by `live-privy-owner`, executes one and reads it back).
- **`listIntents`, `recoverChanges` and the sweep find a policy's pending rule changes.** Privy lists them among the
  policy's intents; the adapter failed the whole listing on a rule create, and the core refused a rule update or delete
  as naming another resource. A listed intent of another policy is still refused. A custom adapter's rule change
  record may name its policy or, for an update or delete, its rule as `resourceId` (`docs/organizations.md`).

### Changed: the Wallet Gateway driver has no key limit

- **`privySigningDriverMethods` reads every page of the gateway key's wallets** when it lists a user's keys
  (`getKeys`, `getTransactions` by public key), with no page cap: past 10 pages of 100 it no longer refuses with
  `PRIVY_UNAVAILABLE`. A listing whose cursor repeats throws `PRIVY_INVALID_RESPONSE`.
- **A key named by public key is looked up by its address** (`signTransaction`, `signMessage`):
  Privy's listing is filtered to the key's fingerprint, and the address, owner, external ID and public key are still
  checked here.

### Changed: wider Privy peer ranges

- **`@privy-io/node` is `>=0.42.0 <0.44.0`** (was `<0.43.0`) and **`@privy-io/expo` is `>=0.80.0 <0.82.0`** (was
  `<0.81.0`): the Privy compatibility job passed the suite and the typecheck on `@privy-io/node` 0.43.0,
  `@privy-io/react-auth` 3.53.0 and `@privy-io/expo` 0.81.1. `@privy-io/react-auth` stays `>=3.51.4 <4`.

### Docs and integrations

- `docs/mainnet-checklist.md`: the traffic and fee wording follows Canton's synchronizer traffic docs. `prepare` is not
  traffic (only what reaches the sequencers is: `execute`'s confirmation request and responses, party allocation); the
  free base rate, extra traffic bought with CC at a USD price per MB, the validator app's top-ups, and pausing your own
  writes before the balance runs out. The unsupported onboarding-fee claim is gone.
- `docs/versioning.md`: fixes land on the latest release only; getting one may mean upgrading, across a major version
  too. No backports to older minors or majors.
- `docs/wallet-gateway.md`: the driver's content policy (it signs every transaction it can check) is the chosen
  default and an accepted risk, no longer an open decision.

### Internal

- `scripts/live-privy-browser-checks.mjs` (`npm run live:privy-browser`, manual CI job `live-privy-browser`): the
  organization member's browser half in Chromium with Privy's React SDK, on the dev app. The member reads its intent
  from Privy with its own token (`readPrivyIntent`), and signs the server's approval request with
  `useAuthorizationSignature` through `signCantonPrivyOrganizationApproval`; Privy must execute the intent. `playwright`
  1.63.0 is a dev dependency.
- `scripts/live-privy-checks.ts` also runs as the manual CI job `live-privy-owner` (every check but `window-*`, on the
  SDK's Privy dev app; each run creates objects there that Privy cannot delete). It now exits 1 when a regression check
  (live facts 3 to 7) no longer holds and prints that finding as `FAILED`; the open questions are still only reported.
- The compatibility workflow's new `react-18` job typechecks and runs the React, Expo and browser session tests on
  React 18, which the `react` peer range already allowed.

## 0.4.2 - 2026-12-10

### Changed: the browser transport's failures are `TRANSPORT_FAILED`

- **A call that timed out or could not reach the backend is `TRANSPORT_FAILED`** (was `BACKEND_REFUSED`, category
  `unknown`, not retryable). The browser transport's own failure (`data.transport` `"timeout"`, category `timeout`, or
  `"network"`, category `unavailable`) is retryable only when nothing was submitted. A provider's prepare that fails
  this way is -32000 with `submitted: false` (it keeps `data.transport`), so it reads as `TRANSPORT_FAILED`, not
  submitted and retryable, and so does an `execute` that failed before it was sent (its `getHeaders` threw); onboarding's `prepareParty` and a provider `ledgerApi` read (the backend serves reads only)
  are marked `submitted: false` too. A timed-out `execute` stays -32002 (`LEDGER_OUTCOME_UNKNOWN`), and any other sent
  call without `submitted: false` stays outcome `unknown`, not retryable. `connectCantonPrivy`'s config `GET` timeout
  reads the same as a read `POST`'s. `CantonProviderError.category` follows (`timeout` or `unavailable`).
  **Upgrading:** an app that branched on `BACKEND_REFUSED` for a timeout checks `TRANSPORT_FAILED`.
- `docs/vectors/derivations/stable-ids.json`: the derivation vectors, recomputed by `npm run docs:vectors`. The ticket v1
  vectors stay in `test/vectors/tickets/`, which `wire-spec.md` links.

### Docs and integrations

- `docs/wallet-gateway.md`: the Privy signing driver for Canton's Wallet Gateway, its setup and limits.
  `integrations/wallet-gateway-privy-driver/` holds the driver package prepared for `canton-network/wallet`, its
  wiring patch and the upstream PR steps (`npm run check:gateway-driver`; a non-blocking CI job). It is not in a
  Gateway release yet. The driver keys a user's keys by the SHA-256 of the exact JWT `sub` (any identity provider), so
  `alice` and `did:privy:alice` are two users. `privySigningDriverMethods` reads `userId` as a Privy user ID
  (`did:privy:` dropped): a gateway whose subjects are not all Privy user IDs passes an ID derived from the exact subject.

### Examples

- `examples/devnet-reference`: the non-CC step is examples/daml's `Note`. The policy allows the package's `NOTE_RULES`,
  the page creates a Note as the user's party and edits it with `Note_Edit` (the approval dialog shows `noteEditRule`'s
  "Edit note" prompt), `/api/build/notes` reads the party's active notes, and `npm run note:upload` uploads the DAR as
  the server's participant user. `NOTE_TEMPLATE_ID` and `NOTE_CHOICE` are gone. The LocalNet smoke adds step 6 (a Note
  created and edited, and one owned by another party refused), and its CI job builds and uploads the DAR; both ran
  green on LocalNet on both wirings.
- `examples/dapp-sdk-browser`: the sample command creates that `Note`.

## 0.4.1 - 2026-12-09

### Examples

- `examples/devnet-reference`: `NETWORK_ID` selects any Canton network. No change to the package.

## 0.4.0

### Added: organization messages

- **`server.organization(spec).propose({ kind: "message", message, ttlMs? })`** asks the signers to sign text as the
  organization's party (an ownership proof, for example). Once they approve, `status`, `approve` and `resumeByIntent`
  return `{ state: "executed", kind: "message", partyId, message, signature }`, Ed25519 over the UTF-8 bytes, base64,
  only after it verifies against the wallet's key and the current signers approved it. The text follows the provider's
  `signMessage` rule (64 to 8,192 bytes, no control characters), so a message can never be a transaction or topology
  hash. New ticket kind `message` (`CantonPrivyOrganizationMessageTicket`) and actor input
  `CantonPrivyOrganizationMessageActorInput` (`kind: "message"`, asked for `propose`, `approve`, `reject` and
  `resume`). `cantonPrivyOrganizationTokenActions(...).walletPolicy` allows any such message for the organization's
  party: what it signs is the organization's decision. Members approve a message with their access token or the app's
  key; a relayed signature approval and `approvalRequest` are refused for it. TTL defaults to and is at most 72 hours.
- **Upgrading:** an actor hook that does not branch on `kind` now also allows message proposals, and the token actions'
  wallet policy, which denied every message, now allows the organization party's messages.

### Added: organizations may take `lock.release`

- **An organization may take `lock.release`**, the release of its own expired Canton Coin lock
  (`LockedAmulet_OwnerExpireLockV2`, what node-sdk's `reclaimLockedTokens` submits), like any other action. The
  organization default is now `ORGANIZATION_TOKEN_ACTIONS` (`/server`: the CNTN actions and `lock.release`, the
  backend's own default list), and `CantonTokenActionRequest` gains `{ type: "lock.release", contractId }`.
  Allocations stay refused. **Upgrading:** `CantonPrivyOrganizationTokenAction` now includes `"lock.release"`; an
  exhaustive `switch` over it needs a case.

## 0.3.0

### Changed: app describers apply to any command and take precedence; package ids are 64 hex characters

- **An app describer may describe any exercise command**, Splice, Amulet,
  token-standard and DA Utility Registry choices included: `describeCantonPrivySigningIntent` no longer reserves
  Splice and `Utility.Registry` modules or the token-standard interface choices. When an app describer returns a valid
  prompt for a command, that prompt is used, ahead of the SDK's own description (before, the SDK's description of a
  token-wallet action won, and an app describer for one was ignored); otherwise the SDK's description applies, then the
  raw JSON. The confirm queue's `describers` work the same way. An app that passes describers for token choices now
  gets its own words in the prompt: remove those describers to keep the SDK's.
- **App prompt text may be any text**. The title, button text, detail labels and values may be in any
  language and use any punctuation and any words, the SDK's own labels included (`Party`, `Command 2 of 2`,
  `External call 1 input`): the reserved labels, ASCII-only labels, the no-colon rule and the letter-or-digit-at-each-end
  rule are gone. A text is refused only when it is empty or whitespace-only, has a hidden or control character
  (canton-protocol's `hasInvisibleCharacters`: C0/C1 controls, line and paragraph separators, zero-width and bidi
  controls) or is over its length limit (title 80, button 40, label 64, value 8,192; at most 32 lines; unchanged). A
  value with a hidden character now drops the app's prompt instead of being shown escaped. Everything is still shown
  losslessly (a look-alike, right-to-left character or unusual spacing is escaped, with a `Warning` line), a prompt
  with one bad part is still dropped whole, and the SDK still adds its own lines after the app's (template, choice,
  contract, external calls, the submission, party and expiry).
- **A package id in a template reference must be 64 lowercase hex characters**, as canton-protocol's `parseTemplateId` reads it. A disclosed contract whose `templateId` has a shorter id (such
  as `0123abcd:Module:Entity`) is now refused with `DISCLOSED_CONTRACT_REFUSED`; before, any lowercase hex was matched
  on `Module:Entity`. Rule and describer template ids are checked with the same parser (rules still take the
  package-name form only). Name templates by package name, `#package-name:Module:Entity`, in your own code: a package
  id changes with every version of the package.
- **The `disclosedContracts` hook keeps replacing the default check**: no change, now
  documented as the settled design in `docs/token-standard.md`.

### Changed: `@fairmint/canton-protocol` 0.8.0; Ed25519 verification without WebCrypto, no Ed25519 polyfill

- **`@fairmint/canton-protocol` 0.8.0** (was 0.7.0, exact pin). Its `verifyCantonHashSignature` and
  `verifyEd25519Signature`, which every SDK signature check uses (the provider's check of a Privy signature over a
  message, a prepared-transaction hash or a topology multi-hash), verify with `@noble/curves` (strict RFC 8032) where
  `crypto.subtle` is missing or has no Ed25519 (React Native, older browsers, a partial polyfill), instead of
  refusing; where WebCrypto has Ed25519 nothing changes. `@noble/curves` 2.4.0 now comes with canton-protocol.
- **`installCantonPrivyExpoCrypto()` (`/expo`) fills SHA-256 `crypto.subtle.digest` only.** It no longer installs
  its Ed25519 `importKey` and `verify`: canton-protocol verifies without them. `digest` is still needed (DA's
  prepared-transaction hashing calls `crypto.subtle.digest`), so keep calling it at startup. **Breaking:** the
  `ed25519` field is removed from `CantonPrivyExpoCryptoStatus` and from the installer's result, which is now
  `{ digest }`; code that read `status.ed25519` must drop it. An app that used the SDK's `importKey`/`verify` polyfill for its own
  WebCrypto Ed25519 calls must bring its own.
- **`@noble/curves` is no longer an optional peer** (it was one for `/expo` only). An Expo app need not install it for
  the SDK (`@privy-io/expo` still brings its own).
- **Size:** about 11 kB gzip more on every entry but the root (`@noble/curves`' Ed25519 verify, inside
  canton-protocol): `/browser` 121.9 to 132.4 kB, `/server` 167.4 to 178.6 kB, `/privy-node` 114.5 to 125.4 kB,
  `/react` 64.8 to 76.1 kB, `/expo` 65.5 to 76.4 kB (`/expo` left `@noble/curves` out before, as a peer); the root is
  unchanged at 42.7 kB. See `docs/supported-versions.md`, Bundle size.

### Changed: no real Canton network in the repository

The Canton DevNet live checks (`.github/workflows/live-devnet.yml`, `npm run live:devnet-record-time` and
`npm run live:devnet-raw-key`) and `docs/devnet-evidence.md` are removed: nothing in this repository connects to a real
Canton network. The playground simulates Canton, the Canton checks run on LocalNet, and `test/live/config.json` holds
only the Privy app id. The live Privy checks are unchanged. Users need to do nothing.

### Added: record-time check on LocalNet

`npm --prefix demo run localnet:record-time` (the opt-in `localnet-record-time` CI job) replaces the DevNet record-time
check: on a LocalNet whose `preparationTimeRecordTimeTolerance` is lowered to 180 seconds
(`.github/localnet/record-time.compose.yaml`), a 2-of-2 organization's late approval executes inside the tolerance and
is refused outside it (V2), and is refused past the signed `maxRecordTime` (V3, V4). No Privy app or secret. Users need
to do nothing.

### Added: keep organization wallets out of a member's personal wallet

Privy lists every `canton` wallet owned by a key quorum the user is a member of (an organization's or company's
wallet) among the user's linked accounts, with the same fields as the user's own embedded wallet. Nothing in the SDK
could tell them apart, so a member's session could list, select and sign with an organization's wallet as their own,
and a member whose only linked wallet was an organization's was never offered a create. Additive: every default is
unchanged.

- **`excludedWalletAddresses`** on the session's hook state (`update()`), `userWallet` and
  `findPrivyIdentityLinkedCantonKey` / `assertPrivyIdentityLinkedCantonKey`: the linked wallets the app's backend
  says are not the user's own. The session never lists, selects, signs with or records them, and they never hold off
  a create; a selected wallet a later `update()` excludes is deselected and its provider dropped, at once, even while
  Privy's list is loading or a create step runs (a step in flight for it, such as a party creation waiting for the
  user's confirmation, is superseded and never signs), and a wallet this login created that is later excluded (or
  whose create finishes after it was) no longer holds off a create. An identical update whose app-passed list holds
  an excluded wallet keeps the same snapshot. `userWallet` never
  picks one (`address` naming one throws `NO_CANTON_WALLET`); the server checks take one as not linked
  (`PRIVY_LINKED_WALLET_REQUIRED`, "not the user's own Privy canton wallet"). An excluded list that is not an array of
  strings is refused (`INVALID_SIGNING_REQUEST`). The server checks' error carries `safeContext.reason`:
  `not-personal` for an excluded wallet, `not-linked` for a key linked to no wallet of the user.
- A signer or provider the app kept from before the list arrived (or changed) is refused too: the session's signer
  reads the excluded list at the moment of signing and rejects (`PRIVY_LINKED_WALLET_REQUIRED`) an excluded address
  without asking Privy, so teardown on exclusion is not the only barrier.
- **`useCantonPrivy({ excludedWalletAddresses })`** (`/react`, `/expo`): the same list, passed to the session at every
  render.
- **`personalPrivyUser(user, excludedWalletAddresses)`** (`/browser`): the user without those linked `canton`
  accounts (camelCase and snake_case), same `id` and account objects.
- **`PrivyLinkedCantonWallet.walletId`**: Privy's wallet ID of the matched wallet, when the identity names it.
- **`classifyPrivyCantonWallet({ client, userId, wallet })`** (`/privy-node`): whether a linked `canton` wallet is the
  user's own as Privy reports it (not archived, no policy, no external ID, an owner key quorum of exactly the user with
  no key, no nested quorum, threshold 1). Privy failures throw (`PRIVY_UNAVAILABLE`, `PRIVY_RATE_LIMITED`), never
  "not the user's own".
- **`verifyPrivyRequest({ personalWalletsOnly: true })`** (opt-in): `identity.cantonWallets` keeps only the user's own
  wallets (needs `keyQuorums()` and `wallets().get` on the client, both checked at construction). When none of the
  identity token's wallets is the user's own, Privy's listing is read too, so a personal wallet created after the
  token was issued is found. At most 4 wallets are classified at once per request, and a verdict is kept for one
  minute per user and wallet. A "not found" lookup (Privy's 404) is not a verdict and is never kept, so
  the listing's record of the same wallet still counts.
- **`createCantonPrivyServer` answers 503 when `authenticate` could not ask Privy**: a `CantonPrivyError` with code
  `PRIVY_UNAVAILABLE` or `PRIVY_RATE_LIMITED` (as `verifyPrivyRequest` throws) is answered 503 with category
  `unavailable` or `rate-limited` (both with `retryAfterMs` and `retry-after` when the error has `retryAfterMs`, as
  for a Privy 5xx that sent `Retry-After`), no longer 401, so a client does
  not take a Privy outage for a signed-out user. Any other throw is still 401.
- The address lookup of `classifyPrivyCantonWallet` reads every further page (empty ones included) until the cursor
  runs out or a second match turns up; a listing still paging after 10 pages throws `PRIVY_INVALID_RESPONSE`, never
  "the user's own".
- README: a warning that a user's linked `canton` wallets include organization wallets.

### Fixed: key approvals counted with the PEM public keys Privy returns

- **Public keys Privy returns are read as base64 DER.** Privy answers a key quorum's `authorization_keys` and an
  intent's key members as PEM (`-----BEGIN PUBLIC KEY-----`, the base64 wrapped every 64 characters; seen live on the
  dev app), so a key that had signed never equalled the key the SDK sent: `signedAuthorizationPublicKeysDer` and
  `memberAuthorizationPublicKeysDer` never matched, and organization approvals by key were not counted. They are now
  the same base64 DER SPKI the SDK sends. The test fake Privy now answers keys as PEM, as Privy does.

### Fixed: a policy refusal of a key export without Privy's code

- **`exportPrivyCantonKey` takes a bare HTTP 400 on the export as `PRIVY_POLICY_DENIED`** (`safeContext.privyStatus`
  400), as `rawSign` does: Privy refuses canton policy violations with a 400 that may carry no `policy_violation` code,
  which was `PRIVY_UNAVAILABLE` before. Nothing was exported, and the error is not retryable.

### Fixed: playground layout and labels (demo only, no SDK change)

- **The app's approval dialog keeps its note and Confirm on screen**: a long request (a token transfer's arguments)
  scrolls its rows inside the dialog, where the whole dialog used to scroll and hide Confirm below the fold.
- **Opening the integrator code panel no longer widens the page's main column** (its long code lines pushed the token
  wallet past the card's edge and clipped Withdraw); the code scrolls inside the panel.
- **A signed message's dialog says what its `Network` line is**: a label the app chose, not proof the party is on that
  network. The node-sdk path's ownership message reads `canton:devnet` (node-sdk takes a DA network), and the Prove
  ownership panel now says so.
- The Party hint field's `pattern` is valid again (browsers compile it with the `v` flag, which refuses an unescaped
  `-` at the end of a class, so the field was not validated), and "Signed in as" lines up with Sign out.
- The Pages workflow is named "Deploy playground to GitHub Pages", without "(simulation)": the page runs with live Privy.

### Changed: the default token rules accept CIP-56 V2; `allocationPack` for allocations

- **Behaviour change: `tokenStandardPolicy()` (the backend default) now allows CIP-56 V2 transfers and V2
  transfer-instruction accept, reject and withdraw**, next to V1. `tokenStandardPack.rules` holds
  each action's V1 rule, then its V2 rule. The V2 rules check what the V1 rules do, adapted to V2: a transfer's sender
  account is the caller's and the caller is its only actor, with `requestedAt` fresh and `executeBefore` ahead within
  a year; an answer's only actor is the caller. They expect the same registry disclosures as V1.
  `tokenStandardPolicy({ actions: ["transfer"] })` and `packs: [tokenStandardPack]` include V2 too. To keep V1 only,
  refuse `action.standard === "v2"` in `authorize`, or use `allowChoices(Object.values(TOKEN_WALLET_ACTIONS))`, which
  stays V1.
- **`allocationPack`** (`./server`, new export): opt-in rules for `allocation.allocate` (V1 and
  V2), `allocation.withdraw` (V1 and V2) and `allocation.execute` (V1). Allocating needs the caller to be the V1 leg's
  sender, or the V2 authorizer account's owner and only actor; `requestedAt` fresh; V1 `allocateBefore` and
  `settleBefore` ahead, within a year; V2 a `settlementDeadline`, when it has one, ahead within a year. No stricter
  than the standard: a V2 allocation without a `settlementDeadline` is allowed (the standard allows none), V1's
  `settleBefore` need not be after `allocateBefore` (a SHOULD there), and the V2 leg sides are bounded only by the
  token reader's own bound (100, canton-protocol's `MAX_TOKEN_LIST_LENGTH`). No default
  includes it, and `tokenStandardPolicy({ actions })` still throws for an allocation. Allocation cancels,
  allocation-instruction withdrawals and allocation requests stay refused.
- **The backend bounds an allocation's operation** by its `allocateBefore` (V1) or `settlementDeadline` (V2, when it
  has one; without one, only the `requestedAt` bound and the operation's TTL apply) and ends
  it before its `requestedAt` turns 24 hours old, as for a transfer; the refusals name the field ("The command's
  allocateBefore leaves no time to sign or approve it.", "The allocation's requestedAt is too old to sign or approve
  it.").
- **`describeCantonPrivySigningIntent` describes V2 transfers, V2 transfer-instruction answers and allocations**
  (were raw JSON): each V2 account's provider and ID, the `Actors`, and an allocation's settlement, deadlines and every
  leg. A V2 allocation's prompt says plainly when it has no settlement deadline (the tokens stay allocated until it is
  withdrawn or settled; a committed one cannot be withdrawn at all) and whether iterated settlement is enabled (a null
  `nextIterationFunding` disables it; any map, an empty one too, enables it), with the funding reserved for the next
  iteration.
- **Prepared transactions read back V2 and allocation commands by their interface**: the prepared-transaction reader
  (standalone signers, the organization ticket check, the Wallet Gateway driver) now knows the CIP-56 V2 transfer
  interfaces and the V1 and V2 allocation interfaces, as it knew the V1 transfer ones, so those commands reach their
  describers instead of showing as raw JSON under their interface's package ID.
- The organization actions, `bindingMatches` and the organization's wallet policy stay V1.

### Changed: `@fairmint/canton-protocol` 0.7.0; DA's real V2 allocations and allocation metadata

- **`@fairmint/canton-protocol` 0.7.0** (was 0.6.0, exact pin). Its token reader reads the CIP-56 V2
  iterated-settlement allocations DA's Utility Registry receives on DevNet (an automated market maker's
  `AllocationFactory_Allocate` with no transfer leg sides, `nextIterationFunding` and its own metadata), which read as
  null before and showed as raw JSON. `parseCantonTokenCommand` (re-exported) now returns an allocation's metadata:
  `meta` on V1 and V2 settlements, V1 transfer legs, V2 leg sides and the V2 allocation itself (additive). A V2
  allocation may have no leg sides when `nextIterationFunding` is not null (`{}` included), and funding amounts may be
  zero.
- **`allocationPack` allows such an allocation** with the same checks as any V2 allocation (the authorizer account's
  owner is the caller and its only actor, `requestedAt` fresh, a deadline, when there is one, ahead within a year): no
  stricter than the standard. The default policy still refuses every allocation.
- **The allocation prompts show every metadata entry** as its own line, key and value quoted
  (`Settlement metadata "<key>": "<value>"`, `Transfer leg metadata` (V1), `Leg 1 metadata` (V2),
  `Allocation metadata`); an allocation whose metadata adds up to more than 65,536 characters is refused
  (`INVALID_SIGNING_REQUEST`) rather than cut. A V1 settlement's `cip-112/extra-executors` entry (party IDs joined by
  `,`; a registry that implements token standard V2 treats them as executors too) also gets an `Extra executors` line
  and a mention next to the executor in the summary. A V2 allocation with no leg sides says so: "no transfer legs yet:
  its executor ... adds them at settlement, funded by the amount it reserves for the next iteration (listed below)",
  or that it reserves no funding (`{}`); zero amounts show as signed.

### Added: hashing scheme V4, with every external call shown before signing

- **`hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4"`** (Canton 3.6, a synchronizer on protocol version 36 or later)
  is accepted by `createCantonPrivyServer`, the signers (`signPreparedTransaction`, `submit`), the Wallet Gateway
  driver (only when `extraParams.hashingSchemeVersion` names it) and the organization ticket check.
  V2 stays the server default; V4 is opt-in. Under V4 the backend sends the operation's expiry as `maxRecordTime` and
  requires it in the transaction, exactly as under V3 (V4 hashes the metadata as V3 does). `CantonHashingScheme` and
  `CantonLedgerPort.prepareSubmission`'s input gain V4; a port of your own forwards `maxRecordTime` under V4 too.
- **External calls are read and shown.** A V4 transaction can carry the results of calls its exercises made to the
  participant's extension services, which the commands do not show. The backend reads every one from the bytes it
  hashed (canton-protocol's `decodePreparedTransaction`) and returns them in the prepared operation as
  `externalCalls` (new type `CantonPrivyExternalCall`: `extensionId`, `functionId`, and `config`, `input` and `output`
  as lowercase hex), signed in the binding token and checked again at `execute`. The signers and the organization
  ticket check read them from the transaction themselves (`CantonPrivyOrganizationTicketCheck.externalCalls`).
  `describeCantonPrivySigningIntent` shows each one after the commands (`External call i of n`, then its config,
  input and output), and says so in the summary; an app's describer cannot write a line labelled `External call`.
  More than 32 calls, or a value over 16,384 hex characters (an ID over 256), is refused, never shortened: at
  `prepare` (`-32603`, `submitted: false`), by the signers (`UNSUPPORTED_TRANSACTION`) and by the describer
  (`INVALID_SIGNING_REQUEST`). `externalCalls` is absent when there are none, so always under V2 and V3. A browser
  older than this release refuses a prepared operation that carries `externalCalls` (an unknown field), so it never
  signs one without showing it.
- `@fairmint/canton-protocol` 0.6.0 (was 0.4.0): 0.5.0's `decodePreparedTransaction` reads the external calls.
- `docs/signing-boundary.md` ("External calls"), `docs/wire-spec.md` ("External calls") and
  `docs/supported-versions.md` describe V4. Tests use Digital Asset's V4 vectors from a Canton 3.6.4 participant
  (`test/vectors/prepared-transactions.ts`).

### Added: the server's `externalCalls` option; V4 stays opt-in in the Wallet Gateway driver

- **`createCantonPrivyServer({ externalCalls })`** limits the external calls a V4 transaction may make, which a command
  policy cannot see (it runs before the participant prepares). `"refuse"` refuses a transaction that makes any;
  `{ allowExtensions: [...] }` refuses one that calls an extension not listed (by `extensionId`, exactly; an empty list
  refuses every call). Every call is checked, a child node's included. `prepare` refuses before anything is signed
  (`-32000`, `category: "not-allowed"`, `data.backendCode: "EXTERNAL_CALL_REFUSED"`, `submitted: false`; the client
  reads it as `POLICY_DENIED`), and `execute` checks again under the option in force then, before the replay claim.
  Neither answer quotes the call. Omitted, every call is allowed and shown, as before. Any other value is refused when
  the server is created (`INVALID_SIGNING_REQUEST`).
- **The Wallet Gateway driver no longer tries V4 when the gateway names no scheme**: it tries V3 then V2, as before
  V4 support. Pass `extraParams.hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4"` to sign a V4 transaction. The
  server default stays V2.
- `docs/supported-versions.md` ("V4 and external calls") says plainly that V4 needs protocol version 36 or later and
  that external calls currently need a dev-protocol synchronizer (`@canton-network/core-ledger-proto` 1.19.0 calls V4
  "development-protocol-only"; Digital Asset's external-call vectors were captured with dev-version support).
  `docs/wire-spec.md`, `docs/signing-boundary.md`, `docs/integration-guide.md` and `docs/ledger-clients.md` say the
  same and describe the option.

### Changed: the token reader and CNTN builders come from canton-protocol 0.6.0

- **`parseCantonTokenCommand`, `buildCntnRegistryCommand` and the token types are `@fairmint/canton-protocol`
  0.6.0's `./token-standard`**, re-exported from the root entry under the same names
  (`CNTN_TOKEN_ACTIONS`, `CantonTokenAction`, `CantonTokenCommand`, `CantonTokenCommandOf`, `CantonInstrumentId`,
  `BuildCntnRegistryCommandOptions`, `CantonRegistryChoiceContext`, `CntnRegistrySubmission`). The SDK's own copies
  are gone. `DEFAULT_TOKEN_ACTIONS` and `CantonTokenActionRequest` stay this SDK's. The dependency is pinned at 0.6.0
  (was 0.4.0).
- **`buildCntnRegistryCommand` needs `requestedAt`** for a transfer and a burn request (was: defaults to now). The
  builder reads no clock: pass `requestedAt: new Date()` when you build, just before you propose (Splice refuses a
  transfer whose `requestedAt` is over 24 hours old). A refusal is still `INVALID_SIGNING_REQUEST` (canton-protocol's
  `INVALID_INPUT`, rethrown by the SDK; the message never echoes the input).
- **The reader reads CIP-56 V2 and allocations.** `CantonTokenCommand` gains them: `transfer.accept`, `.reject` and
  `.withdraw` now carry `standard: "v1" | "v2"` (and V2 `actors`), a V2 `transfer` carries `actors`, `senderAccount`
  and `receiverAccount`, and `allocation.allocate`, `.withdraw` and `.execute` carry every argument they sign. A
  `switch` over `CantonTokenCommand` may need these cases. Times are also checked as calendar dates.
- **The organization actions stay V1.** A V2 transfer or transfer-instruction answer and every allocation are refused by
  the organization default. (The backend default now allows V2 transfers and answers, and `allocationPack` the
  allocations: see "Changed: the default token rules accept CIP-56 V2" above.) The backend also ends a V2 transfer's
  operation before its `requestedAt` turns 24 hours old, as for V1.
- **An organization's raw submission refuses more token commands.** A raw transaction proposal (`propose` with no
  `action`) is refused for any command that names a CIP-56 V1 or V2 transfer or allocation interface, a DA Utility
  Registry template or Splice's `LockedAmulet` (or one of their choices) in a form the reader does not read
  (`SUBMISSION_MISMATCH`), or that the reader reads as an action the organization does not declare (`POLICY_DENIED`:
  allocations, `lock.release`). V2 transfers and transfer-instruction answers were already refused by their choice
  names; CIP-56 allocations and `LockedAmulet` choices other than the owner's lock release (such as
  `LockedAmulet_UnlockV2`) went to the server's command policy like the app's own commands, and no longer do. Submit
  those through the backend with an app rule, not as organization raw submissions.
- The approval prompt's hidden-character class is canton-protocol's (`hasInvisibleCharacters`); the prompt keeps its
  own copy as a global pattern, since it rewrites each match as `\u{XXXX}`.

### Added: describers in the browser confirm queue

- **`createCantonPrivyConfirmQueue({ describers })`** passes the app's describers to
  `describeCantonPrivySigningIntent`, so the browser dialog shows an app's own choice with the app's prompt instead of
  raw JSON, as the server and the signers already do. Token-standard, Amulet and DA Utility Registry commands are never
  relabelled.

### Docs: what the user sees

- **`docs/signing-boundary.md` has a "What the user sees" section**: the whole approval prompt of a Canton Coin
  transfer (title, summary and every line), which lines come from the command, the registry's choice context and the
  submission, and what the prompt does not show (that `Amulet` is Canton Coin, the ledger effects, the hash, `readAs`).
  `test/unit/core/what-the-user-sees.test.ts` checks the page's text against `describeCantonPrivySigningIntent`. No
  API change.
- **A Canton Coin transfer fixture from DA's wallet-sdk 1.7.0** (`v1.transfer.amulet` in
  `test/fixtures/token-standard/da-wallet-sdk-1.7.0.json`): wallet-sdk's transfer of the instrument `Amulet` through
  Scan's transfer factory, with fake parties and a canned Scan answer. The current reader reads it as `transfer`, and
  the default policy allows it with its disclosed contracts.

## 0.2.0

### Changed: Daml value checks from canton-protocol 0.4.0

- **Contract IDs, amounts and command IDs are checked by `@fairmint/canton-protocol/daml`** (0.4.0) instead of the
  SDK's own patterns. Contract IDs must now be V1 as the Ledger API writes them (`00`, a 32-byte discriminator, a
  suffix of 0 to 94 bytes; the only version on DevNet and MainNet), where any lowercase hex was accepted before. Amounts
  are positive Daml `Numeric 10` values (`parseNumeric`), now also in Daml-LF's `100.` form. Command IDs are Daml-LF
  `LedgerString`s with no leading or trailing space, as before.

### Fixed: a user's canton wallet is created owned by the user

- **`pregenerateCantonPrivyUserWallet` creates the canton wallet with `wallets().create({ chain_type: "canton", owner:
{ user_id } })`** (with `additional_signers` for a `delegatedSigner`). Privy refuses `wallets` both on user creation
  and on `users().pregenerateWallets` (400 `invalid_data`, seen live on DevNet; its TEE wallet migration guide), so no
  user got a wallet. An unknown email's user is created without wallets first.
- The creation's idempotency key (`stableId("privy_user_wallet", ...)`, in docs/wire-spec.md and the stable-ID
  vectors) is derived from the user and the requested signer and override: a retry after a lost answer is the same
  request at Privy. The created wallet counts as the user's even before Privy's listing names it, and another wallet
  the listing names next to it is `STATE_CONFLICT` (two wallets), never returned in its place.
- The user's wallets are listed with archived ones (`include_archived`): an archived wallet Privy still keeps among the
  linked accounts is no longer taken for the user's wallet. A user whose only canton wallets are archived is
  `WALLET_OWNERSHIP_MISMATCH` (restore the wallet in Privy), never given a replacement: a new key is a new party, and
  the browser's `userWallet` would still find the archived wallet among the linked accounts. The same rule as for
  managed wallets.
- `PrivyNodeClient`'s `users()` no longer lists `pregenerateWallets`. The test fake Privy refuses wallets on user
  creation and on pregeneration, as DevNet does.

### Fixed: archive and key-only key quorums against live Privy

- **`archivePrivyCantonWallet` sends an empty JSON body**: without one Privy answers 415 (seen live on DevNet, as for
  an intent reject), so no archive went through.
- **`createPrivyKeyQuorum` omits `user_ids` for a quorum of keys only** (was `user_ids: []`, which Privy answered with
  400 on DevNet).
- The test fake Privy now refuses both requests the way DevNet does.

### Changed: dependency upgrades

- The devnet-reference example and the demo use `@fairmint/canton-node-sdk` 0.0.308 (was 0.0.301), which speaks the
  Ledger JSON API 3.7 only and depends on canton-protocol 0.4.0. The example's adapter needed no change: it forwards
  the SDK's own Ledger JSON API requests, which already send `eventFormat` and read `/v2/updates`. The demo pins
  `@canton-network/core-ledger-proto` 1.19.0 and `core-tx-hashing` 2.0.0 (was 1.17.0 and 1.2.0), the versions
  canton-protocol pins; its simulated topology encoder takes `TopologyTransaction` from core-ledger-proto 1.19.0's
  `v30_topology`. DA's `@canton-network/wallet-sdk` 1.7.0 (the latest) still pins
  core-tx-hashing 1.2.0 and core-ledger-proto 1.17.0, so the demo and the example install those copies beside it.
- Dev dependency `@canton-network/core-tx-visualizer` 2.0.0 (was 1.18.0), so one copy of core-ledger-proto and of
  core-tx-hashing installs. The tests' topology multi-hash oracle now comes from core-tx-hashing (core-tx-visualizer
  2.0.0 dropped it).

### Changed: transactions read back through canton-protocol 0.3.1

- **Prepared transactions are read back with `@fairmint/canton-protocol` 0.3.1's `decodePreparedTransaction`** (was
  this SDK's own protobuf reader). The organization-ticket check, the signers and the Wallet Gateway driver read the same
  commands, registry contracts and metadata as before, with the same refusals (1 to 8 root creates and exercises; a
  fetch or rollback root, a value that cannot be read or a command deeper than the backend accepts is refused).
- **Numerics are shown and returned exactly as the transaction writes them** (`100.0000000000`, was `100`): in a
  ticket's and a signing intent's commands, in token-wallet amounts and in descriptions (`Amount: 100.0000000000`).
  The same number; the Ledger JSON API writes them the same way.
- **`@canton-network/core-ledger-proto` is no longer a runtime dependency**: canton-protocol brings it, at the
  version it pins. No built module imports a `@canton-network` package
  (`scripts/check-entry-boundaries.mjs` refuses every one).
- **Hashing schemes stay V2 and V3.** canton-protocol 0.3.0 also hashes V4 (Canton 3.6), whose transactions can carry
  external calls the SDK does not yet show; the server, the signers and the ticket check keep refusing it, now from
  one list (`src/internal/hashing-schemes.ts`).
- `@fairmint/canton-protocol` 0.3.1 (was 0.2.1) also brings 0.3.0's changes to the hashes the SDK recomputes:
  core-tx-hashing 2.0.0 (V2 and V3 hashes unchanged) and `computeTopologyMultiHash` without a 64-transaction cap
  (Canton has none).

### Fixed: live checks on DevNet (30 November 2026)

Organization wallets ran end to end on Privy's dev app and Canton DevNet:
party allocation, 1-of-n and 2-of-2 transactions, a signers change and an organization accepting a CNTN mint offer. The
README's organization section lists what was verified ("Verified on DevNet").

- **Every organization approval that met its threshold was refused as superseded** (`STATE_CONFLICT`): Privy names an
  intent's members without `did:privy:` (`authorization_details[].members[].user_id`) while the key quorum's
  `user_ids` carry it, and the SDK compared them exactly, counting no approval. Privy user IDs are now compared with and
  without that exact prefix as one wherever members or approvers meet the quorum: the approval count before a signed
  intent executes, the signers-change quorum comparison, the wallet-open owner check, the
  approval users and `createPrivyNodeOrganizationQuorum`'s resume. A signer who is not a current member still never
  counts, and a quorum naming one user in both forms is refused (`INVALID_SIGNING_REQUEST`). The signers digest an
  organization operation keeps is unchanged (over the IDs as the app declares them), so an operation prepared before
  this fix is not closed as superseded on upgrade.
- **Approvals are read in Privy's live shape**: one entry `{ threshold, members, display_name }` with no
  `threshold_met` and no `key_quorum_id`, members `{ type: "user", user_id, signed_at }`. A `signed_at` that is `null`
  or absent is unsigned alike, and the owner quorum's approvals are counted from `signed_at` only, never from a
  `threshold_met`. The tests' fake Privy now answers this shape.
- **`rejectIntent` (`/privy-node`) always failed with HTTP 415**: `@privy-io/node` 0.42's `intents.reject` posts no
  body, which Privy refuses. The adapter now sends an empty JSON body. A 415 from Privy is reported as a request-shape
  error (`INVALID_SIGNING_REQUEST`, category `schema`, outcome `not-submitted`, not retryable), never as transient.
  The 415 was seen live (3 of 3); the reject with a JSON body ran live on 10 December 2026 (`reject-body` in
  `scripts/live-privy-checks.ts`): answered and read `rejected`.
- **Privy policy refusals are `PRIVY_POLICY_DENIED`** (the reserved code): a synchronous raw sign Privy answers with
  400, and an organization's raw-sign intent that ends `failed` with `action_result.status_code` 400 (Privy enforces a
  wallet's `policy_ids` on canton raw signing). Not retryable, nothing was signed; `safeContext.privyStatus` is 400.
  `PrivyRawSignIntentRecord` gains the optional `actionStatusCode`. A provider reports it as -32000 with
  `backendCode: "PRIVY_POLICY_DENIED"` and `category: "not-allowed"`.
- **No intent expiry beyond 72 hours.** Privy honoured 24 and 72 hours exactly and refused 7 and 30 days with 400.
  `organization.maxPartyTtlMs` and a party proposal's `ttlMs` (was up to 7 days) and a signers proposal's `ttlMs` (was
  up to 7 days) are now at most 72 hours. The `/privy-node` adapter refuses an intent expiry more than 72 hours and 30
  seconds away before any request (the 30 seconds absorb a proposal's expiry set on a clock a little ahead of the
  adapter's: the backend's for a party proposal, or the app's `now`), and reports a 400 on an intent's creation as
  `INVALID_SIGNING_REQUEST` (nothing was created).
- **`createPrivyNodeOrganizationQuorum` failed for a `policyName` of 51 to 100 characters**: it reused the name for the
  policy's rule, which Privy caps at 50. The rule name is now `policyName` shortened to 50 characters, or the new
  optional `policyRuleName` (at most 50).

### Ledger-neutral core

- **Breaking: `/node-sdk` is gone.** The package depends on no Canton client: no `@fairmint/canton-node-sdk` peer,
  devDependency, entry or compatibility script.
- **`createCantonPrivyServer({ ledgerApi, userId })`**: pass any Ledger JSON API client with a `request` method. DA's
  `LedgerProvider` (`@canton-network/wallet-sdk`) fits as it is; `createLedgerApiFetch({ url, token })` is the built-in
  one. The server builds its ledger and party ports over it; `ledger` or `parties` replaces one of them, and
  `parties: false` turns onboarding off. `identityProviderId` is optional.
- **Breaking: `CantonPrivyServerOptions` is a union the compiler checks**: `{ ledgerApi, userId, identityProviderId? }`
  with at most one of `ledger` and `parties`, or `{ ledger, parties? }` with no `ledgerApi`, `userId` or
  `identityProviderId`. Any other shape is a type error, not only a runtime one; the runtime check stays for JavaScript
  callers.
- **Breaking: a `prepare` that sends the old single `command`** is refused by the ordinary parameter check (-32602,
  `submitted: false`), with no message about reloading the page. `PROTOCOL_VERSION` stays 1.
- **`CantonLedgerPortError` and `isCantonLedgerPortError`** (`/server`): what a transport or port throws (`status`,
  Canton's error fields, `outcomeUnknown`). The built-in ports map anything a transport throws into one, including
  DA's bare Canton error bodies.
- **The default synchronizer is asked for the acting party** (`/v2/state/connected-synchronizers?party=`); onboarding
  asks without a party. `CantonLedgerPort.connectedSynchronizers` takes `{ partyId?, signal? }`.
- **Breaking: `CantonLedgerPort.prepareSubmission` takes `commands`** (1 to `MAX_COMMANDS_PER_SUBMISSION`, 8), and
  `Cip103Command` is an exactly-one-of union of the four command kinds.
- The party directory (bounded, cached `GET /v2/parties` scan) is the SDK's own, typed with canton-protocol's party
  answers.
- The boundary check walks each entry's import graph and refuses any Canton client and any `@canton-network` package
  but `core-ledger-proto` (server and browser only).
- **Breaking: the ledger error classifier reads only `CantonLedgerPortError`.** It prefers Canton's numeric
  `errorCategory` and `definiteAnswer` over error IDs and HTTP status, so DA `LedgerProvider` errors with no status are
  classified correctly. Error class names (`TimeoutError`, `NetworkError`, `ValidationError`,
  `UnknownMutationOutcomeError`) are no longer read: a custom port signals an unknown mutation outcome with
  `outcomeUnknown: true`.
- **A retried execute that the participant deduplicates (`DUPLICATE_COMMAND`) answers `executed`** with the earlier
  attempt's `updateId` when the built-in port finds that attempt's successful completion in `/v2/commands/completions`
  (by `submissionId`, from the ledger end read before the execute). Otherwise it answers `LEDGER_OUTCOME_UNKNOWN`
  (-32002). The execute is never resubmitted.
- **The CIP-0103 provider follows DA's dApp API**: typed `request<M>()` and events (`Cip103RpcMethods`,
  `Cip103ProviderEvents`, the same names and shapes as DA's `RpcTypes`). It is assignable to DA's `Provider<RpcTypes>`
  with no glue, so dapp-sdk, wallet-sdk, node-sdk or any CIP-0103 client can use it.
- **`prepareExecute`** answers `null` and reports through `txChanged` (`pending`, `signed`, `executed`, or `failed` with
  its CIP-0103 `error`). It uses the same prepare, binding token and execute path, so a transaction still executes at
  most once.
- **Breaking: `prepareExecute` and `prepareExecuteAndWait` take 1 to `MAX_COMMANDS_PER_SUBMISSION` (8) commands** as one
  transaction, and the wire `prepare` op takes `commands` instead of `command`. A raw organization submission carries 1
  to 8 commands too (see Privy capabilities); an organization action proposal carries exactly one.
- **A second approval request waits in line instead of being refused.** Up to `CIP103_MAX_QUEUED_REQUESTS` (8) wait;
  one more is -32005 with `submitted: false`; a disconnect refuses what waits (4900).
- **`ledgerApi` accepts `query`** (`{}`, `limit`, `stream_idle_timeout_ms`) and refuses `path` with a clear 4200. The
  backend serves `POST /v2/updates` and rebuilds every read's event filter for the caller's party: `filtersForAnyParty`
  becomes the caller's filter, and another party's filter is still refused.
- **Breaking: `txChanged`, `accountsChanged` and `messageSignature` are events only** (4200 as methods). Failed
  `txChanged` and `messageSignature` events carry `error`.
- **`CantonPrivyPolicy` documents its evaluation order**: `writes`, `account`, `organization.actor`, then `party.allow` /
  `party.allocate`, then `commands`. The first refusal ends the request, deny is the default, a throw is a deny, and an
  account marked `organization: true` writes only as an organization.
- **`onError` events carry `decisions`**, the policy decision trace (`CantonPrivyPolicyDecision { step, allowed, code?,
reason? }`), whenever a policy step refused the request. The trace holds no caller, account, command, token, key or
  hook error.
- **`cantonPrivyReplayStoreContract(makeStore, { describe, it, expect })`** (`/server`): the replay-store conformance kit
  for any test framework. It checks claim-once, a single winner among concurrent claims (also across instances),
  `isClaimed`, and -32002 for a replayed submission or a store that fails to answer.
- `examples/devnet-reference/replay/`: durable replay-store recipes for Postgres (primary-key insert; a unique violation
  means already claimed) and Redis (`SET NX`, no expiry). Each passes the kit on pg-mem and ioredis-mock.
- **`createCantonPrivyProviderAdapter({ session, providerId?, name?, icon? })`** (`/browser`) makes the Privy wallet a
  DA dapp-sdk wallet: `sdk.init({ additionalAdapters: [createCantonPrivyProviderAdapter({ session, name: "Privy" })] })`,
  then `sdk.connect()` and `sdk.prepareExecuteAndWait(...)`. It is structurally dapp-sdk 1.10's `ProviderAdapter` and
  imports nothing from DA. Before connect, anything but `connect`, `isConnected` and `disconnect` is refused 4900 with
  `data.submitted: false`; `teardown()` never disconnects or disposes the session. New types `CantonPrivySessionLike`,
  `CantonPrivyProviderAdapterOptions`, `Cip103ProviderAdapter`, `Cip103ProviderAdapterInfo`, `Cip103AdapterProvider`.
- `examples/dapp-sdk-browser`: a Vite page that uses DA's dapp-sdk 1.10.0 with the user's Privy `canton` wallet, against
  `examples/devnet-reference`.
- `examples/devnet-reference`: one DevNet reference backend whose `/api/canton` route is `createCantonPrivyServer`.
  `LEDGER_CLIENT` wires it to DA's wallet-sdk `LedgerProvider` (passed as `ledgerApi` with no glue) or to
  canton-node-sdk 0.0.301 through a 20-line example adapter; CI checks that the two wirings differ only in `ledgerApi`.
  Its page (Vite, `@privy-io/react-auth`) covers Privy login, party allocation, the DevNet tap, token-standard CC send
  and accept, and a non-CC choice slot, each signed by the user's Privy wallet after the page's approval dialog.
  `scripts/record-evidence.ts` confirms each step's update on the ledger (and Scan) and writes `evidence.json` without
  signing anything.
- CI: an `examples-typecheck` job (every example against its pinned dependencies, plus the replay recipes' tests) and
  an opt-in `devnet-reference-localnet` job (LocalNet through `@fairmint/canton-dev-tools`, a headless smoke on both
  wirings).
- Docs: `docs/ledger-clients.md`, `docs/cip-0103.md`, `docs/replay-stores.md` and `docs/devnet-funding.md`.
- The built-in party port also confirms a 400 `INVALID_ARGUMENT` from `/v2/parties/external/allocate` through the
  party lookup (`already-existed` when the party is there, hosted here; else the error stands): Canton's
  `allocateExternalParty` rewrites `EXTERNAL_PARTY_ALREADY_EXISTS` into it, so a repeated allocation never answered
  409 there.
- `examples/devnet-reference`: a party step's evidence row now carries an update ID, the topology transaction that
  hosted the party (`scripts/topology-update.ts`: `POST /v2/updates` with the party's participant-authorization
  topology events only, paged and bounded, through either wiring); the recorder confirms a party only with it.
- `examples/devnet-reference`: `npm run smoke:localnet` runs the backend against a real participant on both wirings with
  a local Ed25519 key: external party allocation (and the repeated allocation, `already-existed`), its topology
  update, the party's synchronizers, a DevNet tap through `prepare` and `execute`, the same execute on a second
  instance (refused by the ledger's deduplication) and a lost execute answer resolved from `/v2/commands/completions`.
  The opt-in `devnet-reference-localnet` job runs it, keeps its output as an artifact, and reaches Scan and the
  registry at `scan.localhost:4000`. Every step passed on both wirings on LocalNet (CI run 46712740124, 1 December
  2026).
- Disclosed contracts may carry a token-standard registry's optional `debugPackageName`, `debugPayload` and `debugCreatedAt` (what DA's wallet-sdk passes through from a choice context, the DevNet tap's included). They are accepted and dropped, never sent to the ledger or shown in an approval; any other unknown key is still refused. Found by the first LocalNet run, where every wallet-sdk tap was refused as `disclosedContracts is invalid`.

### Protocol and semantics

- **A party hint with leading or trailing whitespace is refused, never trimmed** (`INVALID_SIGNING_REQUEST`, "partyHint
  must not start or end with whitespace"): in user and managed onboarding and `deriveCantonPrivyPartyId`, which trimmed
  it before. Trim what the user typed in your form. canton-protocol keeps a hint as given, so the SDK and canton-protocol
  now derive the same party ID from the same hint, or the SDK refuses it. `validateCantonPrivyPartyHint` no longer trims
  either (a stray space is `charset`), and the browser session's `create` and `choose` take a hint exactly as given.
  Whitespace alone is still "partyHint is invalid". Spaces inside a hint are unchanged. A party made elsewhere whose
  hint has surrounding whitespace is still listed, but the session's `choose` refuses it with the new reason
  `unsupported-hint` (it does not throw), and `load({ recoverPreferred: true })` does not restore it (the session stays
  at the party picker).
- `docs/token-standard.md` no longer names particular registries beyond the two the SDK ships rules for.

- **`@fairmint/canton-protocol` 0.2.0** (was 0.1.0), and the SDK's own copies of what it now provides are gone:
  - no placeholder hashes: a malformed participant hash or multi-hash is left out of canton-protocol's check (its
    `hash` and `multiHash` are optional), so the transaction or topology is still read and bound to the request, then
    refused as a mismatch;
  - a managed party's hint is checked with `assertPartyHint` (it was a party ID built on a placeholder fingerprint);
  - `signMessage` signatures are verified with canton-protocol's `verifyEd25519Signature` (the SDK's own WebCrypto
    copy is gone; a platform without Ed25519 still answers "not valid");
  - one reader of Privy's signing answers (`{ signature }`, `data`, bytes, hex with or without `0x`, base64), strings
    through canton-protocol's `decodeEd25519Signature`; the browser's separate `0x`-hex reader is gone;
  - base64 input is canonical only: trailing bits that do not round-trip, or padding that does not complete the last
    quantum, are refused (`INVALID_SIGNING_REQUEST`);
  - token rules read party IDs by canton-protocol's `parsePartyId` (at most 255 characters, ASCII spaces allowed in
    the hint, the namespace still lowercase hex): a managed party whose hint holds a space now passes them;
  - the backend's hashing schemes are canton-protocol's `HASHING_SCHEMES`;
  - `listParties` reads discovery failures as canton-protocol's `ExternalPartyDiscoveryError`.

- Disclosed contracts are checked by default. A command rule names the templates its command may disclose
  (`disclosed`); `allowChoices` and `tokenStandardPolicy` refuse any other disclosed contract, or one without a
  `templateId`, before the ledger with `DISCLOSED_CONTRACT_REFUSED` (`submitted: false`). Package-id references match
  on `Module:Entity`. The default registry actions (transfer, transfer accept/reject/withdraw, mint offer accept, burn
  request) expect the choice-context templates of Canton Coin's registry and the DA Utility Registry
  (`AMULET_REGISTRY_DISCLOSURES`, `DA_UTILITY_REGISTRY_DISCLOSURES`); the other default actions expect none.
- `tokenStandardPolicy({ disclosedContracts })` (and `cantonPrivyOrganizationTokenActions(...).commandPolicy`) take the
  app's own disclosure decision. It replaces the rule-level check and receives it as a third argument
  (`CantonDisclosedContractsHook`, `CantonDisclosedContractsDefaults`); the list it returns becomes
  `replaceDisclosedContracts`, and a throw or an invalid list refuses with `DISCLOSED_CONTRACT_REFUSED`.
- An organization's `execute` refused by the command policy (4100) now carries the policy's `backendCode`.
- Command rules take `describe(argument)`, returning a `CantonPrivyApprovalPrompt`, so a rule list doubles as describers.
- `describeCantonPrivySigningIntent` takes `describers` (`CantonChoiceDescriber`: `templateId` as `#name:Module:Entity`
  or `{ packageId, module, entity }`, `choice`, `describe(argument)`). They describe only exercise choices the SDK would
  show raw; token actions, Splice and DA Utility Registry modules and token-standard interface choices are reserved, so
  an app cannot relabel a token transfer. A describer that throws or returns an invalid prompt is ignored (raw JSON).
  App detail labels are ASCII words and must not start with a label the SDK writes itself.
- A transaction of 2 to 8 commands is described one section per command, in order (`Command i of n`), replacing the
  single raw `Commands` line. More than 8 commands is refused with `INVALID_SIGNING_REQUEST` (not submitted).
- The prepared-transaction reader (`readPreparedCommands`, internal) reads one command per root node, in order, 1 to 8,
  with known contracts and metadata; no root, more than 8, or a fetch or rollback root is refused. The organization
  ticket check returns every command (1 to 8, see Privy capabilities), never cut to its first.
- Token-standard fixtures generated from DA wallet-sdk 1.7.0 (core-token-standard-service 2.4.0: CIP-56 V1 and V2
  transfers, instruction accept/reject/withdraw, allocations) and node-sdk 0.0.301 (its 11 token-wallet actions), with
  disclosed contracts and choice context, all ids fake (`npm run fixtures:token-standard`, `-- --check` fails on
  drift). Neither package becomes a dependency. V2 and allocation reads are `it.todo` until the reader moves to
  canton-protocol `./token-standard`.
- `./server`: `CantonRulePack` (branded: only the SDK's packs typecheck) and the named packs `tokenStandardPack`
  (transfer, transfer.accept/reject/withdraw), `cntnRegistryPack` (mintOffer.accept/reject, burn.request/cancel,
  preapproval.create/remove) and `amuletPack` (lock.release). `DEFAULT_TOKEN_ACTIONS` is exactly the three, in that
  order; the organization default stays `CNTN_TOKEN_ACTIONS`. `tokenStandardPolicy({ packs })` without `actions` allows
  the packs' actions only (`packs: [tokenStandardPack]` is transfers only); with `actions`, their union; anything but the SDK's packs throws
  `INVALID_SIGNING_REQUEST`. `allocationPack` and `amuletDevNetTapPack` follow the reader move.
- `docs/token-standard.md`: the token actions and their standard choices, packs and defaults, disclosed-contract
  expectations per action, burn policy, app rules (`allowChoices`), app describers, and the app-side fetch of a
  registry's choice context and disclosed contracts.
- `examples/daml`: the non-Canton-Coin example package `canton-privy-note` 0.1.0 (template `Note`, consuming choice
  `Note_Edit`, package id `133bc832…f550` in `package-id`), `build.sh` (fails when a rebuild gives another id),
  `upload.mjs <dar>` for a Ledger JSON API, and `note-policy.ts`: `allowChoices` rules with `allows`, `describe` and
  `disclosed: []`, tested in `test/unit/examples/note.test.ts`. The DAR is not committed: CI builds it (artifact
  `canton-privy-note-dar` on pull requests) and each release attaches it to the GitHub release.
- `docs/signing-boundary.md`: hostile-browser model, what the backend recomputes and checks, what a signature does and
  does not authorize, disclosed contracts, known limits, and the grant's M1 negative tests by file and test name.

### Privy capabilities

Breaking, no aliases. `/server`: `server.organization(spec)` is one `propose`/`status`/`approve`/`reject` for every
proposal (removed: `proposeTransaction`, `prepareTransaction`, `openIntent`, `resumeTransaction`, `approveTransaction`,
`rejectTransaction`, `proposeParty`, `resumeParty`, `approveParty`, `rejectParty`, `proposeSigners`, `approveSigners`,
`resumeSigners`, `rejectSigners`, their options types, `CantonPrivyOrganizationDraft`,
`CantonPrivyOrganizationPartyStatus`, `CantonPrivyOrganizationSignersStatus`, `CantonPrivyOrganizationSigners`);
`server.serverWallet(spec)` and `server.organization({ wallet })` take new specs (below). Synchronous key-quorum
signing is removed: a key-quorum wallet signs only through approved proposals, so `PrivyKeyQuorumApprovals`, the
`approvals` option and the adapter's `rawSign` `quorum` input are gone. `/privy-node`: `createPrivyNodeServerWalletAdapter` and `PrivyNodeServerWalletAdapterOptions` are
gone (use `privyServerWallets`). Stored tickets gain `kind` and `version: 1`.

**`/privy-node`**

- `privyServerWallets(client, { authorizationKey, appId? })` is the server's `privy` option. The app's authorization key
  is passed once (`CantonPrivyAuthorizationKey`: a base64 PKCS#8 P-256 key, or `{ sign, publicKeyDer }` for a KMS,
  which signs a fixed probe once to prove it holds `publicKeyDer`); anything else is `AUTHORIZATION_KEY_UNAVAILABLE`.
- `verifyPrivyRequest({ client, accessToken?, identityToken? })`, a server's `authenticate`: verifies both tokens,
  requires one user (compared canonically, without `did:privy:`) and reads the user's Canton wallets. Returns
  `{ subject, identity }` or null.
- `verifyPrivyWebhook({ client, signingSecret?, payload, headers })`: svix headers read case-insensitively; missing,
  repeated or refused is `WEBHOOK_INVALID` without the payload or a header; events narrowed to intent events, wallet
  events or `{ type: "other" }`.
- `createPrivyKeyQuorum`, `createPrivyCantonPolicy` (ALLOW `*`, DENY `exportPrivateKey`, idempotent by name and owner)
  and `createPrivyNodeOrganizationQuorum` over both (now with key members and `includeAppKey`; its policy is found by
  name and owner). Privy's answers are checked exactly.
- `pregenerateCantonPrivyUserWallet`, `resolvePrivyUserIds` and `listPrivyCantonWallets` prepare users before they sign
  in; `archivePrivyCantonWallet({ client, owner, walletId })` archives a `canton` wallet (`owner` required:
  `{ authorizationKey }` or `{ anyOwner: true }`; idempotent).
- `createPrivyCantonSigner({ client, authorizationKey, wallet, policy, participantId? })`: a standalone signer for any
  Canton client, a `@fairmint/canton-protocol/signature` `CantonExternalSigner` (canton-protocol 0.2.0; its
  `CantonExternalSigner`, `CantonPublicKey`, `SignPreparedTransactionRequest` and `SignTopologyRequest` are re-exported,
  replacing `CantonSignPreparedTransactionInput`, `CantonSignTopologyInput`, `CantonPreparedTransactionExpectation` and
  `CantonTopologyExpectation`; `hashingSchemeVersion` is typed `HashingScheme`). Every signature recomputes the hash from the
  bytes, binds the transaction to the expected party (and a topology to `participantId`), reads the commands back
  (never signs blind), asks `policy`, signs through Privy and verifies the signature. A single-key wallet returns a
  `CantonPrivySigner` (with `submit(sdk, options)` over DA's wallet SDK, signing only under `options.hashingSchemeVersion`,
  V2 by default: an answer under another scheme is refused, not submitted); a key-quorum wallet a `CantonPrivyQuorumSigner`
  whose signatures are pending intents, returned only when their approvals meet the wallet's current owner quorum.
- `privySigningDriverMethods(...)`: a Wallet Gateway signing driver's nine methods, structurally
  `@canton-network/core-signing-lib` 1.18's `Methods` (type-tested). `getKeys` refuses rather than answer a partial list.
  An `extraParams.hashingSchemeVersion` it does not know is refused (`INVALID_SIGNING_REQUEST`), never read as unset.
  A topology's party is read with `@fairmint/canton-protocol` 0.2.1's `decodePartyToParticipantTransaction` (the
  driver's own protobuf walk is gone) before the strict `verifyPartyOnboardingTopology` check; an
  `extraParams.partyId` that is not that party is refused (`INVALID_SIGNING_REQUEST`) before Privy.
- `exportPrivyCantonKey({ client, appId, authorizationKey, walletId, recipient })` returns a wallet's key
  HPKE-encrypted to the caller's P-256 recipient (`PRIVY_KEY_EXPORT_HPKE_SUITE`), never decrypting it.
- `PrivyNodeClient` is split per service and covers wallets, key quorums, intents (including the change intents and
  `_authorize`), policies, users, utils and webhooks; a `PrivyClient` 0.42 satisfies it. `/privy-node` now reaches the
  prepared-transaction stack (`scripts/check-entry-boundaries.mjs`).
- Privy failures read only Privy's status, a listed error code and `Retry-After`: MFA codes are `PRIVY_MFA_REQUIRED` /
  `PRIVY_MFA_FAILED`, `policy_violation` `PRIVY_POLICY_DENIED`, 429 `PRIVY_RATE_LIMITED` (retryable, `retryAfterMs` at
  most one hour; was `PRIVY_UNAVAILABLE`). `safeContext.privyCode` names a listed code.

**`/server`: server and delegated wallets**

- `server.serverWallet({ resourceKey, policy, auth, networkId?, displayName?, additionalSignerIds? })`: `auth` is the
  caller the server's policy sees (was each call's `caller`); the key comes from the `privy` option, so the spec takes no
  `kind`, `authorizationKey` or `keyQuorum`. `onboard({ partyHint?, create? })` (`create` replaces `allowCreate`;
  without `partyHint` the key's party is recovered or a hint suggested); `provider({ partyId })` (no `approvals`).
  Unknown fields and another `networkId` are refused.
- Delegated wallets: `serverWallet({ kind: "delegated", userId, address, signer: { keyQuorumId, policyIds? }, policy,
auth })`, the user's own wallet the app's key quorum may sign for, checked exactly before anything is signed (owner,
  address, signer present `SIGNER_NOT_GRANTED`, override policy `WALLET_POLICY_MISMATCH`, exported/imported/derived/
  archived key `WALLET_OWNERSHIP_MISMATCH`). Never created. `CantonPrivyWalletKind` gains `"delegated"`.
- `server.serverWallet(spec).signer()`: the same wallet as a `CantonPrivySigner`, behind the server's `policy.account`
  and `policy.commands` (as the spec's `auth`) and then the spec's policy.

**`/server`: organizations**

- The spec is `{ wallet, partyId?, actions?, auth? }`. `wallet` is a `CantonPrivyOrganizationWalletSpec`
  (`{ resourceKey, policy, keyQuorum, networkId?, displayName?, additionalSignerIds? }`); `auth` is the caller acting
  now, typed as the server's caller (`CantonPrivyServer.organization(spec: CantonPrivyOrganizationSpec<TCaller>)`, and
  likewise `serverWallet(spec: CantonPrivyServerWalletSpec<TCaller>)`); `actions` the declared token actions (default
  `CNTN_TOKEN_ACTIONS`; only CNTN today).
- **Breaking: signer policy through the actor hook.** The spec's `authorizeSigners` and `authorizeChange` are removed
  (no alias). Signers and change proposals are judged by the server's `policy.organization.actor`, deny by default,
  before any Privy write: `CantonPrivyOrganizationActorInput` is a union by `kind` of `transaction` / `party`
  (`CantonPrivyOrganizationOperationActorInput`), `signers` (`CantonPrivyOrganizationSignersActorInput`: `walletId`,
  `account?` when the spec names `partyId`, `from` and `to` as `CantonPrivyOrganizationSignerSet` `{ userIds,
publicKeysDer, threshold }`) and `change` (`CantonPrivyOrganizationChangeActorInput`: `from`, `change`,
  `recovered?`), each with `caller` and, on `approve`, `approver` (`{ kind: "authorization-key" } | { kind: "user",
userId, credential: "token" | "signature" }`, never the token or signature). Signers and change actions are
  `CantonPrivyOrganizationChangeAction` (`propose`, `approve`, `reject`, `resume`). They need the server's
  `organization` option and the spec's `auth` (a function `auth` also needs `partyId`), else
  `INVALID_SIGNING_REQUEST` before the hook or Privy; a refusal or throw is `MANAGED_POLICY_DENIED`. The SDK enforces
  no signer policy; the docs and the type's comment discourage a single signer as a disaster-recovery risk.
  `CantonPrivyOrganizationSignersAction` and the old `/server` signers and change actor input types are gone;
  `CantonPrivyOrganizationApprover`, `CantonPrivyOrganizationSignerSet` and `CantonPrivyOrganizationChange` are
  defined once in `src/core/organization-types.ts` (still exported from `/server`). Every user ID the hook receives (a
  signer set's `userIds`, `approver.userId`) is a Privy user ID without `did:privy:`, whichever form the app declares.
  A signers or change `approvalRequest` asks no hook and needs neither `auth` nor the server's actor hook. The
  README's organization-server example branches on `kind`: one hook now also judges signers and wallet changes.
  **Upgrading:** a hook that does not branch on `kind` (for example `({ caller }) => isMember(caller)`) now also lets
  every member propose and approve signer changes and wallet owner or policy changes, a single-signer `to` included;
  return false for `signers` and `change` unless you mean it. `canonicalPrivyUserId` is exported from the root entry,
  so the caller's user ID compares in the hook's form (only the exact, case-sensitive `did:privy:` prefix is removed);
  the demo and the organization-approvals example use it.
- **Raw organization submissions of 1 to 8 commands, end to end.** The backend's organization `prepare` no longer
  refuses more than one command; its binding state keeps `commands` (1 to 8, in order) and the organization execute
  asks the command policy about all of them again. `propose({ kind: "transaction" })` without `action` takes
  `submission.commands: readonly [Cip103Command, ...Cip103Command[]]` (nine or more `INVALID_SIGNING_REQUEST`; a CNTN
  token command among them `POLICY_DENIED` or `SUBMISSION_MISMATCH`). Action proposals stay exactly one command.
  `verifyCantonPrivyOrganizationTicket` (`/browser`) returns every command as `commands` (replacing `command`), and
  `tokenWalletCommand` only for a transaction of exactly one token-wallet command.
- **Breaking: `QUORUM_APPROVALS_INSUFFICIENT` removed.** Nothing raised it since synchronous quorum approvals were
  removed; the error code, its provider mappings and its README mention are gone.
- `propose` takes `kind: "transaction"` (a token action, `CantonTokenActionRequest`, with the one command the app's
  builder made, read back and matched to the action and party, else `SUBMISSION_MISMATCH`; or a raw submission of 1
  to 8 commands judged by the command policy), `"party"`, `"signers"` (`to: { userIds, publicKeysDer?, threshold }`) or `"change"` (the
  wallet's owner with `confirmOwnerChange: true`, its additional signers, a policy or one rule, through Privy's change
  intents; checked against the quorum and policies Privy holds first). Approval windows follow the action
  (`deadline({ type, executeBefore? })` for transfers and burns; an offer's own deadline for accepts and rejects) and
  are capped at 24 hours for a transaction, 72 for the rest.
- `status`, `approve` and `reject` answer `{ state: "pending", approvals, required, expiresAtMs }`,
  `{ state: "executed", kind, ... }` or a final `{ state: "rejected" | "expired" | "failed", code }`, returned instead of
  thrown. Approvals count the current members canonically; a proposal opened under replaced signers is closed
  (`STATE_CONFLICT`).
- `approve(ticket, approval)` takes `{ authorizationKey: true }`, `{ userId, jwt, mfaToken? }` or
  `{ userId, signature, timestamp }`, the signature over `approvalRequest(ticket)`; Privy's answer must show the named
  member signed (`SIGNER_PARTY_MISMATCH` for a token, `APPROVAL_ATTRIBUTION_MISMATCH` for a signature, below), and a
  member who already signed is `STATE_CONFLICT`.
  `policy.organization.actor` receives `approver` on `approve` (wire op `approver` field).
- A token approval is bound to its member before the actor hook or Privy is asked: the adapter's new
  `verifyUserJwt` (`utils().auth().verifyAccessToken` in `privyServerWallets`) verifies the token locally and it must
  name `userId` (canonically, with or without `did:privy:`); otherwise `INVALID_SIGNING_REQUEST`, outcome
  `not-submitted`, and the token is never relayed. Two concurrent approvals naming one member could both pass the
  `STATE_CONFLICT` check, and the second could relay another member's token past the hook's judgement of the named
  member. An adapter without `verifyUserJwt` refuses token approvals.
- **Breaking: signature approvals name their member, attributed after relay.** A signature approval is
  `{ userId, signature, timestamp }` (`{ signature, timestamp }` is now `INVALID_SIGNING_REQUEST`), and the actor hook
  receives `approver: { kind: "user", userId, credential: "signature" }` (token approvals `credential: "token"`;
  `{ kind: "signature" }` is gone, no alias; the backend's `organizationAction` wire `approver` follows).
  `signCantonPrivyOrganizationApproval` (`/browser`) takes the signed-in member's `userId` and returns
  `{ userId, signature, timestamp }`. A browser signature is made with a key Privy holds for the member and never
  exposes, so it cannot be attributed before relay; after Privy counted it, the SDK compares the intent read just
  before with Privy's answer, and the users whose `signed_at` appeared must be exactly `userId` (canonically). Otherwise
  `APPROVAL_ATTRIBUTION_MISMATCH` (new code, category `not-allowed`, `safeContext` with the intent, operation, the
  intent's status, `rejected` and `closed`, never a credential or user ID): a pending intent is rejected at Privy
  (a failing reject tolerated). A transaction or party operation is held in the backend's replay store before the
  signature is relayed (new `organizationAction` actions `hold` and `release`, a one-shot claim per member and
  attempt, at most 4 per member and operation): `execute` and `allocateParty` refuse it while a hold is undecided
  (`attribution: "pending"`, `STATE_CONFLICT` retryable from `status`) and for good once a mismatch is recorded
  (`attribution: "mismatch"`). A mismatch records the mismatch and closes the operation (new `close` wire `reason:
"attribution-mismatch"` with the held `approver` and `attempt`; it needs the hold and asks no actor hook), so it
  never executes or allocates through the SDK even when that approval met the threshold, whatever the actor hook
  allows, the caller aborts, a concurrent `status` or webhook runs, or the close fails (outcome `not-submitted`;
  `unknown` only when the operation was claimed before the hold). Hold, release, close and reject run detached from
  the caller's signal, and a lost Privy answer is decided by reading the intent again. **Breaking:** signature
  approvals of a transaction or party need the replay store's `isClaimed` (refused before relay otherwise). A signers
  or wallet/policy change Privy applies itself at the threshold, so its final approval is never a signature (below);
  a pending one whose misattributed approval could not be rejected is remembered per process, which
  refuses later approvals of it after trying the reject again. Approvals of one intent are serialized per process; a
  race across processes that shows more than one new member is refused as a mismatch and closes the proposal (fail
  safe; docs say to route one organization's approvals to one instance or queue them). Docs:
  relaying a member's access token hands the server raw-sign power over all of that member's Canton wallets (Privy's
  only other gate is an `Origin` header): prefer signatures.
- **Breaking: the final approval of a signers or wallet/policy change is a token or the app's key.** Privy applies
  these changes itself once the threshold is met, so a misattributed signature approval that met it could only be
  reported after relay (the residual of the approval-binding finding on PR 112). Before relaying a signature approval
  of one, inside the per-process serialization, the SDK now counts the current members' approvals in the intent it
  just read (canonically, every quorum Privy lists, nested ones included, as the status counts them) against the
  current quorum's threshold: when this approval would reach it, when one more approval would meet any threshold
  Privy reports, or when the count cannot be determined, the approval is refused before Privy is asked
  (`INVALID_SIGNING_REQUEST`, outcome `not-submitted`; "the final approval of a signers or wallet/policy change must
  be a token or authorization-key approval"). The same member's token approval then succeeds. Earlier signatures are
  relayed and attributed after relay as before; transactions and parties are unchanged (the SDK holds the operation).
  Only an approval counted meanwhile through another instance or at Privy directly can still make a relayed signature
  final, which is reported as before.
- A signature approval of a signers or wallet/policy change whose Privy answer is lost (a failure, an unparsable answer
  or the caller's abort) is now attributed too: the SDK reads the intent again, detached from the caller's signal, and
  on a mismatch rejects it while pending (`APPROVAL_ATTRIBUTION_MISMATCH`). Before, only an answered approval was
  checked, so a later approval of the named member could meet the threshold on top of another member's signature. When
  the intent cannot be read again, the approval is refused with outcome `unknown` and remembered per process: the next
  approval of the intent through that process attributes it first and refuses (rejecting the intent) on a mismatch.
- Webhooks and the sweep: `resumeByIntent({ intentId, loadTicket })` resumes the proposal behind a verified
  delivery or a listed intent, re-reading the intent from Privy, idempotent through the replay claim (others answer
  `{ state: "claimed" }`). `listIntents({ status?, pendingMemberId?, cursor?, includeSuperseded? })` pages the
  organization's intents; `recoverSigners()` and `recoverChanges()` return tickets the app never stored. A recovered
  change ticket is marked `recovered: true`; a recovered owner or policy owner change is approved only once the app
  confirms it and passes the ticket without the mark.
- An `additionalSigners` change declares each signer as a key quorum (`signers`), checked against the quorum Privy
  holds on propose and again on approve, like an owner change's `to`.
- A retried raw-sign intent reuses the pending intent Privy lists for the same wallet, hash, expiry and signers
  instead of opening a duplicate.
- Tickets have one `kind` (`transaction`, `party`, `signers`, `change`) and `version: 1`; golden vectors freeze them
  (`test/vectors/tickets/`) and the internal derivations (`test/vectors/derivations/`). The adapter gains the intent,
  key-quorum and policy methods these need (`PrivyChangeIntentRecord`, `PrivyListedIntentType`).
- A signature approval of a transaction or party whose caller aborts while the request is still at Privy no longer
  releases its hold on a read that shows nobody new: the held approval's request is not given the caller's signal, the
  abort is thrown at once, and the hold is decided only once the request settled (in the background), so an approval
  Privy counts late is still attributed and a misattributed one never executes.
- An aborted signature approval whose request is still at Privy now keeps the intent's per-process serialization held
  until the request settled and the approval was attributed (transaction, party, signers and change). Before, the abort
  released it at once: another member's approval through the same process could be counted in between, so a correct
  late signature closed a valid transaction or party as misattributed (two new members), or a misattributed signature
  on a signers or wallet/policy change was applied unreported once another member's token met the threshold. Signers
  and change signature approvals no longer pass the caller's signal to Privy either, and their lost-answer read waits
  for the request too (the approval is remembered as unattributed until then). The wait is bounded by the signature's
  validity: Privy refuses it more than 5 minutes from its timestamp, so a request that never settles holds the barrier
  until its timestamp plus 6 minutes (a minute of skew), plus at most a minute for the attribution itself.
- A raw organization submission (and a ticket carrying one, at `status` and `approve`) is refused with
  `SUBMISSION_MISMATCH` when a command names a token template or choice in a form the SDK does not read (its template
  by package ID, or an argument of another shape), alone or among other commands. Before, only a command the token
  reader read exactly was kept out of raw submissions, so such a command skipped the declared actions and deadlines.

**Root entry (browser-safe)**

- `buildCntnRegistryCommand(options: BuildCntnRegistryCommandOptions)` builds the one command of every CNTN action
  (`transfer`, `transfer.accept`/`reject`/`withdraw`, `mintOffer.accept`/`reject`, `burn.request`/`cancel`,
  `preapproval.create`/`remove`), named by `type` as `CantonTokenActionRequest` names it (so a proposal's `action` and
  its `submission` read alike), byte-identical to `@fairmint/canton-node-sdk` 0.0.301's builders (golden vector
  `test/vectors/submissions/node-sdk.json`), so an app on DA's wallet SDK never writes a template ID. No I/O: the
  app passes the registry's choice-context answer (`CantonRegistryChoiceContext`, its `debug*` fields dropped; a
  missing `values` is no values, as node-sdk reads it). Each option is read once, and each command is read back with
  `parseCantonTokenCommand` before it is returned; anything the reader refuses, or a command not acting as
  `partyId`, is `INVALID_SIGNING_REQUEST` and the message never echoes the input. Returns a
  `CntnRegistrySubmission` to pass as an organization proposal's `submission`.
- `CantonTokenActionRequest` moved to the root entry (`src/core/token-actions.ts`), so a browser can build
  an action proposal; `/server` still exports it.

**`/browser`**

- `signCantonPrivyOrganizationApproval({ request, verified, generateAuthorizationSignature })` signs a member's approval
  after `verifyCantonPrivyOrganizationTicket`; only the signature and timestamp go back.
- `grantCantonPrivyServerSigner` / `revokeCantonPrivyServerSigner` add or remove the app's signer over Privy's
  `useSigners()`, after the app's `confirm` with a new `delegation` intent.
- `createCantonPrivyBrowserSigner({ wallet, signRawHash, confirm, participantId? })`: the signer over the user's
  embedded wallet, the app's `confirm` its policy.
- `exportCantonPrivyKey({ wallet, exportWallet, confirm })` opens Privy's export modal after `confirm` with a new
  `export` intent; the key never reaches the app.
- These map react-auth's MFA and API errors to `PRIVY_MFA_FAILED` and the codes above, `outcome: "not-submitted"`.
- `signCantonPrivyOrganizationApproval` reports a member cancelling Privy's prompt or MFA (`mfa_canceled`, the MFA
  `client_error`, a wrapper's 4001) as `USER_REJECTED` with `safeContext.declinedIn`, not a retryable
  `PRIVY_SIGNING_FAILED`.
- `createCantonPrivyBrowserSigner` reports a `confirm` that throws as `PRIVY_SIGNING_FAILED` (outcome
  `not-submitted`) whatever code it carries, as `CantonPrivyAppConfirm` says (a decline resolves false); Privy's
  decline codes are read around `signRawHash` only.

**Docs, examples and live checks**

- `docs/privy-setup.md` (dashboard, secrets, policies, quorums, webhooks; `@privy-io/node` 0.42.0 at least),
  `docs/organizations.md` (lifecycle, token actions, deadlines, webhooks and sweep, signers and wallet changes,
  approvals) and `docs/recovery.md` (lost keys and members, archived wallets, exporting a key).
- `examples/wallet-sdk-server-wallet` (a server wallet as DA's wallet SDK's signer) and
  `examples/organization-approvals/server.ts` (propose, approve by signature, webhook route and sweep).
- `test/live/` runs against Privy's dev app when the secrets are set, in CI's `live-privy` job on pushes to `main`;
  `scripts/live-privy-checks.ts` (run by hand) re-checks the live facts and prints no secret.
- `npm run live:privy-user` (`scripts/live-privy-user-checks.mjs`) checks the user-wallet paths against Privy's dev app
  with a test account's email OTP and no app secret: the browser signer's `signTopology` and `signMessage` and the
  provider's `signMessage` over a live `raw_sign`, `verifyUserJwt` and `verifyPrivyRequest` with the real tokens (and
  their refusals, each with its code and outcome `not-submitted`), and `signCantonPrivyOrganizationApproval` with the
  session authorization key. Privy's side is a headless imitation of its browser SDK (no Privy call in the approval
  part); it logs in with `no-signup`, logs out at the end and exits 3 on any Privy 429. CI's manual `live-privy-user`
  job runs it with `PRIVY_TEST_EMAIL`/`PRIVY_TEST_OTP`. See `docs/privy-setup.md`.
- README: the server quick start uses `ledgerApi` and `verifyPrivyRequest`; the server-wallet, delegated-wallet,
  standalone-signer, key-export and organization sections document the current API (`privyServerWallets`, `auth` in
  the spec, `propose`/`status`/`approve`/`reject`/`approvalRequest`, approvals by token or signature and what each binds,
  webhooks and the sweep, `buildCntnRegistryCommand`) and link `docs/privy-setup.md`, `docs/organizations.md`,
  `docs/recovery.md` and both examples. References to the removed `/node-sdk` entry and `check:node-sdk-compat` are
  gone from the README, the demo's code panel and `docs/signing-boundary.md`.

**Browser signing errors**

- The user wallet's signing path (`createCantonPrivyProvider`, `onboardCantonPrivyParty`) reports Privy's failures
  around `signRawHash` by code, as the browser signer does: `PRIVY_MFA_REQUIRED`, `PRIVY_MFA_FAILED`,
  `PRIVY_POLICY_DENIED`, `PRIVY_RATE_LIMITED` (with `retryAfterMs`), else `PRIVY_SIGNING_FAILED`, all `outcome:
"not-submitted"`. Before, every failure was `PRIVY_SIGNING_FAILED`.
- A provider reports them as -32000 with `data.backendCode` (and, for a rate limit, `category: "rate-limited"` and
  `retryAfterMs`); a policy refusal also carries `category: "not-allowed"`. A `signMessage` refused this way is -32000,
  not -32603. `toCantonPrivyError` maps the `backendCode` back to the SDK code.
- Their retryability crosses the wire too: `data.retryable` is true for a timed-out or wrong MFA code and a rate limit,
  false for MFA max attempts, a missing MFA enrollment and a policy refusal, and `toCantonPrivyError` keeps it. Before,
  a retryable MFA failure came back from `toCantonPrivyError` as `retryable: false`.
- A `signMessage` signature is checked with canton-protocol's `verifyEd25519Signature` directly; the internal
  `verifyMessageSignature` wrapper is gone.

### Developer experience

Developer experience, docs and release:

- **Breaking**: the four wallet finders and `createCantonPrivyUserWallet` are removed; use `userWallet`. The session's
  `asWalletOption()` and `CantonPrivyWalletOption` are removed; a session is a `CantonPrivySessionLike`. Storage may
  be async. No aliases are kept.
- **Added**: the browser facade (`connectCantonPrivy`, `userWallet`), the `/react` and `/expo` entries,
  `installCantonPrivyExpoCrypto()` and the `./package.json` export.
- **Peers**: new optional `react`, `@privy-io/expo` and `@noble/curves`. `@privy-io/react-auth` stays >=3.51.4 <4 and
  `@privy-io/node` stays >=0.42.0 <0.43.0.
- **Docs**: a shorter README with typechecked blocks, a public `docs/` index that replaces the wiki, the wire spec,
  error table and vectors, and the integration guide, supported versions, MainNet checklist, versioning and DevNet
  evidence.
- **Tooling**: a conformance runner with a Python reference server, the examples typecheck, the docs typecheck,
  attw, publint, typedoc, a generated version constant, a gated publish workflow and a weekly Privy compatibility job.
- **Demo**: relabelled "Playground (simulation)", with two token-wallet paths to compare: canton-node-sdk and DA's
  wallet-sdk. The shared simulation and page use neither SDK.

Details:

- **Browser facade** (`/browser`): `connectCantonPrivy({ url, getHeaders?, fetch? })` reads the route's `GET` config
  (protocol, version, audience, network; cached) and gives `listParties`, `onboard` and `connect` from one URL.
  `userWallet({ user, signRawHash, confirm })` finds the user's Privy `canton` wallet (react-auth or Expo user), keeps
  its `walletId`, and throws `NO_CANTON_WALLET` when there is none.
- **Breaking**: removed `isPrivyCantonEmbeddedWallet`, `privyCantonEmbeddedWallets`,
  `hasLinkedPrivyCantonEmbeddedWallet`, `pickPrivyCantonWallet` and `createCantonPrivyUserWallet`: use `userWallet`.
- **Breaking**: the session's `asWalletOption()` and `CantonPrivyWalletOption` are gone. A session is a
  `CantonPrivySessionLike`: `connect()` (login, wallet, party, provider in one call), `restore()` (silent recovery,
  resolves the provider or null), `dispose()` and `live` (`subscribe`, `getProvider`, `getRetainKey`). The hook state
  takes an optional `login`. `createCantonPrivyProviderAdapter` takes the session as it is (its `session` option is a
  `CantonPrivyAdapterSession`: `connect`, `restore` and `dispose` of a `CantonPrivySessionLike`), so
  `examples/dapp-sdk-browser` no longer needs a shim.
- **Breaking**: `CantonPrivyStorageLike` methods may answer with a promise, so React Native's `AsyncStorage` plugs in. A
  read that throws, rejects or takes over 2 seconds is empty.
- **Breaking**: the session remembers each wallet's hint in its own storage entry, key
  `${storageKey}.party-prefix:${address}` holding the hint as a plain string (was one JSON map under
  `${storageKey}.party-prefix`, which is no longer read). A write never reads or merges another wallet's entry, so a
  late write can never overwrite another wallet's hint, and writes are never awaited: a storage that never answers
  blocks nothing. When a session's earlier write for a wallet lands after its newer one, the newest is written again.
- **`/react`**: `useCantonPrivy({ url, confirm?, storageKey? })` returns `{ snapshot, connect, onboard, provider, error }`
  over `@privy-io/react-auth` 3.52; `useConfirmQueue()` returns `{ current, approve(id), reject(id) }`: each answer
  names the request it answers, so a click from a dialog whose request closed (an abort opened another in its place)
  does nothing. `connect` and `onboard` are stable and may be called from a mount effect (they wait for the session,
  through StrictMode's remount); `getHeaders`, `fetch` and `confirm` are read at each call, so a refreshed credential
  is the one sent. New optional peers
  `react` (>=18 <20). `@privy-io/react-auth` stays >=3.51.4 <4: the suite and the hook type tests pass on 3.51.4.
- **`/expo`**: the same hooks over `@privy-io/expo` 0.80, and `installCantonPrivyExpoCrypto()`, which fills a missing
  `crypto.subtle.digest` (SHA-256 only) and Ed25519 `importKey`/`verify`, never replacing an existing implementation.
  New optional peers `@privy-io/expo` (>=0.80.0 <0.81.0) and `@noble/curves` (>=1.9.7 <2).
- `package.json` exports `./package.json`.
- **Wire spec** (`docs/wire-spec.md`): the `canton-privy-rpc` v1 protocol, so a backend in another language can
  implement the server side. `docs/errors.md` lists every error code and wire code. `docs/vectors/` holds vectors
  generated from the built package (`npm run docs:vectors`; `docs:vectors:check` fails on drift).
- **Public docs** in `docs/` replace the project wiki: an index (`docs/README.md`), the integration guide, supported
  versions, the MainNet checklist, versioning and support, and DevNet evidence.
  `npm run docs:sizes` prints each entry's gzip size.
- **Conformance runner**: `npm run conformance -- <url>` checks a server against the spec (31 checks).
  `npm run conformance:ts` runs it against this package's server; `examples/conformance-python/` is a standard-library
  Python server that passes it.
- **Demo** is now "Playground (simulation)", with two token-wallet paths: one
  built with `@fairmint/canton-node-sdk` (`demo/integrations/node-sdk/`), one with DA's `@canton-network/wallet-sdk`
  1.7.0 (`demo/integrations/wallet-sdk/`). A header switch and `?sdk=node-sdk|wallet-sdk` pick the path; both read
  the same simulated ledger and have the same features. Each path's folder holds its page half and its app server
  half (node-sdk's ownership challenger; wallet-sdk's server, routes and client), and the code panel shows both. The shared
  simulation (`demo/server`) and page (`demo/src`) import neither SDK, and the demo's tests run once per path. Both
  SDKs are the demo's own dependencies, never this package's. The demo's `/node-sdk` aliases are gone with the entry.
- **Package metadata for the public release**: a new description and keywords, `homepage` pointing at the README,
  `publishConfig` `access: public` with `provenance: true`. `tsconfig` writes `declarationMap` and `sourceMap`, and the
  package ships `src` so the maps resolve.
- **`CANTON_PRIVY_SDK_VERSION` is generated** from `package.json` by `npm run build` (`scripts/write-version.mjs`).
  `npm run check:version` and `prepare-release` fail when `src/core/version.ts` is out of date.
- **Publishing**: `latest` for a stable version, `next` for a prerelease, always with provenance. Nothing publishes
  until the repository variable `PUBLIC_RELEASE_APPROVED` is `true` and the `npm-public` environment approves.
- **Freeze checks in CI**: `check:attw` (Are the types wrong, ESM-only profile), `check:publint`, `check:docs-dts`
  (typedoc), each its own job. `smoke:package` now compares each entry's exact runtime exports with `api/`.
- **Privy compatibility workflow** (weekly and on pull requests): the suite against the latest `@privy-io/node`,
  `@privy-io/react-auth`, `@privy-io/expo` and `@canton-network/core-tx-hashing`, with the reject-intent JSON body
  test run on its own.
- `SECURITY.md` and `CONTRIBUTING.md`.
- **README rewritten** (about 300 lines, was 2,009): the browser quick start, three flows (a user wallet with `/react`,
  a server wallet, organization approvals), the server setup over DA's `LedgerProvider`, a ledger-clients table, the
  security model and links to `docs/` and `examples/`. It no longer mentions `@privy-io/server-auth`, the `/node-sdk`
  entry.
- **`npm run docs:typecheck`** typechecks every `ts` and `tsx` block of `README.md` and `docs/**/*.md` against the
  built package. A `<!-- docs-typecheck: skip ... -->` marker leaves a block out; a `prelude` marker declares the
  names a block takes as given. Its CI job blocks: every block typechecks but one that waits for canton-node-sdk's
  `wallet.prepare`.
- **Examples**: `examples/react-user-wallet/` (real `@privy-io/react-auth`, `useCantonPrivy` and `useConfirmQueue`, one
  page) and the member's browser page of `examples/organization-approvals/`. `npm run examples:typecheck` and a CI job
  check the React example and the whole member page (`verify.ts` and `main.tsx`, which signs with
  `signCantonPrivyOrganizationApproval` and reads `GET /proposals/:id/review` of the example's `server.ts`, sending
  both Privy tokens) against the built package.

## 0.2.0-rc.0

The 1.0 contract (Phase 0): every public name is final, the surface is cut to what 1.0 keeps, errors follow one model,
one server constructor takes the app's decisions in one `policy` object, and the token actions, the command union and
the signing intent's command list are frozen. Nothing old is kept under another name. The organization wallets work
merged since rc.18 is described after the list, in the names it was written with; the list says what each is now.

### Breaking

- **One wire protocol, `canton-privy-rpc` version 1**, in every request envelope and prepared operation (was
  `canton-privy-cip103` and `canton-privy`): `CantonPrivyRpcOps`, `CantonPrivyRpcRequest`, `CantonPrivyRpcResponse`,
  `CantonPrivyOperation`, `PROTOCOL_VERSION` (were `CantonPrivyCip103Op`, `CantonPrivyCip103Wire`,
  `CantonPrivyCip103Response`, `CANTON_PRIVY_CIP103_PROTOCOL` and `CANTON_PRIVY_CIP103_PROTOCOL_VERSION`).
  `cantonPrivyRpcHttpStatus` (was `cantonPrivyCip103HttpStatus`).
- **Browser client**: `CantonPrivyTransport`, `createCantonPrivyFetchTransport` (options
  `CantonPrivyFetchTransportOptions`) and the option `transport` everywhere in `/browser` and the session (were
  `CantonPrivyCip103Client`, `createCantonPrivyFetchClient` and `backend`); `CantonPrivyTransportPurpose` (was
  `CantonPrivyBackendPurpose`).
- **Standard CIP-0103 names**: `Cip103Command`, `Cip103CommandKind`, `Cip103Account`, `Cip103DisclosedContract`,
  `Cip103Provider`, `CIP103_ERROR_CODES`, `isCip103ErrorCode` (were `CantonPrivyCip103Command`, `...CommandKind`,
  `...Account`, `...DisclosedContract`, `...Provider`, `CANTON_PRIVY_CIP103_ERROR_CODES`,
  `isCantonPrivyCip103ErrorCode`); `CantonProviderError` (was `CantonPrivyCip103Error`). `createCantonPrivyProvider`
  (`/browser`, options `CantonPrivyProviderOptions`) was `createCantonPrivyCip103Provider`.
- **Ledger ports**: `CantonLedgerPort`, `CantonPartyPort`, `CantonLedgerReader`, `CantonLedgerRead`,
  `CantonHashingScheme` (were `CantonPrivyCip103Ledger`, `CantonPrivyPartyLedger`, `CantonPrivyCip103LedgerReader`,
  `CantonPrivyCip103Read`, `CantonPrivyCip103HashingScheme`). `/node-sdk`: `createNodeSdkLedgerPort` and
  `createNodeSdkPartyPort`, with `CantonPrivyNodeSdkLedgerPortOptions` and `CantonPrivyNodeSdkPartyPortOptions` (were
  `createNodeSdkCip103Ledger` and `createNodeSdkPartyLedger`).
- **Wallet kinds `"user"` and `"server"`** (were `"user-signed"` and `"privy-managed"`); an organization is a `"server"`
  wallet whose owner is a key quorum. `createCantonPrivyUserWallet`, `CantonPrivyUserWallet`,
  `CantonPrivyUserWalletOptions` (were `createCantonPrivyUserSignedWallet`, `CantonPrivyUserSignedWallet`); the
  server-wallet names `CantonPrivyServerWalletSpec`, `CantonPrivyServerWallet`, `CantonPrivyServerWalletAuth`,
  `CantonPrivyServerWalletAdapter`, `PrivyServerWalletRecord`, `PrivyServerWalletPolicy`,
  `PrivyServerWalletPolicyDecision`, `PrivyAuthorizationKeyRef` (were `CantonPrivyManagedWallet`,
  `CantonPrivyManagedAuth`, `PrivyManagedWalletAdapter`, `PrivyManagedWalletRecord`, `PrivyManagedCantonPolicy`,
  `PrivyManagedPolicyDecision`, `PrivyManagedAuthorizationKeyRef`); `/privy-node`'s
  `createPrivyNodeServerWalletAdapter` and `PrivyNodeServerWalletAdapterOptions` (were
  `createPrivyNodeManagedWalletAdapter` and `PrivyNodeManagedWalletAdapterOptions`).
- **`networkId` everywhere** (the server took `network`).
- **Keys are named by their encoding**: `publicKeyDer` (base64 DER SPKI; was `publicKeyBase64` and
  `publicKeyDerBase64`), and `privyCantonWalletPublicKeyDer` (was `privyCantonWalletPublicKeyBase64`).
- **Times are `...AtMs` numbers in the API** (`expiresAtMs`, `maxRecordTimeMs` on the server-wallet adapter, the
  organization statuses and the browser ticket check); ISO strings stay on the wire only.
- **Protocol-generic types take the `Canton` prefix, and nothing is prefix-less**: `CantonInstrumentId`,
  `CantonKnownContracts`, `CantonKnownTransferOffer` (were `CantonPrivyInstrumentId`, ...);
  `hasLinkedPrivyCantonEmbeddedWallet` (was `hasLinkedCantonEmbeddedWallet`), `CantonPrivyStorageLike` (was
  `StorageLike`).
- **Token actions are the frozen `CantonTokenAction` names** (`transfer`, `transfer.accept`, `transfer.reject`,
  `transfer.withdraw`, `mintOffer.accept`, `mintOffer.reject`, `burn.request`, `burn.cancel`, `preapproval.create`,
  `preapproval.remove`, `lock.release`, and the opt-in `allocation.allocate`, `allocation.withdraw`,
  `allocation.execute`; were node-sdk's method names), exported from the root with `CantonTokenCommand`,
  `CantonTokenCommandOf`, `parseCantonTokenCommand`, `DEFAULT_TOKEN_ACTIONS` and `CNTN_TOKEN_ACTIONS` (were
  `CantonPrivyTokenWalletAction`, `CantonPrivyTokenWalletCommand`, `CantonPrivyTokenWalletCommandOf` on `/server`,
  `parseCantonPrivyTokenWalletCommand`, `CANTON_PRIVY_TOKEN_WALLET_ACTIONS` and `/server`'s
  `CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS`). `CantonTokenCommand` has one variant per action, so
  `CantonTokenCommandOf<A>` is `Extract<CantonTokenCommand, { action: A }>`. Both lists are frozen `as const` tuples.
- **A transfer command says its standard**: `standard: "v1" | "v2"`, `expectedAdmin` only for V1 (now optional on the
  type), `actors` for V2. The reader reads V1 today; the rules and the describer accept only V1.
- **A mint offer rejection may carry any reason** an approval can show exactly (bounded text, at most 280 characters,
  no hidden characters, in NFC), no longer only node-sdk's fixed `"Rejected by the holder"`; the rules allow it and the
  prompt shows it. `MINT_OFFER_REJECT_REASON` is gone.
- **The signing intent carries a command list**: a transaction intent has `commands` (a non-empty list, at most 8, in
  order) instead of `command`. A server wallet's or organization's policy reads `intent.commands`; today's backend still
  submits one command. One command is described as before; a list is shown as raw JSON, in order.
- **Command rules**: one `TOKEN_WALLET_ACTIONS` map (the `CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES` array and
  `..._ACTION_RULES` map are gone), `CantonRule`, `CantonRuleInput`, `CantonBurnPolicy`, `allowChoices` (options
  `AllowChoicesOptions`) and `tokenStandardPolicy` (options `TokenStandardPolicyOptions`) (were
  `CantonPrivyCip103CommandRule`, `CantonPrivyCip103RuleInput`, `CantonPrivyBurnPolicy`, `allowCantonPrivyCip103Choices`
  and `cantonPrivyTokenWalletPolicy`). Both policies return a `CantonPrivyCommandPolicy` and read the ledger from the
  policy's input.
- **Surface cut.** The root no longer exports `bytesToBase64`, `base64ToBytes`, `hexToBytes`,
  `deriveCantonPrivyPartyId` (use `@fairmint/canton-protocol`'s `buildExternalPartyId`), `normalizePrivySignatureBytes`,
  `privyCantonPublicKeyToBase64` (the one key helper is `privyCantonWalletPublicKeyDer`), or the tuning constants
  (`CANTON_PRIVY_MAX_PREPARED_TTL_MS`, `CANTON_PRIVY_CIP103_MAX_REASON_LENGTH`, `CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH`,
  `CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH`, `CANTON_PRIVY_DEFAULT_PARTY_HINT`); it keeps `DEFAULT_PREPARED_TTL_MS` (was
  `CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS`) and `PROTOCOL_VERSION`. `/server` no longer exports
  `CANTON_PRIVY_CIP103_CLOCK_SKEW_MS`, `CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS`,
  `CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS`, `CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS`,
  `CANTON_PRIVY_ORGANIZATION_SIGNERS_MAX_TTL_MS` or `NonEmptyStrings`; `/node-sdk` no longer exports
  `CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS`. The party-picker helpers (`validateCantonPrivyPartyHint`,
  `cantonPrivyPartyChoices`, `preferredCantonPrivyParty`, `cantonPrivyCreatePartyBlocker`, `CantonPrivyPartyChoice`,
  `CantonPrivyPartyHintError`, `CantonPrivyPartyPolicy`) move from the root to `/browser`. Every public function that
  takes options has an exported `...Options` type: `CantonPrivySessionInput` is `CantonPrivySessionOptions`, and each
  `server.organization(spec)` method has its own (`CantonPrivyOrganizationApproveTransactionOptions`, ...).
- **One error model.** `CantonProviderError` (a numeric CIP-0103 code) is thrown only from `provider.request`;
  onboarding, listing, the session, server wallets and organizations throw only `CantonPrivyError`, wrapping a backend
  failure with its `rpcCode`. Both carry `outcome` (`"not-submitted" | "unknown" | "rejected"`), `category`, and
  optionally `cantonErrorId`, `reason` and `retryAfterMs`. A lost or unreadable answer (`PRIVY_UNAVAILABLE`,
  `PRIVY_INVALID_RESPONSE`, `TRANSPORT_*`, `BACKEND_REFUSED`) defaults to `unknown`, and an organization approval that
  fails once Privy was asked to count it is `unknown`, since it may have met the threshold. `CANTON_PRIVY_ERROR_CODES`, `CANTON_PRIVY_ERROR_PHASES`,
  `CANTON_PRIVY_ERROR_CATEGORIES` and `CANTON_PRIVY_ERROR_OUTCOMES` are exported `as const` arrays (append-only), with
  the codes reserved for 1.0 and the phase `"backend"`. `CantonPrivyErrorCategory` (was
  `CantonPrivyCip103ErrorCategory`) lives with them. A server wallet's policy denial is `MANAGED_POLICY_DENIED`; hash and
  content refusals carry `data.category: "integrity"`; a 429 carries `data.retryAfterMs`.
- **One server constructor.** `createCantonPrivyServer(options)` (`CantonPrivyServerOptions`) replaces
  `createCantonPrivyCip103Backend` (`CantonPrivyCip103Backend` is gone) and the old request handler
  (`CantonPrivyServerCaller` and `CantonPrivyServerAllocateInput` are gone), and returns `{ handle(request, { caller? }),
call(body, caller), serverWallet(spec), organization(spec) }`; a given `caller` skips `authenticate`. The free functions of server wallets and organizations
  (`createCantonPrivyCip103Provider` and `onboardCantonPrivyParty` on `/server`, `createCantonPrivyOrganizationWallet`,
  and the `propose`, `approve`, `reject`, `resume`, `recover`, `prepare` and `open` functions of organization
  transactions, parties and signers) are reached only through `server.serverWallet(spec)` and
  `server.organization(spec)` (`CantonPrivyOrganizationSpec`, `CantonPrivyOrganization`).
- **The app's decisions are one `policy` object** (`CantonPrivyPolicy`), with the same semantics: `writes`, `account`
  (was `resolveAccount`; `CantonPrivyAccount` keeps the organization marker, was `CantonPrivyCip103ResolvedAccount`),
  `commands` (one `CantonPrivyCommandPolicy.check` over the whole command list, answering allow, deny, or allow with
  `replaceDisclosedContracts`; replaces `authorizeCommand` and `authorize`, and `CantonPrivyCip103AuthorizeInput` and
  `CantonPrivyCip103CommandCheckInput` become `CantonPrivyCommandCheckInput`), `party` (`allow`, `allocate`,
  `onAllocated`; were `onboarding.authorizeParty`, `allocate`, `onAllocated`) and `organization.actor` (was
  `organization.authorizeActor`). The burn hook (`tokenWallet.burn`) is only `tokenStandardPolicy({ burn })`. The server
  forwards a policy's `replaceDisclosedContracts` to the ledger port. `privy` is the server-wallet adapter option.
  `onError` receives a `CantonPrivyServerErrorEvent` (`CantonPrivyCip103ErrorEvent` is gone).
- **The prepared-transaction reader returns a list** (internal, used by the browser's organization-ticket check): one
  command per root node, still refusing more than one root.

### Organization wallets

Organization wallets are complete: an organization creates its wallet, onboards its party, takes CNTN token actions
without the app naming a template, changes its signers, and lets members check a ticket in the browser before they
approve. Every write of an organization's account goes through the backend's actor hook, also when the backend is served
over HTTP, and the backend refuses every operation prepared under signers that have since changed.

#### Added

- **`createCantonPrivyOrganizationWallet({ wallet, signal? })`** (`/server`): finds or creates the quorum-owned Privy
  wallet (the adapter's `createKeyQuorumWallet`) by the SDK's own external ID and idempotency key, checks it exactly,
  asks no backend, and returns `{ walletId, publicKeyBase64, publicKeyFingerprint }`.
- **Signer changes** (`/server`): `proposeCantonPrivyOrganizationSigners`, `approveCantonPrivyOrganizationSigners`,
  `resumeCantonPrivyOrganizationSigners`, `rejectCantonPrivyOrganizationSigners` and
  `recoverCantonPrivyOrganizationSigners` change an organization wallet's key quorum (users, keys and threshold) through
  a Privy key-quorum update intent its current signers approve, with `CANTON_PRIVY_ORGANIZATION_SIGNERS_MAX_TTL_MS` (7
  days). A required, deny-by-default `authorizeActor` receives `from`, `to` and the approving member (never the token)
  before any Privy write; the SDK enforces no signer policy (a single signer is discouraged in the docs, as a
  disaster-recovery risk). The change is adopted only once Privy executed it with a 2xx and the wallet reads back as
  exactly `to`. Adopting it rejects every pending intent Privy created before the change executed
  (`supersededIntentIds`). `scripts/live-check-signers.mjs` checks the Privy facts this relies on against the dev app
  (not run by CI).
- **`verifyCantonPrivyOrganizationTicket`** (`/browser` only): checks an organization ticket against the Privy intent
  before a member approves (recomputes the prepared transaction's hash or the party topology's multi-hash, compares it
  with the ticket and the intent) and returns what the transaction does, read from the hash-covered transaction.
- **`resolveAccount` may mark an organization's account** (`CantonPrivyCip103ResolvedAccount.organization: true`): the
  backend then refuses that account's `prepare`, `prepareParty` and `allocateParty` without the organization flag, and
  an `execute` of an operation not prepared as an organization's (-32602, `submitted: false`), so a client of a backend
  served over HTTP cannot skip `organization.authorizeActor`. A marker that is not a boolean is 4100.
- **`cantonPrivyOrganizationTokenActions(rules)`** (`/server`): declares the CNTN token actions an organization may take
  (every node-sdk wallet action but `releaseExpiredLock`), each `true` or a rule of `{ partyId, command }`, and builds
  the wallet's `walletPolicy({ id, privyPolicyIds, partyHint, partyId })` and the backend's
  `commandPolicy({ ledger, burn?, now?, personal? })` from it: for an organization operation,
  `cantonPrivyTokenWalletPolicy` narrowed to the list; every other account's command goes to `personal` and is denied
  without it. Also `CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS` and the types `CantonPrivyOrganizationTokenAction`,
  `CantonPrivyOrganizationTokenActionRule`, `CantonPrivyOrganizationTokenActions` and `CantonPrivyTokenWalletCommandOf`.
- **`prepareCantonPrivyOrganizationTransaction`** (no Privy write; returns a `CantonPrivyOrganizationDraft` to persist)
  and **`openCantonPrivyOrganizationIntent({ ..., draft })`** (checks the draft, then creates the Privy intent).
  `proposeCantonPrivyOrganizationTransaction` is now exactly the two. `CantonPrivyOrganizationTransactionOptions` names
  their options.
- **`createNodeSdkCantonPrivyOrganizationTokenWallet`** (`/node-sdk`): an organization's node-sdk token wallet whose
  `propose(action)` runs the node-sdk action, catches its one submission before anything is signed, checks it is
  exactly the action asked for, and prepares it, returning the draft, the parsed command, lock keys and a summary.
  Approval windows follow the offer's deadline; transfers and burns get a deadline past the approval window
  (`CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS`). A transfer's approval window ends with rc.18's transfer expiry (5
  minutes before node-sdk's `requestedAt` turns 24 hours old), and its default deadline counts node-sdk's 24 hours from
  that end; a `requestedAt` that leaves less than a minute of approval is `SIGNING_REQUEST_EXPIRED`. It creates nothing at Privy (create the wallet first with
  `createCantonPrivyOrganizationWallet`). Types: `CantonPrivyNodeSdkOrganizationTokenWalletOptions`,
  `CantonPrivyOrganizationTokenWallet`, `CantonPrivyOrganizationTokenWalletAction`,
  `CantonPrivyOrganizationTokenWalletActionFields`, `CantonPrivyOrganizationProposal`,
  `CantonPrivyOrganizationProposalSummary`.
- **`organizationAction` `close` takes an `executed` intent**: a signed intent the SDK refused to submit. It closes
  without asking `authorizeActor` once the organization's signers changed since prepare, and otherwise as any live close.

#### Breaking

- **The backend's `organization` needs `keyQuorum`**: `({ auth, account, kind }) => PrivyKeyQuorumOwner`, the
  organization's signers as the app declares them now. An organization `prepare` or `prepareParty` keeps its digest in
  the binding token (state `signers`), and `execute` and `allocateParty` ask again before the replay claim: an
  operation prepared under other signers is closed and refused (-32000, `data.superseded: true`, `submitted: false`;
  -32002 when already claimed), whoever submits its signature. A throw or an invalid answer is -32603,
  `submitted: false`. Construction without it throws `INVALID_SIGNING_REQUEST`. Binding tokens issued before this
  change no longer execute as an organization's.
- **An executed organization intent the current signers did not approve is closed, not just refused.** The SDK first
  closes the operation through the backend, so `STATE_CONFLICT` (nothing submitted, propose it again) is answered only
  when that claim was the first; an operation already claimed (it executed before a signers change and its answer was
  lost) is -32002 instead of `STATE_CONFLICT`. The backend's own superseded refusal is reported as `STATE_CONFLICT` too.
- **The command policy and `authorize` receive `organization: boolean`** (`CantonPrivyCip103AuthorizeInput`, the
  `authorizeCommand` input, and optionally `CantonPrivyCip103CommandCheckInput`): true for an organization operation.
  `commandPolicy` denies every other account's command unless given `personal`.
- **An organization operation's execute asks the command policy again.** Its binding token now carries the command,
  the disclosed contracts and the caller's synchronizer and package preference, and the backend's `execute` asks
  `authorize` and `authorizeCommand` again after `organization.authorizeActor`, before the replay claim, with the
  executing caller's `auth`. A denial is 4100 (`category: "not-allowed"`, `submitted: false`), a throw -32603
  (`submitted: false`). A proposal whose action was removed from the policy no longer executes; an organization
  operation's binding token is larger (still within the 1 MiB cap).
- **`proposeCantonPrivyOrganizationTransaction` checks the wallet against Privy twice** (once to prepare, once to open)
  and asks the backend to authenticate the prepared operation (`organizationAction` `inspect`) before the intent is
  created.
- **Organization onboarding.** `onboardCantonPrivyParty` refuses `allowCreate: true` for a `keyQuorum` wallet
  (`INVALID_SIGNING_REQUEST`, before Privy is asked), and `proposeCantonPrivyOrganizationParty` no longer takes
  `allowCreate` (a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`): create the wallet with
  `createCantonPrivyOrganizationWallet`. A `keyQuorum` wallet's onboarding is an organization's party proposal decided
  in one call, so its backend needs `organization` (and so an explicit `replayStore`), and asks `authorizeActor` for
  `propose` and `execute` (kind `party`). The in-process client's option is `organization?: { ttlMs? }`.
- **Adapter port (`PrivyManagedWalletAdapter`).**
  - The intent methods (`getIntent`, `authorizeIntent`, `rejectIntent`, `listIntents`) return the `PrivyIntentRecord`
    union: `PrivyRawSignIntentRecord` (`intentType: "RAW_SIGN"`), `PrivyKeyQuorumUpdateIntentRecord` and
    `PrivyOtherIntentRecord`. New methods `createKeyQuorumUpdateIntent` and `listIntents` (signer changes).
  - Every intent record needs `createdAtMs` (Privy's `created_at`); a key-quorum update carries `executedAtMs`
    (`action_result.executed_at`) once executed.
  - `approvals` is required on raw-sign and key-quorum records (an answer without it is `PRIVY_INVALID_RESPONSE`, never
    "nobody approved"), and each `PrivyIntentApproval` needs `signedUserIds` and
    `signedAuthorizationPublicKeysDerBase64`.
  - `/privy-node`: `PrivyNodeClient.intents()` needs `updateKeyQuorum` and `list`; an intent that is not a raw sign is
    mapped to `OTHER` (or a key-quorum update) instead of `PRIVY_INVALID_RESPONSE`; an intent without `created_at` or
    `authorization_details` is `PRIVY_INVALID_RESPONSE`.
- **`@canton-network/core-ledger-proto` 1.17.0 is a runtime dependency again** (the browser ticket check reads prepared
  transactions), reversing rc.17's move to a dev dependency. It is pinned to exactly `@fairmint/canton-protocol`'s pin,
  so one copy installs.

## 0.1.0-rc.18

`@fairmint/canton-node-sdk`'s external-party directory now throws `@fairmint/canton-protocol`'s `CantonProtocolError`
(same codes: `INVALID_INPUT`, `INVALID_RESPONSE`, `ABORTED`, `LIST_FAILED`, `LOOKUP_FAILED`) and no longer exports
`isExternalPartyError`. The `/node-sdk` entry follows it.

### Breaking

- **The `@fairmint/canton-node-sdk` peer range is `>=0.0.301 <0.1.0`** (was `>=0.0.297 <0.1.0`): the first release
  whose `./external-parties` directory throws `CantonProtocolError`. `createNodeSdkPartyLedger` imports only
  `createExternalPartyDirectory` from it, and an earlier node-sdk's directory errors would no longer be recognised.
- **Node.js 22.12 or later** (`engines.node` `>=22.12.0`, was `>=22.0.0`), as node-sdk 0.0.301 requires.
- **`/node-sdk` maps canton-protocol's errors.** `createNodeSdkPartyLedger` matches the directory's refusals with
  `isCantonProtocolError` (from `@fairmint/canton-protocol/party`) instead of node-sdk's `isExternalPartyError`, with
  the same outcome per code: an option the directory refuses (`INVALID_INPUT`) is `INVALID_SIGNING_REQUEST` naming
  this port's option (`listPageSize`, ...), an unreadable answer (`INVALID_RESPONSE`) is `TRANSPORT_INVALID_RESPONSE`,
  an abort (`ABORTED`) is `TRANSPORT_FAILED` (and drops the shared scan), and a failed scan request (`LIST_FAILED`) is
  the ledger client's own error, for the backend to classify.

### Changed

- **A transfer's operation now expires 5 minutes before its `requestedAt` turns 24 hours old.** Splice 0.10.x
  (`ExternalPartyAmuletRules.daml`) refuses a Canton Coin Token Standard transfer whose `requestedAt` is over 24 hours
  old, and node-sdk stamps it at prepare (now - 60 s), so a 24-hour organization proposal approved in its last minutes
  would have been rejected by the ledger. The backend clamps the operation's expiry (and, under V3, `maxRecordTime`) to
  `requestedAt` + 24 hours - 5 minutes, for every prepared transfer, organization or not. The default token-wallet
  policy refuses a transfer whose `requestedAt` is already inside that margin, and a custom policy gets -32602
  (`submitted: false`, "The transfer's requestedAt is too old to sign or approve it.").

### Dependencies

- The `@fairmint/canton-node-sdk` devDependency (and the demo's) is 0.0.301 (was 0.0.298), which
  `npm run check:node-sdk-compat` checks against.

## 0.1.0-rc.17

Canton's formats and cryptography now come from `@fairmint/canton-protocol` 0.1.0, a new runtime dependency, instead of
this package's own copy of node-sdk's external-party code (`src/internal/external-parties.ts`, deleted with the
differential test that kept it identical to node-sdk's). The naming policy for new hints (40 characters,
URL-safe, the suggestion), which canton-protocol leaves out because it is not Canton's, stays in this package.

### Breaking

- **`deriveCantonEd25519PublicKeyFingerprint` and `normalizeEd25519PublicKeyForCanton` are no longer exported from the
  root.** Use `fingerprintEd25519PublicKey` and `normalizeEd25519PublicKeyForCanton` from
  `@fairmint/canton-protocol/party`, which take the key as base64 or bytes and throw `CantonProtocolError`
  `INVALID_INPUT` (not `CantonPrivyError` `INVALID_SIGNING_REQUEST`) for a key they refuse. Inside this package every
  key refusal is still `INVALID_SIGNING_REQUEST`, with canton-protocol's message.
- **An Ed25519 key whose y is not on the curve is refused** (`INVALID_SIGNING_REQUEST`, "not a point on the curve"),
  as small-order and non-canonical keys already were: by `privyCantonPublicKeyToBase64`,
  `privyCantonWalletPublicKeyBase64`, `deriveCantonPrivyPartyId`, both providers, onboarding and the backend. No
  private key can sign for such a key.
- **A party ID must be a Daml-LF Party to have a namespace.** The provider's and backend's account checks read the
  namespace with canton-protocol's `readPartyNamespace`, which answers null for a party ID over 255 characters or with
  characters outside `[A-Za-z0-9:_ -]`, so such an account is refused as one whose party is not its key's. The same
  reading (canton-protocol's `parsePartyId`) replaces this package's own `::` splitting everywhere else: a signing
  request's `partyId` that is not a Daml-LF Party is refused (`INVALID_SIGNING_REQUEST`, same message), the party
  picker treats a stored party that is not one as not the key's, discovery (`listParties`) leaves out a listed party
  whose ID is not one, and an organization party proposal's lost answer (-32002) is not looked up for such a party.
- **A party hint over 185 characters is refused with a new message.** `deriveCantonPrivyPartyId` and a managed
  onboarding's `partyHint` say "partyHint is too long: at most 185 characters" (was "the party id would exceed 255
  characters"); the same hints are accepted. `listParties` refuses a hint over 185 characters with its first
  `badParams` message (-32602, as before), not the one naming the party ID's 255 characters.
- **Error causes carry canton-protocol's error.** An `INVALID_SIGNING_REQUEST` from a key or hint check has a
  `CantonProtocolError` (brand `Symbol.for("@fairmint/canton-protocol/CantonProtocolError")`) as its `cause`, not
  node-sdk's `ExternalPartyError`: code matching `isExternalPartyError(error.cause)` stops matching; use
  `isCantonProtocolError`.
- **An app's own party port that throws node-sdk's `ExternalPartyError`** `ABORTED` or `INVALID_RESPONSE` from
  `listParties` or `findParty` no longer passes through discovery as that code: discovery recognises only
  `CantonProtocolError`, so the backend answers it as the port's failure (-32603 "The ledger could not list the
  parties." or "... look up the party.", `submitted: false`, as before), not as an invalid answer. Throw
  `CantonProtocolError` (or this package's `CantonPrivyError`) instead. `createNodeSdkPartyLedger` is not affected: it
  already turns node-sdk's errors into this package's.
- **`verifyCantonEd25519Signature` is no longer exported from the root.** Use `verifyCantonHashSignature` from
  `@fairmint/canton-protocol/signature` (browser-safe), which takes `{ hash, signature, publicKey }`. It takes only a
  32-byte prepared-transaction hash or a 34-byte Canton hash (`1220` and a SHA-256 digest), and rejects with
  `CantonProtocolError` `INVALID_INPUT` for malformed input (a hash of another length, a signature that is not 64 bytes,
  a bad encoding or key) and `UNSUPPORTED` on a platform without Ed25519, where the old function threw
  `INVALID_SIGNING_REQUEST` for a bad encoding or key and resolved `false` for the rest. Treat a rejection as a refused
  signature.
- **A signature over a transaction or party payload that is not a Canton hash never verifies.** Both providers, the
  backend's `execute` and `allocateParty` and the organization flows check the signature over a prepared operation's
  payload with canton-protocol's `verifyCantonHashSignature`, so a payload that is not a 32-byte prepared-transaction
  hash or a 34-byte Canton hash is refused as `PRIVY_SIGNATURE_INVALID` (the backend answers -32602 "The signature does
  not cover the prepared operation.", as for any signature that does not verify). This package's backend issues only
  those two; a custom backend issuing another payload is refused after the signature. Every other outcome is
  unchanged: a malformed key, hex payload or base64 signature is still `INVALID_SIGNING_REQUEST`, a signature that is
  not 64 bytes or that the platform cannot check still does not verify, and nothing unverified is submitted. A
  `signMessage` signature, over the message's UTF-8 bytes rather than a hash, is still checked with WebCrypto.
- **The party topology check is canton-protocol's, under this package's policy.** `prepareParty` and `allocateParty`
  check the participant's topology with `verifyPartyOnboardingTopology` from `@fairmint/canton-protocol/topology`,
  given the same expectation as before (exactly one transaction of at most 4096 base64 characters, `ADD_REPLACE` serial
  1, party threshold 1, hosted only by the port's participant with `CONFIRMATION`, the caller's key alone with
  `NAMESPACE`, `PROTOCOL` and `PROOF_OF_OWNERSHIP`, the multi-hash in lowercase hex). Every refusal is still -32603 with
  the same message and `submitted: false`; what changes is the `onError` cause: a `CantonProtocolError`
  (`UNDECODABLE`, `UNEXPECTED` with `field` naming the first field that differs, such as `party` or
  `participants[0].participantUid`, `HASH_MISMATCH`, or `INVALID_INPUT` for an inconsistent request) instead of an
  `Error` whose message described the field, except for this package's own checks (the transaction count, the length
  cap, the hash's form). A party or participant that is not printable ASCII (a byte order mark, any other character,
  a control) is now refused as undecodable rather than as another party or participant.
- **The prepared-transaction check is canton-protocol's, under this package's policy.** `prepare` and `execute`
  recompute the participant's hash and bind the transaction to the request with `verifyPreparedTransaction` from
  `@fairmint/canton-protocol/transaction` (loaded by `./server` only), given the same expectation as before (`actAs`
  exactly the party, the requested command ID, the requested synchronizer or its physical form). This package keeps
  its own policy: the binding-token length cap before anything is decoded, the participant's hash only as 64 hex
  characters, the answered scheme equal to the requested one, and the time checks (preparation time within the clock
  skew, a V3 `maxRecordTime` no later than the expiry). Every refusal is still -32603 with `submitted: false`
  (`execute` keeps its `commandId`) and, but for one case, the same message. That case is a time at or above 2^63
  microseconds, which canton-protocol reads as a signed 64-bit value, so before 1970: a V3 `maxRecordTime` there is
  refused as leaving no time to sign rather than as later than requested, and a `preparationTime` there is printed as
  that negative value. `execute`'s re-check of a forged binding token's transaction (a leaked secret, or a bug) now
  also refuses a V3 `maxRecordTime` at or before its `preparationTime`, as `prepare` does, so it still refuses one at
  or above 2^63 microseconds. What changes is the `onError` cause: a hash mismatch is a
  `CantonProtocolError` `HASH_MISMATCH` (field `hash`) whose message no longer prints either hash, and a transaction
  the hashing library cannot read still carries that library's `TxHashingError`.

### Dependencies

- Added `@fairmint/canton-protocol` 0.1.0 (MIT) as an exact runtime dependency. It brings `@noble/hashes` 2.4.0 and,
  for its `/transaction` entry only, `@canton-network/core-tx-hashing` 1.2.0 and `@canton-network/core-ledger-proto`
  1.17.0 (with `@protobuf-ts/runtime` and `@protobuf-ts/runtime-rpc`). The root and `/browser` import only
  canton-protocol's `/party` and `/signature` entries; `./server` (and `/node-sdk`, built on it) also imports
  `/topology` and `/transaction`.
  `npm run check:boundaries` enforces it: `dependencies` hold only `@fairmint/canton-protocol`, `@noble/hashes` and
  `zod`; only the server entry (and `/node-sdk`, built on it) may name `@fairmint/canton-protocol/transaction`; and no
  source imports an `@canton-network` package directly.
- `@canton-network/core-tx-hashing` 1.2.0 and `@canton-network/core-ledger-proto` 1.17.0 are no longer direct
  dependencies: they moved to devDependencies, at the versions canton-protocol pins, for the tests' independent
  transactions and hashes (`core-tx-visualizer` 1.18.0 stays the test oracle).
- `@noble/hashes` stays a direct dependency at 2.4.0, the version canton-protocol pins, so one copy installs: this
  package still uses its synchronous SHA-256 for `deriveCantonPrivyStableId`. `npm run smoke:package` checks that the
  installed production tree holds only canton-protocol, its dependencies, `@noble/hashes` (once, at that version) and
  `zod`.
- `LICENSE`'s third-party notice for `@fairmint/canton-node-sdk` now names `src/internal/party-hints.ts`, the hint
  naming policy ported from node-sdk's `src/external-parties/hints.ts`, the only node-sdk code left in this package.

## 0.1.0-rc.16

Everything below applies to the organization (key-quorum) wallets of 0.1.0-rc.14 and the organization parties of
0.1.0-rc.15 as to every other wallet: a synchronous quorum signature and a proposal's Privy raw-sign intent are over the
hash the backend recomputed after the prepared-transaction checks, a quorum wallet's onboarding and an organization
party proposal's Privy intent are over the recomputed topology multi-hash (checked again before the allocation), and
the breaking changes (no SDK `chainType`, one exact external ID, `findWalletByExternalId`, a required managed
`partyHint`, a required `findParty`) reach the organization adapter methods and calls too.

### Security

- **An organization operation's `close` asks `organization.authorizeActor` while the operation is live.** In
  0.1.0-rc.14 and 0.1.0-rc.15 `organizationAction` `close` (of a transaction or, in 0.1.0-rc.15, a party proposal)
  believed the intent status the caller sent: a `rejected`, `expired`,
  `failed` or `dismissed` close claimed a live operation in the replay store without asking the hook, so a caller that
  `resolveAccount` accepted but `authorizeActor` refused for every action could end any proposal it held the ticket
  for, and the members' real approvals then failed with -32002 although nothing was submitted. The backend cannot see
  Privy's end, so a close of an operation that has not expired by its clock now asks the hook for the new action
  `close` before the claim (refused: 4100 `submitted: false`, nothing claimed, the operation stays open). An expired
  operation still closes without asking: nobody can execute it any more. `CantonPrivyOrganizationAction` gains
  `"close"` (**Breaking** for a hook that refuses unknown actions: allow `close` to everyone who may approve or reject,
  since `rejectCantonPrivyOrganizationTransaction`, an approval and a resume close an operation whose intent ended
  unsigned). A party proposal's close asks it with `kind: "party"` (`rejectCantonPrivyOrganizationParty`, and an
  approval or resume of a proposal whose intent ended unsigned).
- **The CIP-0103 backend recomputes the prepared-transaction hash and never signs the participant's word for it.**
  `prepare` hashes the participant's `preparedTransaction` itself under its `hashingSchemeVersion` (V2 or V3) with
  `@canton-network/core-tx-hashing`, the hashing `@canton-network/wallet-sdk` ships, and refuses with -32603
  `submitted: false` when the participant's `preparedTransactionHashHex` differs, or when the transaction cannot be
  decoded or hashed (an unsupported node or Daml-LF version for the scheme, over the library's traversal limits, longer
  than a binding token). The refusal comes before the operation is issued, so before the app's `appConfirm`, Privy's
  `signRawHash`, the managed policy or Privy raw signing; the browser provider reports it as -32000 with
  `backendCode: -32603`, and the cause (both hashes, or the library's `TxHashingError` and its `code`) goes to `onError`
  only. The operation names the backend's own hash. `execute` checks the binding token's transaction against the signed
  hash again before handing it to the ledger (defense in depth against a forged token). A prepared hash must now be 32
  bytes of hex. The browser trusts its own backend's operation and does not recompute (that would put protobuf decoding
  and the hashing library in `/browser`).
- **The prepared transaction must be the requested one.** A matching hash only proves the participant hashed the bytes
  it returned, so `prepare` also reads the transaction's metadata and refuses (-32603 `submitted: false`, before
  `appConfirm`, Privy's `signRawHash`, the managed policy or Privy raw signing) one:
  - answered under another hashing scheme than the backend's `hashingSchemeVersion` (checked before hashing, so a
    participant cannot downgrade V3 to V2 and drop the signed `maxRecordTime`);
  - whose `actAs` is not exactly `[partyId]`, whose command ID differs, or whose synchronizer is neither the requested
    one nor its physical form (`<id>::<protocol version>-<serial>`);
  - whose `preparationTime` is absent, zero or outside the prepare call widened by the new
    `CANTON_PRIVY_CIP103_CLOCK_SKEW_MS` (5 minutes, `/server`) on each side: from the backend's clock before it asked
    the ledger to the clock once the ledger answered, so a transaction prepared earlier (a replayed or cached one) or
    dated in the future is refused;
  - under hashing scheme V3, with no `maxRecordTime`, with one later than the operation's requested expiry, with one at
    or before its own `preparationTime`, or with one leaving less than a second to sign, counted from the ledger's
    answer. The participant may set an earlier bound than requested, never a later one, and the operation's expiry is
    clamped to it.

  The cause names the field (and the scheme or `preparationTime`), to `onError` only; the client message carries no
  data. `execute` runs the same checks on the binding token's transaction before the ledger (defense in depth against
  a forged token, -32603 "The prepared operation does not match its transaction.", `submitted: false`): the subject,
  a `maxRecordTime` no later than the operation's expiry and required under V3, a `preparationTime` between the
  operation's `expiresAt` less 24 hours and 5 minutes and its `issuedAt` plus 5 minutes, and an operation prepared
  under the backend's own `hashingSchemeVersion` (an operation from an instance configured for another scheme, or
  in flight across a scheme change, fails closed). `readAs` is not in the prepared transaction (only the prepare
  request carries it; `PreparedTransaction` metadata holds `actAs` and the command ID, and neither hashing scheme
  covers `readAs`), so it cannot be checked from the signed bytes: the backend always sends `readAs: []` itself, and a
  custom port must forward exactly that. Disclosed contracts are covered through the transaction's `inputContracts`.
  The transaction's nodes are not compared with the command the policy approved: the participant (and a custom ledger
  port) is trusted for the transaction's ledger effects.

- **Party onboarding recomputes the topology multi-hash and binds the topology to the request.** `prepareParty` no
  longer signs the participant's `multiHashHex`. It reads the generated topology transactions (a strict hand decoder in
  `src/server/party-topology.ts`, `@noble/hashes` only: fields ascending, known to the message's proto version (30 or
  31), defaults omitted, minimal varints, packed key usage, no trailing bytes, strings read byte for byte as UTF-8 (a
  leading byte order mark is kept, never dropped), at most 4096 base64 characters) and
  refuses anything but exactly one `ADD_REPLACE` serial-1 `PartyToParticipant` for the caller's `hint::fingerprint`,
  party threshold 1, hosted only by the port's own participant (`participantId()`) with `CONFIRMATION` (and, in v31,
  `ACTIVE`), whose only signing key, threshold 1, is the caller's key as DER SPKI Ed25519 with Canton's usages
  (namespace, protocol, proof of ownership). A second transaction, Canton 3.3's three-transaction shape, another
  mapping, another party, key, participant or permission, an extra key or participant, an onboarding participant and
  another operation or serial are all refused. It then recomputes Canton's multi-hash of those bytes (SHA-256 under
  hash purpose 11 per transaction, then purpose 55 over the count and the deduplicated, sorted, length-prefixed hashes)
  and refuses a participant hash that differs. Each refusal is -32603 `submitted: false`, before the operation is
  issued, so before `appConfirm`, Privy's `signRawHash`, the managed policy and Privy raw signing; the cause names the
  field, to `onError` only. The operation names the backend's own hash. `allocateParty` runs the same check on the
  binding token's topology and signed hash before the app's `allocate` hook and the ledger (-32603 "The prepared party
  operation does not match its topology.", `submitted: false`), against a forged token; it also refuses a token whose
  party hint is not the hint of that party (`hint::fingerprint` of the key), so the hook, `onAllocated` and the ledger
  port get the hint of the party allocated. The managed
  `onboardCantonPrivyParty` goes through the same backend calls.

### Breaking

- **No backward compatibility.** The SDK keeps no shim for an earlier release candidate:
  - `createCantonPrivyServer` no longer recognizes `ledgerClient` or `userId`: they are not options, and without
    `ledger` construction is refused as "ledger is required".
  - `privyNodeAuthorizationKey` refuses a `wallet-api:` key (`AUTHORIZATION_KEY_UNAVAILABLE`, without echoing it); only
    Privy's `wallet-auth:` prefix is read.
  - `CantonPrivyManagedWallet.legacyExternalIds` is gone. The managed-wallet adapter's
    `findWalletByExternalIds({ externalIds, chainType, signal? })` is now `findWalletByExternalId({ externalId,
signal? })`, and the core requires the wallet's external ID to be exactly the derived one.
  - The SDK's own one-value `chainType` is gone: `CantonPrivyManagedWallet.chainType`, the adapter's `createWallet`
    and lookup inputs, `PrivyManagedWalletRecord.chainType`, `PrivyLinkedCantonWallet.chainType` and the
    `PrivyManagedChain` type. Privy's own `chainType`/`chain_type` fields stay. `/privy-node` creates `canton` wallets
    and refuses any other chain type Privy reports (`PRIVY_INVALID_RESPONSE`); the core's exact address check (the
    key's Canton fingerprint) still refuses a Solana or Stellar wallet. **Managed external IDs change**: a managed
    wallet's external ID is now `deriveCantonPrivyStableId("canton_privy", [resourceKey])`, so an existing managed
    wallet is not found under it. With `allowCreate: false` that is `MANAGED_WALLET_REQUIRES_RECOVERY`; with
    `allowCreate: true` a new wallet is created, which is a new key and so a new party (accepted).
  - Organization wallets the same way: the adapter's `createKeyQuorumWallet` input loses `chainType` (create a
    `canton` wallet), a quorum-owned wallet is looked up with `findWalletByExternalId` under the same derived external
    ID (an organization wallet created by 0.1.0-rc.14 or 0.1.0-rc.15 is not found under it), and its `PrivyManagedWalletRecord` has
    no `chainType`.
  - `PrivyManagedWalletRecord.additionalSignerIds` (Privy's `additional_signers[].signer_id`, `[]` when there are
    none) is required for every wallet, a single-key one included. A record without it, found or created, is
    `PRIVY_INVALID_RESPONSE` before the policy or any signature, and the set is always compared with
    `wallet.additionalSignerIds` (none by default; a difference is `WALLET_OWNERSHIP_MISMATCH`). A hand-written
    single-key adapter that left it out must now report it; `/privy-node` already does, and refuses a Privy wallet
    whose `additional_signers` is missing or not an array as `PRIVY_INVALID_RESPONSE` (never an affirmative "none").
  - `CantonPrivyPartyLedger.findParty` and `listParties` are required; a port without either is refused at
    construction ("onboarding must be …"). The backend no longer answers `findParty` or `listParties` with -32601 for
    a port without them, and `listParties` no longer looks up the `privy-<16 hex>` hint on its own: only the requested
    hints.
  - The wire's `listParties` result drops `hintsChecked`; the browser refuses an answer carrying anything but
    `parties` and `complete` (`TRANSPORT_INVALID_RESPONSE`). The browser's placeholder account for `listParties` is
    its first requested hint's party ID.
  - A `listParties` or `findParty` refusal (-32601, 4200 or 4100) is an error, thrown not submitted, never a fallback
    to a default hint or to creating without a lookup. `CantonPrivyPartyLookup` loses `{ status: "unavailable" }`,
    and the session loses the `lookup-unavailable` refusal: a failed lookup is the step's error and binds nothing.
  - `prepareSubmission`'s `maxRecordTime` is required under V3 (see below).

- **Organization parties (0.1.0-rc.15) the same way:**
  - `proposeCantonPrivyOrganizationParty` requires `partyHint` (it defaulted to `deriveCantonPrivyPartyHint(key)`,
    `privy-<16 hex>`) and refuses a missing, blank or invalid one with `INVALID_SIGNING_REQUEST` under the same rules
    as the managed `onboardCantonPrivyParty`, before the wallet is looked up or created, the party is looked up or
    anything is proposed.
  - The proposal's party lookup is required: a backend `findParty` refusal (-32601 included) or failure is the
    proposal's error, and nothing is prepared, approved or proposed. 0.1.0-rc.15 read -32601 as "no lookup" and
    proposed without one. A resume or approval that finds the proposal already allocated or closed (-32002) still asks
    `findParty`, and keeps the -32002 when the lookup fails or does not find the party (`recovered` otherwise).
  - The wallet is found with `findWalletByExternalId` under the one derived external ID and, with `allowCreate`, created
    with `createKeyQuorumWallet` without `chainType`, as for every organization wallet.

- **Default onboarding never creates a party from an incomplete list.** The browser `onboardCantonPrivyParty` without
  `partyHint` recovers the first hosted party of the key by hint (the `privy-<16 hex>` hint has no preference any
  more), and creates under the suggested short hint only when the participant's list is complete. When an incomplete
  list shows no hosted party, it reads the list once more; still incomplete with none hosted, it rejects with
  `STATE_CONFLICT` (retryable, "list the parties (listCantonPrivyParties) and pass partyHint", naming no key, hint or
  party) before anything is looked up, prepared, approved or signed. It no longer falls back to `privy-<16 hex>`.
- **Managed onboarding requires `partyHint`.** The `/server` `onboardCantonPrivyParty` refuses a missing or blank
  `partyHint`, and one the party ID would refuse (a character other than ASCII letters, digits, spaces, `:`, `-` and
  `_`, a `::`, a trailing `:`, or more than 185 characters, which would take `hint::fingerprint` past 255), with
  `INVALID_SIGNING_REQUEST` before any Privy, policy or ledger call, so before a wallet is looked up or created, for a
  single-key and an organization (`keyQuorum`) wallet alike. None of these checks needs the key.
  `deriveCantonPrivyPartyHint` is removed (root), and `deriveCantonPrivyPartyId(publicKeyBase64, partyHint)` takes a
  required hint.

- **`CantonPrivyPartyLedger` requires `participantId(): Promise<string>`**, the participant's unique identifier
  (`name::1220…`, as the Ledger API's `GET /v2/parties/participant-id` names it, without a `PAR::` prefix): the only
  participant a party's topology may host it on. A port without it is refused at construction ("onboarding must
  be …"). `createNodeSdkPartyLedger` implements it (read once; a failure is asked again on the next call; another
  shape is `TRANSPORT_INVALID_RESPONSE`). Custom ports and test doubles must also return the real topology Canton
  generates and its multi-hash: a placeholder transaction or hash is now refused.
- **The backend owns the hashing scheme.** `createCantonPrivyCip103Backend` and `createCantonPrivyServer` (`/server`,
  and `createNodeSdkCantonPrivyServer` in `/node-sdk`) take `hashingSchemeVersion`: `HASHING_SCHEME_VERSION_V2` (the
  default when absent) or `HASHING_SCHEME_VERSION_V3`; anything else, `null` included, refuses construction with
  `INVALID_SIGNING_REQUEST`. It is the only way to choose V3.
- **`CantonPrivyCip103Ledger.prepareSubmission` input gains a required `hashingSchemeVersion`**, the backend's scheme.
  The port must prepare under it and answer with the scheme it hashed under; an answer under another scheme is refused
  (-32603 `submitted: false`). A port that hard-codes V2 is refused by a V3 backend.
- **`createNodeSdkCip103Ledger` no longer takes `hashingSchemeVersion`**: it prepares under the scheme each call names.
  It refuses any option other than `ledgerClient`, `userId` and `synchronizerParty` with `INVALID_SIGNING_REQUEST`, so
  a scheme passed to it is refused, not silently ignored.
- **A managed wallet config refuses unknown fields** (`INVALID_SIGNING_REQUEST`, before any Privy call): a leftover
  `legacyExternalIds` or `chainType` fails loudly instead of quietly selecting a new wallet, and so a new party.
- **Ports must return a transaction prepared during the call**: its `preparationTime` within the prepare call ±5
  minutes (`CANTON_PRIVY_CIP103_CLOCK_SKEW_MS`). Test doubles that hard-code a `preparationTime` are refused.
- **Under V3, `maxRecordTime` is required.** `prepareSubmission`'s input is a union on the scheme: under
  `HASHING_SCHEME_VERSION_V3` it carries a required `maxRecordTime`, under `HASHING_SCHEME_VERSION_V2` none (V2's hash
  cannot cover it). The port forwards it under V3, and the transaction must carry it. The participant may set it earlier
  than requested, never later.

- **The core no longer depends on a Canton client.** `@fairmint/canton-node-sdk` is now an optional peer dependency
  (`>=0.0.297 <0.1.0`), used only by the new `@fairmint/canton-privy-sdk/node-sdk` entry (server only). The root,
  `/browser` and `/server` entries depend only on `@noble/hashes`, `zod`, `@canton-network/core-tx-hashing` and
  `@canton-network/core-ledger-proto` (the last two loaded by `/server` only), and `npm ls --omit=dev` of an app that installs only this package shows nothing else.
- Moved from `/server` to `/node-sdk`: `createNodeSdkCip103Ledger`, `createNodeSdkPartyLedger`,
  `CantonPrivyNodeSdkLedgerClient` and `CantonPrivyNodeSdkRequestConfig`. Install `@fairmint/canton-node-sdk` to use
  them; without it, importing `/node-sdk` fails with `ERR_MODULE_NOT_FOUND`.
- `createCantonPrivyServer` no longer takes `ledgerClient` or `userId`: `ledger` is required (and `onboarding.ledger`,
  unless `onboarding: false`); without `ledger` it refuses construction with `INVALID_SIGNING_REQUEST` ("ledger is
  required"). The new `createNodeSdkCantonPrivyServer` (`/node-sdk`) takes `ledgerClient` and `userId`, with the same
  checks (`userId` required; without `synchronizerId`, a client with a configured party). `CantonPrivyServerOptions`
  (`/server`) and `CantonPrivyNodeSdkServerOptions` (`/node-sdk`) name the options.

  ```ts
  // npm install @fairmint/canton-node-sdk
  import {
    createNodeSdkCantonPrivyServer,
    createNodeSdkCip103Ledger,
  } from "@fairmint/canton-privy-sdk/node-sdk";
  const server = await createNodeSdkCantonPrivyServer({
    ledgerClient,
    userId,
    ...options,
  });
  // Or, with your own ports, from /server
  const server = await createCantonPrivyServer({
    ledger,
    onboarding: { ledger: partyLedger },
    ...options,
  });
  ```

- External-party identity and discovery (the Canton fingerprint, party IDs, hints, `ExternalPartyError` and
  `discoverExternalParties`) is built into the core as an internal port of node-sdk 0.0.297's
  `src/external-parties` (MIT), with the same behavior, messages, codes and error brand, so an `ExternalPartyError` from
  either copy is recognised by both. `test/external-parties.test.ts` checks it call for call against node-sdk's.
  node-sdk's `createExternalPartyDirectory` (the party scan over the client) stays in node-sdk, behind
  `createNodeSdkPartyLedger`.

### Added

- **`@fairmint/canton-privy-sdk/privy-node`: a ready-made `PrivyManagedWalletAdapter` over `@privy-io/node`** (server
  only), so the managed quick start needs no hand-written adapter. `createPrivyNodeManagedWalletAdapter({ client,
authorizationContext })` takes the app's `PrivyClient` (typed as `PrivyNodeClient`, the part it calls) and a function
  from the wallet's `authorizationKey.keyRef` to Privy's authorization context (`authorization_private_keys`, or
  `sign_fns` for a KMS); `privyNodeAuthorizationKey({ keyRef, privateKey })` derives the `{ keyRef,
publicKeyDerBase64 }` the wallet config takes from Privy's base64 PKCS#8 P-256 key (a `wallet-auth:` prefix is
  ignored). The adapter looks the wallet up by its `external_id`, archived ones included, refuses a wallet of any chain
  type but `canton` (`PRIVY_INVALID_RESPONSE`) and an archived wallet (`WALLET_OWNERSHIP_MISMATCH`: restored in Privy, never
  replaced by a new wallet and so a new party), reads the owner from the wallet's key quorum and refuses (`WALLET_OWNERSHIP_MISMATCH`, before
  any signing) an owner that is not exactly one key at threshold 1 without users or nested quorums, a wallet with
  additional signers, and an exported or imported wallet; it creates `canton` wallets owned by the authorization key
  with the policy IDs and idempotency key, and raw-signs `0x` + the hash with the request expiry. No authorization
  context for the key is `AUTHORIZATION_KEY_UNAVAILABLE` with no request to Privy, and so is a `sign_fns` signer that
  throws (retryable, no cause: no request reached Privy). Privy failures are
  `PRIVY_UNAVAILABLE` with `safeContext.privyStatus` only and no `cause`, since Privy's errors echo the response body;
  the app secret, the authorization key and signatures never reach a message, `safeContext` or `cause`. Every exact
  check (key, address, external ID, owner key, policy set, signature) stays in the core. Tested against a fake
  Privy HTTP API through a real `PrivyClient`.
- `PrivyNodeClient` and `PrivyNodeManagedWalletAdapterOptions` types.

### Changed

- **An organization party proposal (0.1.0-rc.15) signs only the recomputed topology multi-hash.** Its backend
  `prepareParty` (`organization`) runs the topology checks above before the proposal is issued, so before the wallet's
  policy and the Privy intent: a participant's wrong multi-hash, a foreign participant, a second transaction or another
  party, key or permission is -32603 `submitted: false`, and nothing is proposed. The intent is over the backend's own
  hash. `allocateParty` with `organization: true` checks the binding token's topology, signed hash and party hint
  again before the replay claim, the app's `allocate` hook and the ledger: a refusal there leaves the approved
  proposal unclaimed, so it stays allocatable once the cause is fixed. A 7-day proposal sent to the plain
  `allocateParty` is verified and then refused (-32602 "allocate it with organization: true"), never read as a forged
  token.
- `execute` checks the binding token's transaction (the backend's scheme, the recomputed hash, the subject and the
  times above) before the replay claim, as 0.1.0-rc.15 does for a token that carries no transaction: nothing refuses
  between the claim and the ledger with `submitted: false`, so a refused (forged) token never spends the claim.
- `organization.maxPartyTtlMs` (0.1.0-rc.15) no longer has to be at least the backend's `ttlMs`: the party proposal
  issuer accepts the longer of the two, as `organization.maxTtlMs` does, so a backend whose `ttlMs` is above 15 minutes
  (now up to 24 hours) and `maxPartyTtlMs` below it constructs.
- `npm run check:boundaries` also forbids `@privy-io/node` and `./privy-node.js` in the root, `/browser`, `/server`
  (and its modules) and `/node-sdk`, and checks that the built `/privy-node` JavaScript imports neither `@privy-io/node`
  (its declarations alone name it), a `node:` builtin nor the browser entry. `npm run smoke:package` checks that
  `/privy-node` loads and works without `@privy-io/node` installed.
- `npm run check:boundaries` now also walks the built import graph (`.js` and `.d.ts`) of each entry: `.`, `./browser`
  and `./server` may import only `dependencies` and never reach `/node-sdk`; `./node-sdk` may add its peer. It checks
  the dependency policy too (only the core dependencies; node-sdk an optional peer and a devDependency), and cleans
  `dist` before building. `npm run smoke:package` installs the tarball alone, checks the production tree holds only the
  core dependencies and no node-sdk, that `/node-sdk` fails to load without its peer, and then loads it with the peer
  installed. `npm run check:node-sdk-compat` runs against the devDependency pin and imports from `/node-sdk`.
- Custom `CantonPrivyCip103Ledger` ports and test doubles must return a real prepared transaction (the JSON API's base64
  protobuf, unchanged) and Canton's own 32-byte hash of it; a placeholder transaction or hash is now refused.
  `createNodeSdkCip103Ledger` already does.
- A privy-managed wallet whose `authorizationKey` is missing, blank or has no `keyRef` or `publicKeyDerBase64` (or a DER
  that is not base64) is now `AUTHORIZATION_KEY_UNAVAILABLE` (phase `authorization-key`), not `INVALID_SIGNING_REQUEST`
  (phase `input`). Either way it is refused before any Privy call, and no message names the key reference or the key.
  Raw signing passes Privy the trimmed `keyRef` that was validated, not the value as written.
- For an organization (`keyQuorum`) wallet, whether the app's authorization key is a quorum member is decided from the
  validated key (canonical P-256 SPKI), and a synchronous quorum signature (`quorum.authorizationKeyRefs`) and an
  `approveCantonPrivyOrganizationTransaction` with `{ authorizationKey: true }` (`authorizeIntent`) pass the validated
  (trimmed) `keyRef`, never the configuration's value as written.
- `/privy-node` does not implement organization wallets: it refuses a quorum-owned wallet as before
  (`WALLET_OWNERSHIP_MISMATCH`), refuses a `rawSign` carrying `quorum` before any request (`WALLET_OWNERSHIP_MISMATCH`,
  phase `raw-sign`), and offers neither `createKeyQuorumWallet` nor the intent methods, so the organization functions
  refuse it before Privy is asked. Its records report `additionalSignerIds: []` (a wallet with signers is refused), so
  the core also checks them against `wallet.additionalSignerIds`.

### Fixed

- Every `prepare` and `prepareParty` failure now carries `data.submitted: false`, as `findParty` failures and
  pre-ledger `execute` and `allocateParty` failures already did, so a client other than this SDK's provider reads it
  as not submitted (the README's "Server-level refusals carry `data.submitted: false`"). The provider already treated
  them so.
- `createNodeSdkPartyLedger` (`/node-sdk`) never caches an incomplete participant scan. node-sdk's directory cached
  every scan for `listCacheMs`, a `complete: false` one included, so default onboarding's rescan after an incomplete
  list (and every `listParties` for 30 s) was served the same truncated scan and never reached the participant. Now
  the callers sharing a scan in flight still get it, and the next `listParties` scans again; so does the one after a
  caller stopped waiting for a scan (its signal aborted), which may yet finish incomplete. A complete scan is cached as
  before, and the parties the port allocated are still listed after a rescan.

### Prepared-operation lifetime

- **The default stays 5 minutes; an explicit lifetime may now go up to 24 hours (was 15 minutes outside organization
  operations).** The ceiling is
  CIP-0107's window for end-user CC transactions, for asynchronous approval. `ttlMs` on `createCantonPrivyCip103Backend`
  and `createCantonPrivyServer` (`/server`, `/node-sdk`) takes 1 second to 24 hours, and `maxPreparedTtlMs` on both
  providers and both `onboardCantonPrivyParty` 1 ms to 24 hours; anything else (above the ceiling, zero, negative, not
  a whole number) is refused at construction with `INVALID_SIGNING_REQUEST`. A provider still accepts at most 5 minutes
  by default (deny by default): an app that wants long approval raises `ttlMs` on the backend and `maxPreparedTtlMs` on
  its providers, explicitly. The verifier accepts an operation of up to 24 hours from any instance holding the secret.
- New root exports: `CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS` (5 minutes) and `CANTON_PRIVY_MAX_PREPARED_TTL_MS` (24 hours).
- **The operation never outlives the ledger's bound.** Under hashing scheme V3 the backend sends the operation's expiry
  as the prepare request's `maxRecordTime`. The expiry is `min(issuedAt + ttlMs, a transfer's or burn request's
executeBefore, the maxRecordTime the prepared transaction carries)`, read from the transaction's own metadata, never
  from the port. Only hashing scheme V3 covers `maxRecordTime` (`@canton-network/core-tx-hashing` refuses a V2
  transaction that carries one, `FIELD_NOT_COVERED_BY_SCHEME`), so under V3 the synchronizer refuses the transaction
  after the expiry too; under V2 the backend sends no `maxRecordTime` and the binding token alone bounds the operation.
  A command whose `executeBefore` is less than a second away is refused before the ledger is called (-32602
  "The command's executeBefore leaves no time to sign or approve it.", `submitted: false`), even under a custom
  `authorizeCommand`; the default token-wallet policy already refused a past one. For an organization operation this
  replaces 0.1.0-rc.14's "The command's executeBefore leaves no time to approve it." before the ledger is asked. A transaction whose `maxRecordTime` is later than requested, or leaves less than a second to sign once the
  ledger answered, is -32603 `submitted: false` and nothing is issued.
- `CantonPrivyCip103Ledger.prepareSubmission` gains `input.maxRecordTime` (ISO-8601), required under
  `HASHING_SCHEME_VERSION_V3` and absent under V2. Ports forward it as the prepare request's `maxRecordTime`
  (**Breaking**, see above: a V3 transaction without it is refused). `createNodeSdkCip103Ledger` does.
- The internal issuer's `notAfterMs` (0.1.0-rc.14, for organization operations' `executeBefore`) bounds every
  transaction now: `expiresAt = min(issuedAt + lifetime, notAfterMs)`, where `notAfterMs` is the requested bound clamped
  to the transaction's `maxRecordTime`; a non-finite one is `INVALID_SIGNING_REQUEST`, and less than a second left
  `SIGNING_REQUEST_EXPIRED`. The issuer's `maxTtlMs` (the longest per-operation `ttlMs`, for organization operations)
  defaults to its `ttlMs` (it defaulted to 15 minutes) and may be up to 7 days (0.1.0-rc.15's bound for an
  organization party proposal), but a transaction is never issued for longer than 24 hours; verification, `inspect` and
  `close` accept a transaction of up to 24 hours and a party topology of up to 7 days from any instance holding the
  secret (0.1.0-rc.15 accepted only the verifying instance's own `maxTtlMs`; the HMAC binds the lifetime). A prepare whose preparation used up the whole lifetime is now -32602
  "The command's executeBefore leaves no time to approve it." (`submitted: false`) when a transfer's or burn's
  `executeBefore` set the bound, as for organization operations in 0.1.0-rc.14, and otherwise -32603 "Preparing the
  transaction used up its lifetime; nothing was signed." (`submitted: false`), where it was -32603 "The prepared
  transaction could not be issued.".
- An organization operation's own `ttlMs` (0.1.0-rc.14) is the base lifetime in place of the backend's `ttlMs`, under
  the same bounds: a transfer's or burn's `executeBefore` (now for every transaction, organization or not), and under
  hashing scheme V3 the prepare request's `maxRecordTime` and the transaction's own. `organization.maxTtlMs` still
  takes 15 minutes to 24 hours; the issuer accepts the longer of it and the backend's `ttlMs`.
- With a longer lifetime, execute's ledger deduplication period grows with it (up to 24 hours + 5 minutes, still under
  Canton's 7-day default maximum), and so do the replay-claim window and the window an approval may take.

### Declines, by code (breaking)

- **A Privy decline is detected by Privy's error codes, never by a message regex.** `signRawHash`'s only UI is Privy's
  MFA step; the user cancelling it is 4001 (`USER_REJECTED` in onboarding) when the rejection is `@privy-io/js-sdk-core`'s
  `code: "mfa_canceled"` (enrollment), `@privy-io/react-auth`'s client error `type: "client_error"` with message exactly
  "MFA canceled" (verification; Privy's own check), or a numeric `code: 4001` (an app's own prompt around
  `signRawHash`). The `/reject|cancel|declin/` match is gone: a Privy failure whose message only reads like a decline
  (a policy violation that "rejected" the request, `allowlist_rejected`, a plain "User rejected the request") is now
  the not-submitted failure it is (-32000 for a transaction, -32603 for a message, `PRIVY_SIGNING_FAILED` in
  onboarding), not 4001, and `isCantonPrivyUserRejection` is false for it. The dApp may retry, which asks `appConfirm`
  again.
- **`appConfirm` must resolve a boolean.** `false` is the user declining (4001, `USER_REJECTED`), as before; any other
  value (`undefined`, `"true"`, 1, an object) is now a failure (-32000 not submitted, `PRIVY_SIGNING_FAILED` not
  retryable), not a decline. Nothing is signed either way.
- Onboarding's `USER_REJECTED` carries `safeContext.declinedIn`: `app-confirm`, `privy-mfa` (Privy's MFA cancel), or
  `app-sign-wrapper` (a numeric 4001 from the app's own prompt around `signRawHash`, with its own message). Not on the
  provider's wire.
- `@privy-io/react-auth` `>=3.51.4 <4` is declared as an optional peer dependency (the SDK still never imports it; 3.51.4
  is the first release whose `signRawHash` runs Privy's MFA step). README "Supported Privy versions".
- `npm run check:boundaries` requires `@privy-io/react-auth` to be an optional peer and a devDependency, never a
  dependency (the core's import graph already admits only `dependencies`), and `npm run smoke:package` checks that
  installing the package alone does not install it.

### Tests

- Organization parties (0.1.0-rc.15) on this release's checks: a missing, blank or invalid `partyHint` refused before
  Privy, the party lookup or the ledger; the wallet looked up by its one derived external ID and created without
  `chainType`; a wrong topology multi-hash or a foreign participant refused before the policy and the intent; the
  intent over exactly the recomputed multi-hash; a failing lookup thrown at the proposal before any topology; a
  topology that no longer checks out at allocation refused before the claim, and the proposal then allocated by a
  resume; a live proposal's close asking `authorizeActor` for `close` with `kind: "party"`, and the members' approvals
  then allocating it; a 7-day proposal sent to the plain `allocateParty` refused as an organization's; a backend
  `ttlMs` of 24 hours next to a 15-minute `maxPartyTtlMs`; a repeated resume -32002 when the lookup fails or does not
  find the party. The tests run on the real topology Canton generates, so every proposal of one party has the same
  multi-hash (the `deterministicMultiHash` and `partyLookup` test options are gone); the tampered-ticket test's second
  proposal uses Canton's v30 message for another multi-hash. The issuer verifies a 7-day party topology from another
  instance whose own `maxTtlMs` is the default, refuses a transaction past 24 hours under a 7-day `maxTtlMs`, and
  refuses a `maxTtlMs` past 7 days. A forged execute refused for its transaction is refused the same way when repeated
  (never read as already submitted).
- Declines against Privy's real error classes (`PrivyClientError`, `PrivyApiError`, `PrivyErrorCode`) and predicates
  (`errorIndicatesMfaCanceled`, `errorIndicatesMfaTimeout`, `errorIndicatesMfaVerificationFailed`,
  `errorIndicatesMaxMfaRetries`): each decline shape is 4001 (transaction and message) and `USER_REJECTED` (onboarding),
  each failure shape is not, with nothing executed or allocated; non-boolean `appConfirm` results; a throwing getter or
  Proxy. A drift guard checks the pinned versions against react-auth's own pins and the peer range, and that
  react-auth's bundle still throws its unexported "MFA canceled" client error. `useSignRawHash`, `useCreateWallet` and
  `usePrivy().user` are type-checked against the SDK's seams. The two Privy-rejection tests now use the real MFA cancel
  shapes; the old message-only fixture is a failure test.
- Prepared-operation lifetime: the default, a 24-hour `ttlMs` signable until its expiry and verified on an instance
  whose own `ttlMs` is 1 minute, the ceiling and non-positive or fractional values refused at construction (issuer,
  backend, `createCantonPrivyServer`, both providers), clamping to an earlier `maxRecordTime` in a V3 prepared
  transaction's metadata (execute then -32002, ledger untouched) and to a transfer's or burn request's
  `executeBefore`, a V3 transaction carrying the requested `maxRecordTime` signed and executed, a port's echoed
  `maxRecordTime` ignored, a later or under-a-second `maxRecordTime` in the transaction refused, a V2 transaction
  carrying `maxRecordTime` refused through the real hash check (`FIELD_NOT_COVERED_BY_SCHEME`), a past
  `executeBefore` under a permissive policy, the default provider refusing a 6-minute operation, and
  `createNodeSdkCip103Ledger` posting `maxRecordTime` exactly under V3. The test ledger, like
  `createNodeSdkCip103Ledger`, forwards `maxRecordTime` under V3 only.
- Prepared-transaction binding: a correctly hashed transaction acting as another party, as the party and another, as
  no one, under another command ID, on another synchronizer, or on a synchronizer whose id only starts with the
  requested one is refused before the app, Privy or execute; the physical synchronizer form is accepted under V2 and
  V3. The captured participant vectors (which act as the vectors' own party, whose key the tests do not hold) are now
  checked directly (hash and metadata) and, end to end, refused as another party's transaction after their hash
  matched; end-to-end signing and execute run on transactions built with the same hashing library.
- `/privy-node`: an archived wallet is found (`include_archived`, by its one external ID) and refused, never
  replaced, with or without `allowCreate`; a throwing `sign_fns` signer is `AUTHORIZATION_KEY_UNAVAILABLE`, retryable,
  with no cause and no raw-sign request; `privyNodeAuthorizationKey` refuses the `wallet-api:` prefix; the
  managed seam raw-signs under the validated key reference even when the app's config object changes during the
  wallet lookup. The fake Privy API hides archived wallets unless `include_archived=true`, as Privy does.
- `npm run check:boundaries`: the root and `/browser` graphs refuse `@canton-network/core-tx-hashing` and
  `@canton-network/core-ledger-proto`; `/server` may load them. Declines: each decline shape's `declinedIn`
  (`privy-mfa` or `app-sign-wrapper`) and message. The cross-instance deduplication test now runs
  on a fixed clock (the lifetime is measured from before the ledger's prepare).
- Negative tests from the grant, end to end through the CIP-0103 backend and the browser provider: an execute whose
  binding token carries other prepared-transaction bytes under the original MAC, a token for the same operation issued
  under another secret with a genuine signature over the prepared hash, an extra `preparedTransaction` param, another
  operation's signature and another operation's token are each refused as not submitted, the ledger is never called,
  neither operation is used up, and each then executes exactly the bytes its prepare returned.
- Topology multi-hash (`test/party-topology.test.ts`): the multi-hash of a real Canton 3.7.2 generate-topology answer
  (v31 and v30) and of the three-transaction vector (in any order) from `canton-network/wallet`; a repeat counted once;
  agreement with `@canton-network/core-tx-visualizer` on the vectors and 200 random distinct sets; the decoder against
  the visualizer's on the vectors and generated v30 and v31 variants; the test encoder reproducing the real vectors byte
  for byte. Refused: another hash, zero or two transactions, a repeat, the three-transaction shape, another party,
  namespace, key or participant, a raw key, an extra key or key threshold 2, party threshold 2, an extra or foreign
  participant, observation or submission permission, a non-active v31 state or v30's onboarding flag, `REMOVE`, serial
  2, another mapping, proto versions 29 and 32 or a mislabeled one, an unknown, duplicate, out-of-order or default
  field, an unpacked usage, the deprecated scheme, invalid UTF-8, a non-minimal varint or length, truncated and
  trailing bytes, non-standard base64, more than 4096 characters, a participant id with `PAR::`; 500 random inputs never
  throw. End to end: v31 and v30 topologies issued under the backend's own hash and allocated; a tampered hash, a
  foreign participant or a second transaction refused before `appConfirm`, `signRawHash`, the managed policy and raw
  signing; a participant that cannot or does not name itself; forged binding tokens (hash A with topology B, a foreign
  participant with its own hash, two transactions) refused before the allocate hook and the ledger; a port without
  `participantId` refused at construction; `createNodeSdkPartyLedger`'s `participantId` (one read, retried after a
  failure, other shapes refused). The test party ledger now generates the real topology (deterministic per party, as
  Canton's is; the `deterministicMultiHash` option is gone), and so does the node-sdk compatibility check's participant.
- A managed wallet with no authorization key (missing, empty or blank fields, not base64) is refused on the provider,
  onboarding (with `allowCreate`) and `/privy-node` paths before any Privy request, wallet creation, policy call or
  ledger call, without its key reference or key in the error or `toSafeCantonPrivyError`.
- Organization wallets on this release's checks: the organization tests run on real prepared transactions and real
  topologies (the test ledger on the fixed clock), with `findWalletByExternalId`, no SDK `chainType` and a required
  `partyHint`, and the executed transaction is exactly the bytes the ledger prepared, whose recomputed hash the quorum
  signed. The issuer refuses a `notAfterMs` at, before or under a second after issuance (`SIGNING_REQUEST_EXPIRED`) or
  not finite (`INVALID_SIGNING_REQUEST`), and issues whole-millisecond timestamps on a fractional clock. `/privy-node`
  refuses a quorum-owned wallet, a synchronous quorum provider, a proposal and a quorum `rawSign`, with no request to
  Privy.
- No backward compatibility, refusals in place of fallbacks: `createCantonPrivyServer` without `ledger` (with or
  without `ledgerClient`/`userId`) is "ledger is required"; a `wallet-api:` authorization key is refused without
  echoing it; the managed wallet is looked up once, by the external ID derived from `resourceKey` alone, and without
  `allowCreate` a missing one is `MANAGED_WALLET_REQUIRES_RECOVERY` with no create, policy, raw signing or ledger call;
  a record whose address is the key's Solana or Stellar address is `WALLET_PUBLIC_KEY_MISMATCH` before the policy and
  raw signing, and `/privy-node` refuses a Privy `solana` or `stellar` wallet before any signing; a party port without
  `findParty` or `listParties` is refused at construction; a backend answering `findParty` with -32601 fails
  onboarding with nothing prepared, approved or signed; `listParties` refused with -32601, 4200 or 4100 fails listing
  and default onboarding, not submitted, with nothing looked up or prepared; the browser refuses a party list carrying
  `hintsChecked`; `listParties` looks up only the requested hints; the session fails a choice or recovery whose lookup
  fails, binding nothing and keeping the hint taken. A repeat onboarding now recovers through the lookup; the
  idempotent allocation (`already-existed`) is tested with a lookup that misses. Removed with their features: the
  legacy external-ID order, `hintsChecked`, the rc.5 create-without-lookup and the rc.6 default-hint fallbacks.
- Onboarding defaults: an incomplete list with no hosted party rejects `STATE_CONFLICT` after exactly two scans, with
  no lookup, prepare, approval or signature (an explicit `partyHint` still creates); a rescan that completes the list
  creates the suggested hint; a rescan that shows a hosted party recovers it; with no free hint and no hosted party,
  listing and default onboarding both reject `STATE_CONFLICT`; the first hosted party by hint is recovered, with no
  `privy-` preference. Managed onboarding without a valid `partyHint` (missing, blank, `::`, a non-ASCII character, a
  trailing `:`, 186 characters) is `INVALID_SIGNING_REQUEST` with no wallet lookup, creation (single-key or key
  quorum), policy, raw signing or ledger call, with and without `allowCreate`; the key-free hint check agrees with
  node-sdk's `buildExternalPartyId` hint for hint; `deriveCantonPrivyPartyId` requires its hint.
  `npm run smoke:package` checks that `deriveCantonPrivyPartyHint` is no longer exported.
- `createNodeSdkPartyLedger`: after an incomplete scan, the next `listParties` (onboarding's rescan) reaches the
  participant, within `listCacheMs`, and so does the one after it, while concurrent callers share one scan and a
  party the port allocated is still listed; the call after an aborted wait scans again; a complete scan is still cached.
- Managed-wallet records: a single-key record without `additionalSignerIds`, found or created, is
  `PRIVY_INVALID_RESPONSE` with no policy call, raw signing, topology or allocation; a single-key record reporting a
  signer none was configured for is `WALLET_OWNERSHIP_MISMATCH`. Every single-key test double (and the node-sdk
  compatibility script and the demo's in-memory Privy) reports `additionalSignerIds: []`.

### Dependencies

- Added `@canton-network/core-tx-visualizer` 1.18.0 (Apache-2.0) as an exact devDependency, the test oracle for the
  topology multi-hash and decoder (1.18.0 is the first release that unwraps the `UntypedVersionedMessage` and reads v31;
  its own `core-ledger-proto` 1.18.0 and `core-tx-hashing` 1.3.0 install under it, so the runtime pins stay 1.17.0 and
  1.2.0). No runtime dependency was added: the topology check uses `@noble/hashes`.
- `@fairmint/canton-node-sdk` moved from `dependencies` to an optional peer dependency (`>=0.0.297 <0.1.0`) and a
  devDependency (0.0.298, for the tests and the differential test).
- Added `@canton-network/core-tx-hashing` 1.2.0 (Apache-2.0; it brings `@canton-network/core-ledger-proto` and
  `@protobuf-ts/runtime`) and `@canton-network/core-ledger-proto` 1.17.0 (the version core-tx-hashing pins exactly; it
  decodes the prepared transaction's metadata). Only `./server` loads them: `src/server/prepared-hash.ts`, never the
  root or `/browser` entry. `npm run check:boundaries` now enforces that: the root and `/browser` import graphs may
  reach only `@noble/hashes` and `zod`.
- `LICENSE` carries `@fairmint/canton-node-sdk`'s MIT copyright and permission notice for the external-party code
  ported from it (`src/internal/external-parties.ts`), so the published package includes it.
- `@privy-io/node` is an optional peer dependency (`>=0.42.0 <0.43.0`, the first release with the `canton` chain type)
  and a devDependency (0.42.0), used for types by `/privy-node` only. The core installs without it.
- `@privy-io/react-auth` is an optional peer dependency (`>=3.51.4 <4`) and a devDependency (3.52.1), with
  `@privy-io/js-sdk-core` 0.81.0 and `@privy-io/api-base` 2.1.1 (react-auth's own pins) as devDependencies, for the
  decline and type tests only. A root `overrides` entry gives `@privy-io/node`'s optional `@solana/kit` peer the
  version react-auth's tree installs (8.6.0), since npm otherwise refuses the two together (`ERESOLVE`); it applies to
  this repository's install only, never to an app's.

## 0.1.0-rc.15

Organization parties approved over time. An organization wallet's own party is proposed once, and each member approves
it through a Privy raw-sign intent whenever they sign in, hours or days apart, as organization transactions already are.
The approval that meets the threshold gets Privy's signature, and the party is allocated. No member's access token is
stored, and no one has to be online at the same time. Synchronous onboarding with every approval in the call is
unchanged. Tested against a fake Privy only; not yet run against Privy's live API.

### Added

- **`proposeCantonPrivyOrganizationParty`**, **`approveCantonPrivyOrganizationParty`**,
  **`resumeCantonPrivyOrganizationParty`** and **`rejectCantonPrivyOrganizationParty`**, with
  `CantonPrivyOrganizationPartyTicket` (plain JSON, `kind: "party"`, holding the backend's binding token over the
  topology) and `CantonPrivyOrganizationPartyStatus` (`pending`, or `allocated` with outcome `created`,
  `already-existed` or `recovered`). Propose looks the party up first (a party the participant has is `recovered`, and
  nothing is proposed), finds the wallet (or creates it when `allowCreate` is true), runs backend `prepareParty` as an
  organization's proposal, asks the wallet's policy (a `party` intent) and creates a Privy intent over the exact
  multi-hash. Once Privy reports the intent `executed`, the signature is checked against the wallet's key over that
  multi-hash, and backend `allocateParty` allocates the party.
- **The same guarantees as transactions.** Every approval, rejection and resume first authenticates the ticket's
  binding token at the backend, and acts only on the operation it returns. A ticket whose intent or payload was
  swapped is `SIGNER_PARTY_MISMATCH` before Privy is asked. A rejected, expired, failed or dismissed proposal is closed
  in the replay store before it is reported, so it can never be allocated. An allocation claims the proposal just
  before the ledger is asked, inside `allocate()` when the backend has an `onboarding.allocate` hook, so it happens at
  most once. A hook that refuses the party, or returns without calling `allocate()`, leaves the approved proposal
  allocatable: its `submitted: false` answer is true, and a later resume allocates it.
- **A repeat after the allocation allocates nothing.** A second resume or approval finds the proposal already claimed.
  When the backend's `findParty` finds the party on the participant, the answer is `allocated` with outcome
  `recovered`. Otherwise it is -32002 (outcome unknown).
- **Backend:** `organization.maxPartyTtlMs` (default and maximum `CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS`, 7 days;
  at least 15 minutes). The wire `prepareParty` takes `organization?: { ttlMs? }`, `allocateParty` takes
  `organization?: true`, and `organizationAction` takes `kind?: "party"`. A party proposal needs `onboarding` and
  `organization`.
- **Why 7 days.** Canton sets no deadline between generating an external party's topology and allocating it.
  `generateExternalPartyTopology` builds a serial-1 `Replace` `PartyToParticipant` transaction with no timestamp, and
  `allocateExternalParty` checks only that serial and the synchronizer's current protocol version (Canton's
  `ApiPartyManagementService`). A synchronizer upgrade between the two makes the allocation fail; propose again then.
  So the bound is Privy's: an intent's expiry, which Privy defaults to 72 hours and documents no maximum for.

### Changed

- **`organization.authorizeActor` receives `kind`**: `"transaction"` or `"party"`. For a party, `propose` is asked at
  `prepareParty`, `approve` and `reject` at `organizationAction`, and `execute` before the allocation. A hook that
  ignores `kind` now also allows its members to propose and approve the organization's party. `onboarding.authorizeParty`
  is still asked at every `prepareParty`.
- **An organization's party proposal is claimed per proposal.** Every proposal of one party has the same topology, so
  the same operation ID. Its replay-store key is therefore derived from the operation ID, the request ID and the issue
  time, and closing one proposal never stops the next. Plain onboarding is unchanged: it is not claimed, and a repeat
  reports `already-existed`. A plain `allocateParty` refuses an organization's proposal (-32602), and an organization's
  allocation refuses a plain topology, so neither the actor hook nor the claim can be skipped.
- The binding issuer accepts a lifetime of up to 7 days for a party topology only. A transaction stays at 24 hours at
  most.
- An `execute` whose binding token carries no prepared transaction is refused before the replay claim (it was refused
  after it, with `submitted: false`, which spent the claim). Only a token signed with the backend's secret but issued
  without a transaction could reach that check.

## 0.1.0-rc.14

Organization wallets: a `privy-managed` `canton` wallet owned by a Privy key quorum (m-of-n users and P-256 keys), so
several people, or a delegate, approve each signature. Privy enforces who approves; the backend's command policy and the
wallet's `policy` stay the content check. Tested against a fake Privy only; not yet run against Privy's live API.

### Added

- **`wallet.keyQuorum`** (`PrivyKeyQuorumOwner`: `keyQuorumId`, `threshold`, `userIds`,
  `authorizationPublicKeysDerBase64`) and **`wallet.additionalSignerIds`**. Privy's wallet record
  (`PrivyManagedWalletRecord.ownerKeyQuorum`, `additionalSignerIds`) must match exactly: the quorum ID, the threshold,
  every member, no nested quorum, and exactly the configured additional signers (`WALLET_OWNERSHIP_MISMATCH`
  otherwise). The app's `authorizationKey` approves as one member only when it is one.
- **Synchronous quorum signing:** the managed provider's and onboarding's `approvals: { users: [{ userId, jwt }] }`.
  With the app's key (when a member), they go to the adapter's `rawSign` as `quorum: { authorizationKeyRefs,
userJwts }` (Privy's `authorization_context`). Too few approvals is refused before the policy or Privy is asked
  (`QUORUM_APPROVALS_INSUFFICIENT`, a new error code; -32000 with that `data.backendCode` from a provider).
- **Approval over time, through Privy raw-sign intents:** `proposeCantonPrivyOrganizationTransaction` (backend
  `prepare` with an explicit `ttlMs`, the wallet's policy, then an intent for the exact prepared hash),
  `approveCantonPrivyOrganizationTransaction` (one member: the app's key or a member's access token; the approval that
  meets the threshold also executes), `resumeCantonPrivyOrganizationTransaction` (pending, or verify Privy's signature
  against the party's key and execute) and `rejectCantonPrivyOrganizationTransaction`. The returned
  `CantonPrivyOrganizationTicket` is plain JSON holding the binding token: any instance with the backend's secret
  resumes it, and the ledger's deduplication (or a shared replay store) executes it once. Before any approval or
  rejection the backend authenticates the ticket's binding token and returns its operation; the ticket must hold exactly
  that operation, and the intent is read and checked (`RAW_SIGN`, this wallet, exactly that operation's hash), so a
  ticket whose payload and intent were swapped for another proposal's is `SIGNER_PARTY_MISMATCH` before Privy is asked.
  The execute is marked an organization's: a ticket built from a plain `prepare` is -32602 (`submitted: false`) and
  never skips `authorizeActor`. An approval or a rejection once the prepared operation expired is -32002 (outcome
  unknown, never `submitted: false`): a final approval may have executed it before its answer was lost.
- **Unsigned outcomes are judged by the operation, not one intent.** Another intent over the same hash may have
  executed it, and a pending answer may be stale, so every unsigned end (rejected, expired, failed, dismissed, or
  pending past the operation's expiry) first closes the operation at the backend (`organizationAction` `close`, with
  the hash the intent was over, which must be the authenticated payload): it claims the operation in the replay store
  as an execute would. Only a first claim reports `USER_REJECTED`, `SIGNING_REQUEST_EXPIRED` or
  `PRIVY_SIGNING_FAILED` (nothing submitted, and no execute is accepted any more); an operation already claimed is
  -32002, a later call after a close included, since the store cannot tell the two apart.
  `rejectCantonPrivyOrganizationTransaction` closes the operation too, and is -32002 (never `STATE_CONFLICT`) when the
  intent was already signed or the operation already closed or submitted, after rejecting a dangling `pending` intent
  at Privy all the same. A backend with `organization` therefore needs an
  explicit `replayStore`, one durable store shared by every instance. A still `pending` or `processing` intent closes
  the operation only once the authenticated operation expired by the backend's clock (the close carries the intent's
  `intentStatus`), and a resume authenticates the ticket first (`organizationAction` `inspect`, which accepts an
  expired operation and asks no one), so no field of a ticket, its `expiresAt` included, can close a live operation.
- **`CantonPrivyReplayStore.isClaimed`** (optional, read-only; the in-memory store implements it). When present, a
  resume or an approval of an operation already closed or submitted is -32002 at once, instead of `pending`, and no
  approval is recorded. It never claims; without it, behavior is unchanged.
- **Backend `organization: { authorizeActor, maxTtlMs? }`.** Deny by default: `authorizeActor({ auth, account,
action, operationId? })` must return exactly true for `propose` (at `prepare`), `approve` and `reject` (the new
  `organizationAction` op, which checks the binding token and signs nothing) and `execute` (before the replay claim).
  An organization `prepare` may live up to `maxTtlMs` (default and maximum `CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS`, 24
  hours, Canton's default preparation-time tolerance), and no longer than a token-wallet transfer's or burn's
  `executeBefore`, measured at issuance (time spent preparing counts) whatever the lifetime (`organization.ttlMs`, or
  the backend's own `ttlMs` for a synchronous quorum provider's `organization: {}`); less than 1 second left is -32602
  (`submitted: false`). Its execute deduplicates for that whole lifetime. `createCantonPrivyServer` does not serve
  `organizationAction` over HTTP.
- **Adapter methods** (optional, structural): `createKeyQuorumWallet`, `createRawSignIntent`, `getIntent`,
  `authorizeIntent`, `rejectIntent`; `rawSign` receives `quorum` for a quorum-owned wallet.

### Changed

- `PrivyManagedWalletRecord.ownerAuthorizationPublicKeyDerBase64` is optional: a record carries it or
  `ownerKeyQuorum`, exactly one. A single-key wallet is checked as before; when its record reports
  `additionalSignerIds`, they must now match the configured ones (none by default). `createWallet` takes no signers,
  so a single-key wallet with `additionalSignerIds` is refused by `allowCreate` before Privy is asked
  (`MANAGED_WALLET_REQUIRES_RECOVERY`).
- The managed and organization calls race their adapter, policy and in-process backend calls against `signal` with a
  listener removed once either side settles, so a long-lived signal reused for polling keeps none. The listener is
  installed before the call starts, so an abort raised inside it is `SIGNING_ABORTED` instead of a hang, and work
  started before the race (Privy's `rawSign`, the in-process backend) keeps a rejection handler, so its late failure
  after an abort is never unhandled. Wallet recovery and creation (`findWalletByExternalIds`, `createWallet`,
  `createKeyQuorumWallet`) are raced the same way, so a cancelled onboarding ends with `SIGNING_ABORTED` even when the
  adapter ignores the signal; a create Privy still finishes is recovered by its external ID next time.
- The wire `prepare` takes `organization?: { ttlMs? }`, and `CantonPrivyCip103Wire` has `organizationAction`
  (`approve`, `reject`, `inspect`, or `close` with `payloadHex` and `intentStatus`; its result carries the
  authenticated `operation`, and `claimed` when the store's `isClaimed` reports it). A backend without `organization` refuses both, so user-signed and
  single-key managed flows are unchanged. The wire `execute` takes `organization?: true`: the binding token must then be
  an organization operation's (-32602 otherwise, before the replay claim).

## 0.1.0-rc.13

Privy's native `canton` wallet, and only it. A Privy `canton` wallet is Ed25519 and its `address` is the key's Canton
fingerprint (`1220` and the SHA-256 digest), so Privy now shows the fingerprint the party ID ends with, where a Solana or
Stellar wallet showed an address of another chain. Privy signs the prepared hash directly with raw signing, as its
[Canton guide](https://docs.privy.io/wallets/using-wallets/other-chains/canton) describes.

### Breaking

- **Solana and Stellar wallets are no longer supported; a canton wallet is a new key and therefore a new party.** A
  party ID's namespace is its key's fingerprint, so parties made from Solana or Stellar keys stay bound to those keys:
  they cannot move to a canton wallet, and this release no longer signs for them. Privy cannot import an existing key as
  a `canton` wallet either (`@privy-io/node` 0.42 imports `ethereum`, `solana`, `stellar`, `tron`, `sui`, `aptos` and
  `xrpl` keys only). Apps with such parties stay on rc.12 until they onboard new ones; nothing migrates or replaces an
  existing wallet.
- **Browser `user-signed`: a Privy `canton` embedded wallet signing raw hashes.** The wallet is
  `{ kind: "user-signed", privyWallet, signRawHash, appConfirm, signingTimeoutMs? }`:
  - `privyWallet` is the user's linked `canton` embedded wallet (`privyCantonEmbeddedWallets(user)`), with its
    `publicKey` (Privy's `00` and the 32-byte key, hex). Its address must equal the key's fingerprint exactly
    (`WALLET_PUBLIC_KEY_MISMATCH`); another chain type or wallet client is refused (`INVALID_SIGNING_REQUEST`).
  - `signRawHash` is `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains`, called with
    `{ address, chainType: "canton", hash: "0x<hex>" }` (the prepared hash, the topology multi-hash or a message's
    bytes, unchanged). Its `0x` signature must be 64 bytes (`PRIVY_INVALID_RESPONSE` otherwise) and is verified against
    the party's key before anything is submitted, as before.
  - `appConfirm` is required. Privy's raw-hash signing takes no UI options and shows no approval window, so the app's
    dialog is the consent to every signature. `approval: "auto" | "prompt"` (and the rc.5 object form), `prompt`,
    `knownContracts`, `provider.setApproval`, `provider.getApproval`, `CantonPrivyUserSignedProvider`,
    `cantonPrivyApprovalState` and `CantonPrivyApprovalMode` are removed: there is no Privy modal to switch to. The
    browser provider is a plain `CantonPrivyCip103Provider`.
  - Removed: `signMessage` and the `PrivySolana*` types, `isPrivyEmbeddedWallet`, `pickPrivySolanaWallet`,
    `hasLinkedSolanaEmbeddedWallet`. Added: `PrivyCantonBrowserWallet`, `PrivyCantonSignRawHashInput`,
    `isPrivyCantonEmbeddedWallet`, `privyCantonEmbeddedWallets`, `pickPrivyCantonWallet`, `hasLinkedCantonEmbeddedWallet`.
- **`createCantonPrivySession`** takes `signRawHash` and Privy's extended-chains `createWallet` (called with
  `{ chainType: "canton" }`) in `update()`. `wallets` and `walletsReady` are optional: they default to the user's linked
  `canton` embedded wallets and `ready`. A wallet selects only when it can sign (its key checks against its address),
  and a wallet of another client is never auto-selected. The `approval` and `knownContracts` inputs, the snapshot's
  `approval`, `setApproval()` and the `set-approval` error phase are removed; `confirm` is the only consent.
- **Server `privy-managed`: `chainType: "canton"` only** (`PrivyManagedChain`, was `PrivyManagedEd25519Chain`). A
  Solana or Stellar config is refused, and so is a wallet Privy reports with another chain type. The wallet's address
  must equal `deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)` exactly. The owner authorization key, exact
  policy IDs and external IDs are checked as before; the external ID includes the chain type, so a `canton` wallet for a
  resource key is a new wallet, never the old one. `legacyExternalIds` stays (it is chain-agnostic), and must name a
  `canton` wallet.
- **Linked identity: `assertPrivyIdentityLinkedCantonKey` / `findPrivyIdentityLinkedCantonKey`** replace the Solana
  pair (`PrivyLinkedCantonWallet` replaces `PrivyLinkedSolanaWallet`), and are the server's default key check. They
  match a linked account of type `wallet`, chain type `canton` and wallet client `privy` (snake or camel case) whose
  address is exactly the key's fingerprint.
- **Root entry:** `solanaAddressToEd25519PublicKeyBase64`, `ed25519PublicKeyBase64ToSolanaAddress` and
  `ed25519PublicKeyBase64ToStellarAddress` are removed. Added: `privyCantonPublicKeyToBase64(publicKey)` (Privy's hex key,
  `00`-prefixed or raw, with or without `0x`, as canonical DER base64) and `privyCantonWalletPublicKeyBase64(wallet)`
  (that key, checked against the wallet's address).

### Unchanged

- The rc.6 `privy-<16 hex>` hint stays: it is derived from the key, not the chain, and remains the managed default and
  the fallback when a participant's party list is unavailable or cut short.
- Every security invariant: deny by default, the backend's checks, the exact owner key and policy set of a managed
  wallet, and signature verification against the party's key before submission.

## 0.1.0-rc.12

### Changed

- **Party discovery is node-sdk's.** Nothing in "find every party this key controls" is Privy-specific, so it now lives
  in `@fairmint/canton-node-sdk/external-parties` (browser-safe), which this package pins as a runtime dependency
  (`@fairmint/canton-node-sdk` 0.0.297). Only
  the Privy steps stay here: the Privy wallet's Ed25519 key, Privy signing and approval, the CIP-0103 server's
  per-caller binding, and the rc.6 `privy-<16 hex>` hint lookup for old parties.
  - `deriveCantonEd25519PublicKeyFingerprint` and the key checks (raw or DER, no small-order or non-canonical keys),
    `deriveCantonPrivyPartyId`, `suggestCantonPrivyPartyHint` and `validateCantonPrivyPartyHint` call node-sdk's
    `deriveCantonEd25519PublicKeyFingerprint`, `buildExternalPartyId`, `suggestExternalPartyHint` and
    `validateExternalPartyHint`. A refusal is still `INVALID_SIGNING_REQUEST`; a few messages now carry node-sdk's
    wording (a key of the wrong length, a party ID over 256 characters).
  - The backend's `listParties` runs node-sdk's `discoverExternalParties` over the port: the same namespace filter,
    exact lookups of the rc.6 default and the requested hints (at most 8), `hintsChecked: false`, and errors.
  - `createNodeSdkPartyLedger` is an adapter over node-sdk's `createExternalPartyDirectory`, with the same options,
    bounds (`listPageSize` 1000, `listMaxPages` 10, `listTimeoutMs` 10 s, `listCacheMs` 30 s), cache shared by every
    key, and allocation reconciliation. Its `listParties` now answers the key's parties sorted by hint.

### Fixed

- **Every small-order Ed25519 key is refused.** The small-order table (now node-sdk's) missed the order-8 point
  `c7176a…037a` and its sign twin, and held two encodings that are not small-order points: a typo since rc.1. Keys
  are now compared with their sign bit cleared against the five encodings of the eight torsion points.

### Changed (continued)

- **Hints follow the Daml-LF Party rule.** A party ID is at most 255 characters (it was 256, one more than Canton
  accepts), and a hint holds only ASCII letters, digits, spaces, `:`, `-` and `_`, with no `::` and no trailing `:`
  (`wallet:` would give the unparseable `wallet:::<fingerprint>`). `deriveCantonPrivyPartyId` and onboarding refuse
  others as `INVALID_SIGNING_REQUEST`, and `listParties` refuses such a requested hint (-32602). The participant
  never accepted those party IDs, so no existing party is affected.
- `npm run check:node-sdk-compat` checks the pinned node-sdk unless `CANTON_NODE_SDK_VERSION` names another.

## 0.1.0-rc.11

### Changed

- **A plain multi-line message is shown as typed, with no warning.** `describeCantonPrivySigningIntent` for a `message`
  intent keeps a single blank line between two lines of text (a paragraph break) as real line breaks. Until rc.10 any
  line break next to an empty line was written `\u{A}` and the prompt carried `Warning: Contains marked whitespace`, so
  every canton-node-sdk wallet ownership proof (a title and intro sentence, one blank line, then the fields) showed
  `\u{A}\u{A}` and the warning. A message of printable text, `\n` line breaks, at most one blank line in a row and no
  leading, trailing or doubled spaces is now shown exactly as signed, with no `Warning` line. The description stays
  lossless: every line break shown is one `\n` of the signed text, and everything else is unchanged. A line break that
  leads or ends the message or borders a run of two or more blank lines is still written `\u{A}`; tabs, `\r`, other
  control characters, zero-width and bidi characters, unusual Unicode spaces and leading, trailing or doubled spaces
  are still escaped, and each still adds the warning. An app that worked around the old escapes (an approval
  summary) can drop the workaround.

## 0.1.0-rc.10

Fixes to rc.9's setup session and identity-token reader in `@fairmint/canton-privy-sdk/browser`.

### Changed

- **`createWallet()` never makes a second key for a user who has one.** It is now also refused `wallet-exists`
  whenever Privy lists an embedded wallet, whatever is selected (an external wallet, or nothing) and whatever
  `linkedAccounts` says. Every refusal is read from the current state (plus the create holds of this login): Privy
  enforces one embedded wallet per user, since its `createWallet()` without `createAdditional` (the session never
  passes it) throws "User already has an embedded wallet.", and the session now answers that refusal `wallet-exists`
  (it was `failed`), releases the hold and selects the wallet once Privy lists it. The refusals are checked again when
  the write latch runs the step.
- **A later login never takes the previous login's embedded wallets.** After a logout or another user `id`, Privy's
  list can lag and still show the previous user's wallet for any number of renders, empty or beside the new user's
  own. For the page's lifetime the session records each embedded wallet's owner (the login, by `id` or alone when it
  has none, on whose ready list it appeared while not another owner's, or that created it); an embedded wallet
  recorded for another owner is never auto-selected, never held over an empty or loading list, and does not block the
  current user's create, unless the current user's `linkedAccounts` links its address. Auto-select picks among the
  other wallets, a linked embedded one first, so the new user's own wallet is selected as soon as Privy lists it. The
  `select` step may list the previous user's wallet, with nothing selected, until Privy catches up. A user returning
  with the same `id` gets their own wallet again, whatever logins came between. `setWallet()` may still pick an
  excluded wallet (kept while listed, not held over an empty list). A page's first login is unchanged. The rule is
  id-based: while Privy's first states after a logout still carry the old user object, or no `id`, it cannot tell the
  users apart, and a wallet recorded for the wrong user then stays excluded for the other until `linkedAccounts` links it; an in-place switch whose first states carry no `id` is taken for the same user until an
  `id` arrives (a known gap). Privy itself still refuses a real second wallet.
- **New refusal `not-ready`.** `createWallet()` while Privy's wallet list is not ready (`walletStep` `loading`) is
  refused `not-ready` (it called Privy): the list may still bring the user's embedded wallet. Add it to an exhaustive
  switch over `CantonPrivySessionRefusal`.
- **The identity-token reader follows the app's pushes.** Once `userChanged()` has been called, the reader takes the
  user from its calls only and does not sample `userId` (a ref that lags the push no longer drops the new user's
  fetch), except while the last call gave no id: reads then sample `userId`, and the session pushes the id once it
  arrives, so an id-less login's "no token" mark never outlives it. A call naming another user than the last call (null
  after a logout counts, so a logout then a login of the same user are two changes; the first call and a call with no
  id always count) drops every pending fetch and clears the "no token" mark; a repeated call for the same user keeps
  them. In rc.9 a push naming a user a read had already sampled kept that read's fetch, which could have run before
  Privy's session caught up. Before the first call, sampling works as in rc.9. A fetch's end never records a change.

### Fixed

- A session step no longer writes state after a wallet change or logout that lands between a helper's last check and
  its caller resuming (`load`, `refreshParties`, `choose`, `create`).

## 0.1.0-rc.9

Framework-free browser controllers, so an app's Privy wallet page is display and wiring only. Nothing from rc.8 is
removed or changed; everything below is new in `@fairmint/canton-privy-sdk/browser`.

### Breaking (against earlier rc.9 builds)

- **`CantonPrivyConfirmQueue.settle(id, approved)`** replaces `settle(approved)`: the dialog answers the request it
  shows by its `id`, and a settle for any other `id` (a request already answered, aborted or disposed) does nothing.
  An id-less answer let a late click from an aborted request approve the next one, and in `auto` the dialog is the
  only consent. Migration: bind the buttons to the id of the request the dialog rendered (the snapshot it received
  as props or in its render's closure), for example `<Dialog key={request.id} request={request} />` whose approve is
  `() => queue.settle(request.id, true)`. Never read the id from `queue.getSnapshot()` inside the click handler: that
  reads the request open when the click lands, so a stale click would approve a request the user never saw. Key the
  dialog by `request.id` (or re-arm its buttons) so a button never carries over from one request to the next.
  Request ids are unique across every queue in the page (one module-wide counter), so a queue recreated per
  session or per component never reissues an id an older queue's dialog is still keyed or bound by. The demo's
  app-confirm dialog follows the same rules: it is keyed by its confirmation's id, answers by that id
  (`answerConfirm(id, confirmed)`) and arms Confirm after a short delay.
- **`createPrivyIdentityTokenReader` validates `timeoutMs`.** A `timeoutMs` that is not a whole number from 1 to
  2147483647 (the timer limit) now throws `INVALID_SIGNING_REQUEST` at construction, as
  `createCantonPrivyFetchClient` does, instead of falling back to the default.
- **The reader must hear of user changes.** `createPrivyIdentityTokenReader` now returns a
  `PrivyIdentityTokenReader`: still callable as before, plus `userChanged(userId)`. Sampling `userId` at reads cannot
  see an A -> B -> A change with no read in between, so a fetch that ran under B's Privy session was answered to A
  (or its none marked A as having no token). `userChanged(userId)` with a user the reader has not seen yet discards
  every pending fetch (callers get null, nobody is marked) and clears the mark; with the user a read already sampled
  it does nothing, so a read that ran before the push (a child's mount effect runs before the parent's user-change
  effect, so the first backend call after a login is such a read) keeps its token, and a repeated push is harmless.
  Called without an id it always discards (it cannot tell whether a read already saw the change), so pass the id.
  Migration: pass the reader to `createCantonPrivySession` as `identityTokenReader` (the session calls it with the
  new `id`, or null after a logout, at every login, logout and user `id` change; pass `user` with its `id`), or call
  `reader.userChanged(user?.id ?? null)` from the app's Privy user-change effect. The sampling stays as a second
  guard.
- **No second create while a created wallet is unlisted.** After `createWallet()` succeeds and until Privy lists the
  new wallet, `walletStep` is `unlisted` (it was `create`) and `createWallet()` is refused `wallet-exists` without
  calling Privy (it called Privy again). The hold ends when the wallet is listed, on logout, or on another user; a
  wallet change (`setWallet`, to another wallet or none) moves only the selection and keeps the hold. The hold starts
  when `createWallet()` calls Privy's create, not when Privy answers: a create a wallet change superseded (it answers
  `superseded`) holds while Privy still runs it and, once Privy finishes, until the wallet is listed; a create Privy
  rejects releases it, and one that a logout or another user superseded holds nothing for the next user.
- **Another user `id` is a logout.** `PrivyUserLike` gains an optional `id`; when `update()` sees it change from one
  `id` to another without a logout in between, the session forgets the old user's wallet, context, parties, party and
  last failure as a logout would. An update without an `id` never counts as another user.

### Added

- **Setup session.** `createCantonPrivySession(input)` runs the whole Privy setup as one observable
  (`subscribe`/`getSnapshot`, usable with `useSyncExternalStore`; no React import). The page pushes Privy's hook
  outputs with `update({ ready, authenticated, user, walletsReady, wallets, signMessage, createWallet })`. The snapshot
  carries codes only: `phase` (`login`, `wallet`, `load`, `choose-party`, `build-provider`, `ready`), `operation`,
  `busy`, `walletStep`, `wallet`, `keyFingerprint`, `context`, `parties` (`cantonPrivyPartyChoices` rows, each with
  `missing`: the backend answered that the participant lacks a row the list left out),
  `partiesComplete`, `suggestedHint`, `partyId`, `approval`, `provider`, `lastChoice` (with `policyFollowed`),
  `buildFailed` and `error { phase, error }`. A failed provider build stays visible (`buildFailed`, and `error` when no
  step failure is shown) until `retry()` or another party, wallet or login, whatever other step runs meanwhile. Actions (`createWallet`, `load({ recoverPreferred })`, `refreshParties`, `choose`, `create`,
  `retry`) answer `done`, `failed`, `superseded` or `refused` with a reason code; `setApproval` switches the provider in
  place and rolls back when it refuses.
  - The app's backend facts come in as inputs: `backend({ purpose, signal })` (so the app can vary headers per call:
    `list-parties`, `recover-party`, `choose-party`, `create-party`, `provider`), `loadContext` (audience, network id,
    `partyPolicy`) and an optional `refreshPolicy`.
  - A wallet change aborts the old wallet's calls, a party change disconnects the old provider, and a provider whose
    build finishes after its context ended is disconnected, never published. A logout forgets the wallet, context,
    parties, party and last failure; a change to another wallet (or none) forgets the last failure too.
  - Steps run inside an optional shared write latch (`CantonPrivyWriteLatch`, which node-sdk's `WriteLatch` satisfies),
    and the provider is not built while anyone holds it. A latch refusal maps to `busy` or `disposed` by its `reason`
    (anything else, or a rejecting `run`, is `latch-unavailable`); a step calls `markSubmitted()` before creating a
    party (a choice is a lookup and submits nothing). A step the latch abandons after it took effect (a party in use, a list loaded) answers
    `done` and keeps it; `superseded` means nothing was published. A returning visit's restore refused `busy` waits
    for the latch's next release or the next `update()`, never retrying in a loop.
  - Choosing another party drops the old party's provider at once, before the follow-up re-list and policy re-read.
  - Recovery (`load({ recoverPreferred })`, `restore()`) only looks the preferred party up (`findParty`): it never
    approves, signs, prepares or allocates, and when the participant lacks the party the session stays at
    `choose-party` (with the same lookup rules as `choose` below). `choose` also only looks the party up (`findParty`, purpose `choose-party`), every time, even for
    a `missing` row (a party that appeared since is chosen and its mark cleared): it never approves, signs or
    allocates, and a party the backend says the participant lacks is refused `missing-party`. Only the backend's
    positive not-found answer counts as missing, and only a row the list left out (`listed: false`) is ever marked
    `missing`; a listed row's hint is always `taken`. A backend without `findParty` (-32601) is "unavailable", not
    missing: a listed row this participant hosts is bound by its listed party ID, while a listed `not-hosted` row and
    an unlisted one are refused `lookup-unavailable` and stay unmarked. Such an unlisted row's hint stays `taken` for
    `create` as well, on purpose: without `findParty`, `create`'s onboarding cannot look the party up either, so it would
    ask the user to approve and sign a topology for a party that may already exist. The way on is another hint, or a
    backend that answers `findParty`. A new list (`load`, `refreshParties`, a
    choice's re-list) drops the marks of rows it lists and keeps those of rows it still leaves out. Any lookup that finds the party (a choice or a later recovery) clears its mark. Creating a party is always the user's explicit `create`,
    which may take a `missing` row's hint.
  - A logout supersedes any step in flight, the first `createWallet()` included. The selected wallet, its party and
    provider hold while Privy's wallet list is loading or momentarily empty; only a list that really leaves the wallet
    out drops it.
  - Every successful policy re-read replaces the cached `partyPolicy` (an absent one clears it); only a failed re-read
    keeps it. A later approval switch that succeeds clears a `set-approval` failure.
  - A step's work is always observed, so its rejection after the step was superseded is never unhandled.
  - The hint used per wallet address is remembered under `${storageKey}.party-prefix` (default `canton-privy`); a
    storage that throws behaves as empty.
  - `asWalletOption()` returns the session as a live wallet option, structurally node-sdk's `LiveWalletOption` (this
    package still does not depend on node-sdk); its `restore()` runs one silent `load({ recoverPreferred: true })` once
    the user is logged in, again after a logout or wallet change, and again when called while nothing is loaded.
- **Approval dialog queue.** `createCantonPrivyConfirmQueue({ knownContracts })`: `confirm` (pass it as `appConfirm`)
  describes the intent and asks; `ask(content, signal)` asks with ready content. One request at a time, an abort closes
  it as declined, a description too large to show in full declines, and `settle(request.id, approved)` answers that
  request once (an id that is not the open request's does nothing).
- **Identity token.** `createPrivyIdentityTokenReader({ current, fetch, userId, timeoutMs })` reads Privy's cached
  identity token first, shares one fetch among the same user's concurrent callers, and does not ask again for a user
  a fetch answered none for (a user change clears it). A fetch counts only while
  no user change was seen since it started (the reader sees `userId` at each call and at each fetch's end): a change
  drops every pending fetch, so a read after it (A -> B -> A included) starts a fresh fetch in the new session, and
  the dropped fetch's answer goes to no caller and marks no one missing. A fetch that does not settle within
  `timeoutMs` (default 15 s; 1 to 2147483647 ms) answers null, is dropped, and marks no one missing; a rejected fetch
  (a 429, a network blip) answers null and marks no one missing either, so one transient failure never leaves the
  user without a token: only a fetch that resolved with no token marks the user. `reader.userChanged(userId)` (called
  by the session given `identityTokenReader`, or by the app's user-change effect) drops every pending fetch when the
  reader has not seen that user yet, which also covers an A -> B -> A change that no read sampled, and keeps a fetch a
  read already started for it. Every push clears the missing mark, and a fetch pending at a push marks no one: a
  read's `userId` sample can lag the push (the app's ref and the session update on different ticks), so after a
  logout a read could sample the old user, fetch while logged out and mark that user missing; the user's next login
  push clears it.
- `StorageLike` (`getItem`, `setItem`, `removeItem`).

## 0.1.0-rc.8

App-facing helpers for a party picker and an approval switch, typed refusal reasons, a fetch-client deadline, and a
configurable burn window. Nothing is removed; the only behaviour change is the opt-in options below.

### Added

- **Party picker helpers (root).** `validateCantonPrivyPartyHint(hint, taken?)` checks a new party's hint and answers a
  code (`empty`, `too-long` over 40, `charset`, `taken`) or null; it is for new names only (existing parties keep
  their hints, which may be longer). `cantonPrivyPartyChoices`, `preferredCantonPrivyParty` and
  `cantonPrivyCreatePartyBlocker` turn `listParties`' answer plus the app's `partyPolicy: { storedPartyId,
choiceBlocker }` into rows (`current`, `stored`, `listed`, `blocker: "not-hosted" | null`), a returning visit's
  pick, and a create blocker (`"policy"` or a hint code). Codes only, no UI text.
- **Decline detection (root).** `isCantonPrivyUserRejection(error)`: true for the provider's 4001 (the app's
  `appConfirm` resolved false, or Privy's prompt was cancelled) and onboarding's `USER_REJECTED`; false for a managed
  policy denial (4001 with `data.backendCode: "MANAGED_POLICY_DENIED"`) and everything else. Apps no longer match
  messages.
- **Approval lines.** `describeCantonPrivySigningIntent` now returns `CantonPrivyIntentDescription`: `details` (always
  present) and the same lines as `lines: [label, value][]`, for a dialog that renders rows.
- **Browser helpers.** `pickPrivySolanaWallet(wallets)` (embedded first), `hasLinkedSolanaEmbeddedWallet(user)` (the
  check Privy's `createWallet` makes before refusing a second one), `cantonPrivyApprovalState(wallet, requested)`
  (`{ requested, effective, lockedReason: "external-wallet" | null }`, with `effective` the provider's rule: `"prompt"`
  until an embedded wallet is selected) and `createCantonPrivyUserSignedWallet(options)`.
- **Fetch-client deadline and signal.** `createCantonPrivyFetchClient({ timeoutMs, signal })`: a call that runs out
  is aborted and rejects with -32603 `data.transport: "timeout"` (sent: outcome unknown), even when a custom fetch or
  its body read ignores the signal; `signal` aborts every call
  of the client, and an abort before dispatch (including while `getHeaders` is pending) submits nothing. `timeoutMs` above
  2147483647 (the timer limit) throws `INVALID_SIGNING_REQUEST` at construction.
- **Party refusal reasons.** `new CantonPrivyPartyRefusedError(message, { reason })` sends `reason` to the browser as
  `error.data.reason` (bounded: non-empty, single-line, at most `CANTON_PRIVY_CIP103_MAX_REASON_LENGTH`, 300);
  `message` stays on the server. `CantonPrivyCip103Error` surfaces a valid `data.reason` as `reason`.
  `onboarding.authorizeParty` may now throw it too (before, any throw there was -32603); a refused `prepareParty`
  answers `data.submitted: false` like the other onboarding refusals.
- **Burn window.** `cantonPrivyTokenWalletPolicy({ burn: { maxExecuteBeforeMs, requireUtcInstant } })` narrows burn
  requests to a shorter `executeBefore` window and to `toISOString()` UTC instants; the backend and
  `createCantonPrivyServer` take it as `tokenWallet: { burn }` for their default policy. Passing `tokenWallet` together with `authorizeCommand`, or a
  `tokenWallet` or `burn` that is not an object (an array included) or has other keys, throws `INVALID_SIGNING_REQUEST` at construction instead of
  being ignored.

### Release note

- The owner's release of an expired Canton Coin lock (`releaseExpiredLock`, `LockedAmulet_OwnerExpireLockV2`, listed
  under rc.7) is in this release unchanged.

## 0.1.0-rc.7

Know the parties a key has on this participant before onboarding, short default hints, and one critical section around
allocation.

### Breaking

- **The browser party ID is no longer derivable from the key.** Browser `onboardCantonPrivyParty` without `partyHint`
  now recovers a hosted party of the key or creates `wallet::<fp>` (or `hintBase`, made unique), where rc.6 always
  targeted `privy-<16 hex>::<fp>`. Code that computes a user's party with `deriveCantonPrivyPartyId(key)` disagrees with
  what a new user gets: store the `partyId` onboarding returns (or list it). To keep the old target, pass
  `partyHint: deriveCantonPrivyPartyHint(key)`. Existing rc.6 parties are still found and recovered.
- **`resolveAccount` is asked with `{ op: "listParties" }`.** Like `findParty` and `prepareParty`, it must not require
  the app's own party record for it (the claimed account is rc.6's `deriveCantonPrivyPartyId(key)`; only its key
  counts). An rc.6-era `resolveAccount` that enumerates the ops it allows still works: a 4100 (or 4200, or -32601)
  refusal of `listParties` makes the browser fall back to rc.6's default hint, so default onboarding keeps working, but
  the app gets no party list until it allows `listParties`.

### Added

- **Expired Canton Coin locks (node-sdk's `reclaimLockedTokens`).** New token-wallet action `releaseExpiredLock`: the
  default policy allows `LockedAmulet_OwnerExpireLockV2` on `#splice-amulet:Splice.Amulet:LockedAmulet` with its empty
  argument only (Splice makes the owner its only controller and refuses it before the lock expires; it only unlocks the
  owner's own Canton Coin). The approval reads "Unlock expired lock", with the amount, instrument and expiry when
  `knownContracts.holdings` (node-sdk's `WalletState.holdings`, new optional field) names the signer's locked holding.
  `reclaimLockedTokens`' withdrawals of expired offers (DA and Canton Coin) were already allowed and described as
  `withdrawTransferOffer`. An app that lists `actions` explicitly does not get it until it adds it.
- **Party discovery.** New wire op `listParties` (a read: no `writes` gate, read budget, records nothing): every party
  of the caller's key that this participant knows (namespace = key fingerprint), as `{ parties: [{ partyId, partyHint,
hostedHere }], complete }`, sorted by hint. Parties of the key on other participants are not visible.
  `listCantonPrivyParties({ wallet, backend, hintBase?, signal? })` (`/browser`) adds `suggestedHint`, a hint the
  backend confirmed free, for "create another". It never calls `findParty` (which records the party on a server with
  `onAllocated`); a backend that cannot list answers no parties and rc.6's default hint.
- The party port gains optional `listParties({ publicKeyBase64, publicKeyFingerprint, signal? })`.
  `createNodeSdkPartyLedger` implements it over `GET /v2/parties` (node-sdk's `ListKnownParties`): one scan of the
  participant's party store answers every key for `listCacheMs` (30 s; concurrent calls share it, parties it allocates
  are added at once), bounded by `listPageSize` (1000), `listMaxPages` (10) and `listTimeoutMs` (10 s, a stalled page
  included: the request is aborted at the deadline); `complete: false` when a bound stops it. When the list is
  incomplete, or the port can only look parties up, the backend looks up the requested `hints` (at most 8) and rc.6's
  default hint exactly; the browser asks for its suggestions in batches of 4, up to 16, so it never suggests a hint
  nothing checked (`STATE_CONFLICT` from `listCantonPrivyParties` when none is free). The lookups stop when the
  request's signal aborts; a port with `listParties` but no `findParty` whose list is incomplete answers the parties
  its scan found with `hintsChecked: false` when hints are asked, so the browser still recovers a hosted party it
  found and otherwise falls back to rc.6's default hint, never to an unchecked short hint.
- `CantonPrivyCip103Backend.handle(body, auth, { signal? })`: `createCantonPrivyServer` passes the request's signal,
  which the party listing and the `allocate` hook receive.
- **`suggestCantonPrivyPartyHint({ base?, taken? })`** and **`CANTON_PRIVY_DEFAULT_PARTY_HINT`** (`wallet`) (root): a
  short hint from the app's base name (lowercase `a-z0-9-`, at most 24 characters), made unique with `-2`, `-3`, ...
  The hint is public and permanent on the ledger: pass an app label or a user-picked nickname, never personal data.
- **`onboarding.allocate(input)`**: the app's critical section around the ledger allocation (lock, recheck,
  `await input.allocate()`, persist). The backend hook gets `{ auth, account, partyId, partyHint, signal?, allocate }`;
  `createCantonPrivyServer`'s gets the verified `caller` instead of `auth` (`CantonPrivyServerAllocateInput`).
  `allocate()` resolves only with a checked `created` or `already-existed`. The backend sets no deadline on the hook:
  it must settle on its own. **`CantonPrivyPartyRefusedError`** (`/server`) thrown before `allocate()` answers -32000
  "Party not allowed." (`category: "not-allowed"`, `submitted: false`); another throw before it, or no `allocate()`
  at all, is -32603 not submitted; once `allocate()` was called, any failure is -32002 (outcome unknown).

### Changed

- **Browser `onboardCantonPrivyParty` without `partyHint`** reads `listParties` first: it recovers a hosted party of the
  key (rc.6's `privy-<16 hex>` first, else the first by hint; with several, the pick is deterministic but silent, so
  apps that let the user choose list first and pass `partyHint`), else, when the list is complete, creates a party under
  a short confirmed-free hint (`hintBase`, new option, else `wallet`). With an incomplete list and no hosted party found
  (a lookup-only port included), it keeps rc.6's `privy-<16 hex>`, the same party for the key every time.
- **Unchanged on purpose:** the managed (`/server`) entry and `deriveCantonPrivyPartyId` keep `privy-<16 hex>` as their
  default. A managed wallet has no user to list for or choose, and server code that derives the managed party from the
  key keeps working.

## 0.1.0-rc.6

Batteries included: a few lines per side for the common case, with deny-by-default writes and recovery that never
signs. Release candidates may break; the one break below has a migration line.

### Added

- **`createCantonPrivyServer({ ledgerClient, userId, audience, network, secret, verifyRequest, writes, ... })`**
  (`/server`): the CIP-0103 backend and party onboarding behind one fetch-style `handle(request): Promise<Response>`.
  GET answers the browser's configuration to an authenticated caller; POST is checked for body size (413, default
  4 MiB), JSON content type (415), JSON (400), a known operation (404, before authentication), `verifyRequest` (401),
  the `writes` gate (deny by default: `prepare`, `execute`, `prepareParty` and `allocateParty` need `writes` to return
  exactly true) and a per-caller rate limit (429 with `retry-after`; 120 reads and 10 writes a minute, charged before
  the `writes` gate so refused writes spend the budget; a throwing limiter fails closed). Construction refuses a
  `ledgerClient` with no configured party when `synchronizerId` is left out. Server-level refusals carry `submitted: false` and `cache-control: no-store`. The SDK never
  logs; `onError` events never carry the request, headers, body, binding tokens, signatures or the secret.
- **`createInMemoryCantonPrivyRateLimiter({ maxTrackedKeys?, now? })`** and the `CantonPrivyRateLimiter` port for a
  shared limiter.
- **Approval mode per signature** (`/browser`): `approval: "auto" | "prompt"` (default `"prompt"`) with `appConfirm`,
  `prompt` and a `knownContracts` getter read at every signature. `"auto"` uses `appConfirm` for Privy's embedded
  wallet and falls back to Privy's prompt for any other wallet. `provider.setApproval(mode)` switches the mode from the
  next signature without rebuilding the provider; a signature whose approval already started (after the backend's
  `prepare`) keeps its mode. `provider.getApproval()`, the
  `CantonPrivyUserSignedProvider` type, and `isPrivyEmbeddedWallet(wallet)` are exported.
- **`isCantonPrivyProvider(value)`** (root): true only for a provider this SDK built, of either kind.
- **Party onboarding with recovery.** New wire op `findParty`; both `onboardCantonPrivyParty` entries look up the
  exact party first and return it as `outcome: "recovered"` with no approval and no signature, otherwise create it.
  `onboarding.onAllocated(event)` stores the app's record (created, already-existed and recovered). A party that exists
  but is not hosted on this participant is refused. In `createCantonPrivyServer`, creating a party needs `writes`, and
  so does `findParty` once `onAllocated` is set (a hit records the party).
- **`deriveCantonPrivyPartyHint(key)`** (`privy-<16 hex>`) and **`deriveCantonPrivyPartyId(key, hint?)`** (root).
- **`createNodeSdkPartyLedger({ ledgerClient, identityProviderId?, userId? })`** (`/server`): the party port over node-sdk's
  client (generate topology, allocate with `ALREADY_EXISTS` confirmed by the lookup, find the party). A non-empty
  `identityProviderId` goes to both the allocation and the lookup (`identity-provider-id` query parameter).
  A non-empty `userId` goes with the allocation, so the participant grants that user `CanActAs` on the new party;
  `createCantonPrivyServer` passes its own `userId` (the user that prepares and executes).
- **Backend `authorize` hook**, in front of the command policy (custom or default), with the parsed token-wallet
  `action`: both must return exactly true; deny wins and a throw refuses.
- **Synchronizer auto-resolution**: `ledger.connectedSynchronizers()` (optional port member, implemented by
  `createNodeSdkCip103Ledger` for `synchronizerParty` or node-sdk's configured party), cached 60 seconds.
- The backend's **`subjectOf(auth)`** option names the caller in `onError`'s `event.subject`; `onError` never receives
  `auth` itself.

### Changed

- **Breaking (types):** `CantonPrivyPartyResult` is a union. Check `recovered` (or `outcome === "recovered"`) before
  reading `receipt`: a recovered party has none.
- `wallet.approval`'s object form is deprecated: use `approval: "auto" | "prompt"`, `appConfirm` and `prompt`
  (`{ mode: "privy-prompt", prompt }` → `approval: "prompt", prompt`; `{ mode: "app-confirm", confirm }` →
  `approval: "auto", appConfirm: confirm`). The object form keeps its rc.5 behavior, including the refusal of
  `app-confirm` for a non-embedded wallet. `approval` may be omitted (`"prompt"`).
- `onboardCantonPrivyParty`'s `requestId` and `partyHint` are optional (both entries): the hint is derived from the
  key and the request ID is stable for the audience and party.
- `createCantonPrivyCip103Backend`'s `replayStore` (default: in memory, one instance; across instances the ledger's
  deduplication is the guard) and `synchronizerId` (default: the ledger's one connected synchronizer) are optional.
- New wire op `findParty`: an rc.6 browser falls back to creation when its server is rc.5 (-32601). An rc.5 browser on
  an rc.6 server is unaffected.
- `scripts/check-entry-boundaries.mjs` also refuses any import of `server/` from the root, the browser entry and
  `internal/`.

## 0.1.0-rc.5

Opinionated, replay-safe defaults for outside integrators. Release candidates may break; every break below has a
migration line.

### Added

- **Ledger-side replay guard.** The backend passes `deduplicationPeriodMs` (the longer of `ttlMs` and the
  operation's own lifetime, plus `CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS`, 5 minutes) to `executeSubmissionAndWait`, so the participant refuses
  a replay of a signed operation on any instance (`DUPLICATE_COMMAND`, answered as -32002).
- **`createNodeSdkCip103Ledger({ ledgerClient, userId })`** (`/server`): the ready transaction port over
  `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient` (structural; no dependency, no casts). It forwards the
  deduplication period and remembers a participant that does not serve the paged ACS read.
- **Token-wallet rules for every `createWallet` action**, with argument predicates (deny by default):
  `TransferFactory_Transfer` (sender = party, named inputs, positive amount, `expectedAdmin` = instrument admin, sane
  times), `TransferInstruction_Accept`/`_Reject`/`_Withdraw`, `MintOffer_Accept`, `MintOffer_Reject` (exactly `{ reason,
extraArgs: null }`), `AllocationFactory_RequestBurn` (holder = party, exact keys, named holdings, positive amount,
  `expectedAdmin` = instrument admin, burn reference pattern, empty meta, sane times), `BurnRequest_Cancel` (exactly
  `{ extraArgs: null }`), the DA `TransferPreapproval` create (exact shape, receiver = party, at most 10 distinct ids)
  and `TransferPreapproval_Withdraw` (exactly `{ actor: party }`). Per action in
  `CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES`.
- **`cantonPrivyTokenWalletPolicy({ actions?, rules?, ledger?, authorize? })`**: the token wallet as one policy,
  narrowed by action, extended with the app's rules, with the preapproval coverage read (`ledger`) and a last async
  check (`authorize`).
- Rules take an optional **`allows(input)`** predicate (`account`, `argument`, `command`, `disclosedContracts`, `now`).
- **Errors that explain themselves**: every ledger failure carries `data.category` (`not-allowed`, `invalid-command`,
  `ledger-rejected`, `duplicate`, `rate-limited`, `timeout`, `unavailable`, `schema`, `unknown`), Canton's error ID
  (`data.cantonErrorId`) and HTTP `data.status`, never the ledger's message. The backend's new **`onError`** hook
  receives every error with its `op`, `partyId` and real `cause`, for server logs.
- **Readable approvals**: `describeCantonPrivySigningIntent(intent, { knownContracts? })` describes every token-wallet
  action (amounts, instrument and admin, full counterparty, memo, burn reference, preapproval admin and instruments),
  falls back to the raw command for anything else, shows every value losslessly (below), and returns `details` lines
  for an app's own dialog. `parseCantonPrivyTokenWalletCommand` reads a command back as `{ action, ... }`.
- **Lossless message approvals.** `describeCantonPrivySigningIntent` for `signMessage` no longer trims, collapses
  whitespace or truncates: newlines show as real line breaks, and tabs, carriage returns, other whitespace, leading or
  trailing spaces and runs of two or more spaces are marked `\u{XXXX}` (with a `Warning` line), so two different
  messages never read the same. A message over 8,192 characters is refused (`INVALID_SIGNING_REQUEST`) rather than cut.
  A line break or space that ends the message is written as a visible `\u{A}` / `\u{20}`, so even a UI that trims
  cannot hide it, and the `privy-prompt` path passes the prompt to Privy's modal unchanged (no trim); a prompt field
  that is missing or only whitespace is refused.
- **Lossless approvals for every value.** Every value `describeCantonPrivySigningIntent` shows (parties, contract ids,
  instrument ids and admins, amounts, memos, mint and burn references, the reject reason, times, the raw command) goes
  through the same escaping as a message: nothing is trimmed, collapsed or truncated, hidden characters, non-space
  whitespace, edge and repeated spaces and a literal `\u{` are marked `\u{XXXX}`, and anything marked adds a
  `Warning` line. A value over 8,192 characters is refused rather than cut. So a transfer to a receiver (or a contract
  id, memo or reference from `knownContracts`) that differs only by whitespace never reads like the intended one.
- **Approvals show every signed field.** A transfer or burn shows its factory contract, request time, input holdings and
  any non-empty registry choice context; one whose `expectedAdmin` is not the instrument's admin is shown as the raw
  command. Offer actions and a mint acceptance show a non-empty choice context, a preapproval removal its actor, and
  every transaction the intent's disclosed contracts, synchronizer and package preference. A preapproval lists its
  instruments one per line (`Instrument 1`, ...) or a `Scope` line for every instrument of the admin. A transfer offer
  is described from `knownContracts` only in the direction the action takes (incoming for accept and reject, outgoing
  for withdraw). `parseCantonPrivyTokenWalletCommand` returns `choiceContext` for these actions.
- **Wider hidden-character set.** Default-ignorable code points (variation selectors, the combining grapheme joiner,
  Hangul fillers, ...), the blank Braille pattern, lone surrogates, private-use and unassigned code points are refused
  by the token-wallet reader and escaped with a `Warning` line in approvals; so is text not in Unicode NFC (every
  non-ASCII character of it is escaped).
- **Approvals that cannot be misread.** `details` opens with an `Action` line (the title), so a dialog built from
  `details` alone tells accepting, rejecting and withdrawing an offer apart. In a message, a line break that leads or
  ends it or borders an empty line is written `\u{A}` (with a `Warning`), and continuation lines are indented in the
  description so message text cannot pose as another labelled line. Right-to-left characters (which reorder the digits
  next to them) are written `\u{XXXX}` with a `Warning`. Summaries quote the instrument id (`Send 1 of instrument
"000 USDC"`, a quote in it escaped), so an id cannot pass as part of the amount or the sentence. A transfer is "your
  own" only when the signer is sender and receiver; another sender's transfer is titled "Send another party's tokens"
  and names that sender. The blank-glyph fillers U+16FE4 and U+1D159 are hidden characters too.
- **Look-alike text is escaped.** Every non-ASCII character of an instrument id (a transfer's, a burn's, a
  preapproval's `Instrument N`) is written `\u{XXXX}` with a `Warning`, so `USD` + Cyrillic `С`, fullwidth `ＵＳＤＣ` or
  an all-Cyrillic `ЕТН` never reads as the genuine id. Any other value (a memo, a message, the raw command) is escaped
  the same way when it changes under NFKC or mixes writing systems outside UTS #39's "highly restrictive" sets (one
  script, or Latin with Han and kana, Bopomofo or Hangul), so a memo `invоice` (Cyrillic `о`) never reads as `invoice`.
- `CantonPrivyPartyLedger.allocate` also receives `partyHint`, `publicKeyBase64` (DER) and `multiHashHex`.
- README: quick start, what each default guarantees, production checklist, account model, Privy-owned approval UI.

### Changed (breaking)

- **`authorizeCommand` is optional and defaults to `cantonPrivyTokenWalletPolicy({ ledger })`.** Migration: nothing to
  do for the token wallet; keep passing your own policy for anything else.
- **`CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES` now checks arguments and covers ten actions** (adds `MintOffer_Reject`,
  `BurnRequest_Cancel`, `TransferPreapproval_Withdraw`). A command that is not exactly node-sdk's shape for the caller's
  party is refused (-32000 `Command not allowed.`, `data.category: "not-allowed"`). Migration: send node-sdk's commands
  unchanged; to keep a looser rule, add your own rule with an `allows` predicate next to the published ones. If you added your own
  rules for MintOffer_Reject, BurnRequest_Cancel or TransferPreapproval_Withdraw because rc.4 lacked them, remove them;
  a rule without `allows` overrides the published argument check (the policy now throws on such a duplicate).
- **`allowCantonPrivyCip103Choices(rules)` returns a check that needs `account`** for rules with `allows`; without it
  such a rule refuses. Migration: pass the backend's whole `authorizeCommand` input (`allow(input)`), not just
  `{ command }`.
- **`CantonPrivyCip103Ledger.executeSubmissionAndWait` receives `deduplicationPeriodMs`** and must forward it as the
  submission's deduplication period. Migration: use `createNodeSdkCip103Ledger`, or add `deduplicationPeriod: {
DeduplicationDuration: { value: { seconds: Math.floor(ms / 1000), nanos: (ms % 1000) * 1_000_000 } } }` to your
  `executeExternalTransactionAndWait` call.
- **Execute failures are classified.** A ledger client error the port lets through is -32003 when the participant
  definitely refused it (4xx), and -32002 for a duplicate (`DUPLICATE_COMMAND`) or anything else. Migration: a port that
  maps every 4xx to `{ code: -32003 }` should map `DUPLICATE_COMMAND` (409) to -32002, or let the error through.
- **Prepare failures map to their codes**: an invalid command is -32602, a ledger refusal -32003, both with
  `data.submitted: false` (the provider still reports them as not submitted). Previously -32603. Migration: branch on
  `data.category`, not on -32603.
- **Token-wallet reader and preapproval coverage check fail closed on more.** Instrument ids with leading, trailing,
  repeated or non-space whitespace are refused. Party ids (sender, receiver, holder, operator, actor, `expectedAdmin`,
  instrument admins) must be Canton's `hint::fingerprint` (hint of letters, digits, `-`, `_`, `:`; hex fingerprint), and
  contract ids (the command's, holding cids) lowercase hex, so neither can carry whitespace. Memos stay free text. An unreadable or unknown `contractEntry` variant in the coverage read refuses the
  create (only `JsIncompleteAssigned`, `JsIncompleteUnassigned` and `JsEmpty` are skipped), and a failed or unreadable
  read still answers -32000 but its cause now reaches `onError`. Migration: none for node-sdk's commands.
- **`describeCantonPrivySigningIntent` wording changed** (titles such as "Send tokens", "Accept mint offer"; buttons
  such as "Send", "Accept"). Migration: update tests or selectors that matched "Approve Canton transaction" for
  token-wallet commands.
- **Disclosed contracts need their `contractId`** (`CantonPrivyCip103DisclosedContract.contractId` is required, though
  the Ledger JSON API makes it optional): the provider and the backend refuse a blob-only entry (-32602), and
  `describeCantonPrivySigningIntent` refuses one (`INVALID_SIGNING_REQUEST`), since the approval names each blob by the
  id that authenticates it. Migration: send each disclosed contract's `contractId` (node-sdk's disclosures carry it).
- **`signMessage` refuses a message with a lone UTF-16 surrogate** (-32602), and `describeCantonPrivySigningIntent`
  refuses one (`INVALID_SIGNING_REQUEST`): UTF-8 encodes a lone surrogate as U+FFFD, so the approval would show code
  points other than the bytes signed. Migration: send well-formed text.
