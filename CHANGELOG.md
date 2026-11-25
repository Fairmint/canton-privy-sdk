# Changelog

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
  are still escaped, and each still adds the warning. An app that worked around the old escapes (apiv2's approval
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
