# Configuration

The options of the server, the Privy request check, the hooks and the browser functions listed below: each one's type,
its default and when to change it. For any other exported function, read the comments on its options type, which ship
with the package. Start from the [integration guide](integration-guide.md); a working setup needs only the options marked
`required`. A value outside its bounds is refused with `INVALID_SIGNING_REQUEST` when the object is created.

- Server (`/server`): [the server](#createcantonprivyserver), [the participant](#reaching-the-participant),
  [policy](#policy), [organizations](#organization), [party listing](#partylisting),
  [fetch transport](#createledgerapifetch), [rate limiter](#createinmemorycantonprivyratelimiter)
- Privy on the server (`/privy-node`): [verifyPrivyRequest](#verifyprivyrequest),
  [privyServerWallets](#privyserverwallets)
- React and Expo (`/react`, `/expo`): [useCantonPrivy](#usecantonprivy)
- Any browser code (`/browser`): [connectCantonPrivy](#connectcantonprivy), [userWallet](#userwallet),
  [confirm queue](#createcantonprivyconfirmqueue), [provider](#createcantonprivyprovider),
  [session](#createcantonprivysession)

A few options must agree:

| Set together                                                        | Because                                                                                                           |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Server `ttlMs` above 5 minutes, and `maxPreparedTtlMs` in the page  | The page refuses an operation that lives longer than its own limit, before the user is asked.                     |
| `organization`, `policy.organization.actor` and `replayStore`       | The server refuses to start without all three.                                                                    |
| More than one instance, a shared `replayStore` and `limits.limiter` | The defaults live in one process's memory ([replay-stores.md](replay-stores.md)).                                 |
| `getHeaders` in the page, and `authenticate` on the server          | The server must read the headers the page sends. The defaults of `useCantonPrivy` and `verifyPrivyRequest` agree. |

## createCantonPrivyServer

These options, plus one of the two ways to [reach the participant](#reaching-the-participant).

<!-- options: CantonPrivyServerCommonOptions -->

| Option                   | Type                                   | Default                        | What it does, and when to change it                                                                                                                                                                                                   |
| ------------------------ | -------------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `audience`               | `string`                               | required                       | Names your app and environment in every signed operation. Any stable string, such as your origin. Changing it refuses operations in flight and changes every operation ID, so a shared replay store no longer matches earlier claims. |
| `networkId`              | `string`                               | required                       | `canton:<name>`, such as `canton:devnet`: a label the page reads from `GET` and dApps see. `<name>` is 1 to 32 letters, digits, `-` or `_`. It selects nothing: `ledgerApi` decides the network.                                      |
| `secret`                 | `string \| Uint8Array`                 | required                       | At least 32 random bytes (`openssl rand -hex 32`), the same on every instance. Signs the binding token of every prepared operation.                                                                                                   |
| `previousSecrets`        | list of `string \| Uint8Array`         | none                           | Up to 3 replaced secrets, which only verify. Use it to [rotate `secret`](production.md#rotate-the-binding-secret).                                                                                                                    |
| `policy`                 | `CantonPrivyPolicy`                    | required                       | Every decision about a caller. See [Policy](#policy).                                                                                                                                                                                 |
| `authenticate`           | `(request) => Promise<caller \| null>` | none: `handle` answers 401     | Turns the request's headers into your caller, or `null` for 401. Use [`verifyPrivyRequest`](#verifyprivyrequest). Leave it out only when you pass `handle(request, { caller })` yourself.                                             |
| `subjectOf`              | `(caller) => string`                   | `caller.subject`               | The caller's stable ID, for rate limits and `onError`: 1 to 256 characters, never a token. Set it when your caller has no `subject`.                                                                                                  |
| `ttlMs`                  | `number`                               | 5 minutes                      | How long a prepared operation may wait for approval: 1 second to 24 hours. Raise it for slow approvals, with `maxPreparedTtlMs` in the page.                                                                                          |
| `replayStore`            | `CantonPrivyReplayStore`               | in memory                      | Remembers executed operations. Pass a shared, durable one for several instances. Required with `organization`.                                                                                                                        |
| `limits.readsPerMinute`  | `number`                               | 120                            | Reads per caller per minute.                                                                                                                                                                                                          |
| `limits.writesPerMinute` | `number`                               | 10                             | Transactions per caller per minute. Preparing and submitting each have a budget of this size.                                                                                                                                         |
| `limits.maxBodyBytes`    | `number`                               | 4 MiB                          | The largest request body, at most 16 MiB. Raise it for commands with large disclosed contracts.                                                                                                                                       |
| `limits.limiter`         | `CantonPrivyRateLimiter`               | in memory                      | Pass a shared one for several instances. Its `key` is opaque: at most 264 characters, and it may contain the character U+001F.                                                                                                        |
| `onError`                | `(event) => void`                      | none                           | Receives every error the server answers, with its cause and the policy's decisions. For server logs only: a cause may name contracts, parties or URLs.                                                                                |
| `synchronizerId`         | `string \| (() => Promise<string>)`    | the one connected synchronizer | Set it when the participant is connected to more than one. The default is read from the participant and kept 60 seconds.                                                                                                              |
| `hashingSchemeVersion`   | `CantonHashingScheme`                  | `HASHING_SCHEME_VERSION_V3`    | V3 needs protocol version 35, V4 needs 36. V2 is for older synchronizers and signs no expiry. See [how to change it](production.md#change-the-hashing-scheme).                                                                        |
| `externalCalls`          | `"refuse" \| { allowExtensions }`      | all allowed, and shown         | Which external calls a V4 transaction may make ([supported-versions.md](supported-versions.md#v4-and-external-calls)).                                                                                                                |
| `partyHosting`           | `CantonPartyHosting`                   | this participant alone         | Every participant that hosts the parties the server creates, and how many must confirm. See [Parties on several participants](production.md#parties-on-several-participants). Not tested on a live network with several hosts.        |
| `maxPageSize`            | `number`                               | 1000                           | The largest page of a contract or update read: 200 to 100000.                                                                                                                                                                         |
| `privy`                  | `CantonPrivyServerWalletAdapter`       | none                           | Needed for server wallets and organizations: [`privyServerWallets`](#privyserverwallets).                                                                                                                                             |
| `organization`           | `CantonPrivyServerOrganizationOptions` | none                           | Turns on key-quorum wallets. See [Organization](#organization).                                                                                                                                                                       |
| `now`                    | `() => number`                         | `Date.now`                     | The clock, for tests.                                                                                                                                                                                                                 |

`limits` apply to `handle` only, not to `call`, server wallets or organizations. `GET` is not limited, and
`authenticate` runs before the limit is counted, so put an IP or edge limit in front. A refused call is HTTP 429 with
`Retry-After`.

### Reaching the participant

**Through a transport.** The server builds its ledger and party ports over it. You may replace one of the two, not both.

<!-- options: CantonPrivyServerLedgerApiOptions -->

| Option               | Type                             | Default                           | What it does, and when to change it                                                                                                     |
| -------------------- | -------------------------------- | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `ledgerApi`          | `CantonLedgerApi`                | required                          | The client that calls your participant ([ledger-clients.md](ledger-clients.md)).                                                        |
| `userId`             | `string`                         | required                          | The participant user that prepares, executes and hosts parties ([the rights it needs](integration-guide.md#what-you-need-from-canton)). |
| `identityProviderId` | `string`                         | `""`, the participant's own       | Set it when the participant keeps your user under its own identity provider.                                                            |
| `partyListing`       | `CantonPrivyPartyListingOptions` | see [partyListing](#partylisting) | Bounds of the party search. Raise them for a participant with many parties. Refused with `parties`, `false` included.                   |
| `parties`            | `CantonPartyPort \| false`       | the built-in party port           | `false` turns party creation and search off. Your own port replaces the built-in one.                                                   |
| `ledger`             | `CantonLedgerPort`               | the built-in ledger port          | Your own port for prepare, execute and reads ([what it must serve](ledger-clients.md#your-own-ports)).                                  |

**Through your own ledger port**, with none of the options above but these two:

<!-- options: CantonPrivyServerLedgerPortOptions -->

| Option    | Type                       | Default                     | What it does, and when to change it                                                                |
| --------- | -------------------------- | --------------------------- | -------------------------------------------------------------------------------------------------- |
| `ledger`  | `CantonLedgerPort`         | required                    | Your port for prepare, execute and reads ([what it must serve](ledger-clients.md#your-own-ports)). |
| `parties` | `CantonPartyPort \| false` | none: party creation is off | Your port for creating and finding parties.                                                        |

### partyListing

The participant cannot list one key's parties, so the server reads its whole party list. When a bound is reached first,
the list is incomplete: `onboard` and `connect` without a `partyHint` may then refuse with `STATE_CONFLICT` rather than
create a second party ([what to do](production.md#a-participant-with-many-parties)).

<!-- options: CantonPrivyPartyListingOptions -->

| Option      | Type     | Default    | What it does, and when to change it                                                  |
| ----------- | -------- | ---------- | ------------------------------------------------------------------------------------ |
| `pageSize`  | `number` | 1000       | Parties per page, 1 to 10000. The participant may cap it lower.                      |
| `maxPages`  | `number` | 10         | Pages per listing, 1 to 1000. With `pageSize`, the defaults cover 10,000 parties.    |
| `timeoutMs` | `number` | 10 seconds | The time one listing may take, 100 ms to 2 minutes. The user waits for it.           |
| `cacheMs`   | `number` | 30 seconds | How long one complete listing serves every caller, up to 10 minutes. 0 turns it off. |

### Organization

<!-- options: CantonPrivyServerOrganizationOptions -->

| Option          | Type                                                 | Default  | What it does, and when to change it                                                                                                                                                                                                                         |
| --------------- | ---------------------------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `keyQuorum`     | `({ caller, account, kind }) => PrivyKeyQuorumOwner` | required | Your current record of the organization's signers, from your database. Asked when proposing and again before executing. When it cannot ask Privy, let it throw `PRIVY_UNAVAILABLE` or `PRIVY_RATE_LIMITED`: the call is answered 503 and may be sent again. |
| `maxTtlMs`      | `number`                                             | 24 hours | The longest a transaction proposal may wait for approvals: 15 minutes to 24 hours.                                                                                                                                                                          |
| `maxPartyTtlMs` | `number`                                             | 72 hours | The same for a party proposal: 15 minutes to 72 hours.                                                                                                                                                                                                      |

See [organizations.md](organizations.md).

## Policy

The hooks of `policy`, in the order they run. Each receives the caller `authenticate` returned.

<!-- options: CantonPrivyPolicy -->

| Hook                 | Signature                                                     | Default                 | Asked for, and what it decides                                                                                           |
| -------------------- | ------------------------------------------------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `writes`             | `(caller, op) => boolean`                                     | required                | Every write. May this caller write at all? Anything but `true` refuses.                                                  |
| `account`            | `(caller, claimed, op) => account \| null`                    | required                | Every operation. Does this caller own the claimed key and party? Return the account, or `null` to refuse (4100).         |
| `organization.actor` | `(input) => boolean`                                          | refuse                  | Organization proposals, approvals and executes. May this caller take this action for the organization?                   |
| `party.allow`        | `({ caller, account, partyHint }) => boolean`                 | allow                   | `prepareParty`. May this caller create this party?                                                                       |
| `party.allocate`     | `({ caller, account, partyId, partyHint, allocate }) => void` | calls `allocate()`      | `allocateParty`. Your lock around the creation: recheck your rules, then `await allocate()`.                             |
| `party.onAllocated`  | `(event) => void`                                             | none                    | After `allocateParty`, and after `findParty` finds a party. Record the party. It may run twice for one party, so upsert. |
| `commands`           | `CantonPrivyCommandPolicy`                                    | `tokenStandardPolicy()` | `prepare`, and again at `execute`. Are these commands allowed? See [token-standard.md](token-standard.md).               |

- The writes are `prepare`, `execute`, `prepareParty` and `allocateParty`, and `findParty` when `party.onAllocated` is
  set. Server wallets and organizations act in process and are not asked `writes`.
- To say why a party is refused, throw `CantonPrivyPartyRefusedError(message, { reason })` in `party.allow`, or in
  `party.allocate` before `allocate()`. Once `allocate()` was called, a failure is outcome unknown.
- When Privy cannot be reached, throw `CantonPrivyError` `PRIVY_UNAVAILABLE` or `PRIVY_RATE_LIMITED`: the caller gets
  503, not a refusal.

## createLedgerApiFetch

<!-- options: CantonLedgerApiFetchOptions -->

| Option  | Type                    | Default            | What it does, and when to change it                                                                    |
| ------- | ----------------------- | ------------------ | ------------------------------------------------------------------------------------------------------ |
| `url`   | `string`                | required           | The participant's Ledger JSON API base URL.                                                            |
| `token` | `() => Promise<string>` | required           | The participant user's access token, asked for each request. Cache it until shortly before it expires. |
| `fetch` | `typeof fetch`          | the global `fetch` | Pass one to add [a deadline](ledger-clients.md#deadlines), a proxy or client certificates.             |

## createInMemoryCantonPrivyRateLimiter

The default limiter, a sliding window in one process.

<!-- options: InMemoryCantonPrivyRateLimiterOptions -->

| Option           | Type           | Default    | What it does, and when to change it                                                          |
| ---------------- | -------------- | ---------- | -------------------------------------------------------------------------------------------- |
| `maxTrackedKeys` | `number`       | 10000      | Callers remembered; the least recently used is forgotten. Each caller uses up to three keys. |
| `now`            | `() => number` | `Date.now` | The clock, for tests.                                                                        |

## verifyPrivyRequest

The `authenticate` option for Privy logins. It verifies the access token and the identity token, requires both to name
one user, and answers `{ subject, identity }`, where `identity` holds the user's linked `canton` wallets.

<!-- options: VerifyPrivyRequestOptions -->

| Option                | Type                                     | Default                          | What it does, and when to change it                                                                                                         |
| --------------------- | ---------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `client`              | `PrivyClient`                            | required                         | From `@privy-io/node`. Give it `jwtVerificationKey`: otherwise each process fetches Privy's keys, and while that fails every user gets 401. |
| `personalWalletsOnly` | `boolean`                                | `false`                          | `true` drops wallets owned by a key quorum, which Privy lists for each member. Set it when your Privy app has organization wallets.         |
| `accessToken`         | `(request) => string \| null`            | the `authorization` Bearer token | Change it when your app carries the token elsewhere.                                                                                        |
| `identityToken`       | `((request) => string \| null) \| false` | the `privy-id-token` header      | `false` uses the access token alone and always reads the wallets from Privy.                                                                |

## privyServerWallets

`privyServerWallets(client, options)` is the server's `privy` option.

<!-- options: PrivyServerWalletsOptions -->

| Option                      | Type                                             | Default  | What it does, and when to change it                                                                                                                      |
| --------------------------- | ------------------------------------------------ | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authorizationKey`          | `CantonPrivyAuthorizationKey`                    | required | Your app's P-256 authorization key ([privy-setup.md](privy-setup.md)).                                                                                   |
| `previousAuthorizationKeys` | list of `CantonPrivyAuthorizationKey`, at most 3 | none     | Earlier keys that may still own server wallets while you [move to a new one](privy-setup.md#rotate-the-secrets). Remove each once its wallets are moved. |
| `appId`                     | `string`                                         | none     | Your Privy app ID. Needed only for `organization(spec).approvalRequest()`.                                                                               |

## useCantonPrivy

The hook of `/react` and `/expo`. A new `url`, `storageKey`, `hintBase`, `maxPreparedTtlMs` or `timeoutMs` starts a new
session; the other options are read at each use, so they may be written inline.

<!-- options: UseCantonPrivyOptions -->

| Option                    | Type                             | Default                               | What it does, and when to change it                                                                                                                                                   |
| ------------------------- | -------------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `url`                     | `string`                         | required                              | Your route, such as `/api/canton`.                                                                                                                                                    |
| `timeoutMs`               | `number`                         | no deadline                           | Deadline of each call to `url`. Set it: without one, a call that never answers holds `connect` forever. Leave room for a slow execute, because one that times out is outcome unknown. |
| `maxPreparedTtlMs`        | `number`                         | 5 minutes                             | The longest operation lifetime the page accepts, up to 24 hours. At least the server's `ttlMs`.                                                                                       |
| `partyPolicy`             | `CantonPrivyPartyPolicy`         | none                                  | `{ storedPartyId, choiceBlocker }`: the party your server stored for this user ([returning users](integration-guide.md#returning-users)).                                             |
| `hintBase`                | `string`                         | `wallet`                              | The start of a new party's ID. Public and permanent: never personal data.                                                                                                             |
| `describers`              | list of `CantonChoiceDescriber`  | none                                  | Your own words for your own Daml choices in the approval dialog. Not with `confirm`.                                                                                                  |
| `knownContracts`          | `() => CantonKnownContracts`     | none                                  | Contracts you already read, so an accept or reject shows what it acts on. Not with `confirm`.                                                                                         |
| `confirm`                 | `CantonPrivyAppConfirm`          | the shared queue of `useConfirmQueue` | Your own approval function instead of the queue.                                                                                                                                      |
| `excludedWalletAddresses` | list of `string`, or `null`      | none                                  | Wallets that belong to an organization, not to this user. `null` means not known yet ([members' own wallets](integration-guide.md#members-own-wallets)).                              |
| `getHeaders`              | `() => headers`                  | Privy's two tokens                    | The headers of each call to `url`.                                                                                                                                                    |
| `storage`                 | `CantonPrivyStorageLike \| null` | `localStorage`; none in React Native  | Remembers the party hint. Pass `AsyncStorage` in React Native, or `null` to turn it off.                                                                                              |
| `storageKey`              | `string`                         | `canton-privy`                        | The prefix of that entry.                                                                                                                                                             |
| `fetch`                   | `typeof fetch`                   | the global `fetch`                    | For tests or a wrapper.                                                                                                                                                               |

Besides `provider`, `connect` and the state, it returns `session`, for Canton's `dapp-sdk`
([with dapp-sdk-react](cip-0103.md#with-dapp-sdk-react), [in the wallet picker](cip-0103.md#in-dapp-sdks-wallet-picker)).

## connectCantonPrivy

The same flow without React: `connectCantonPrivy(options)` returns `config`, `listParties`, `onboard` and `connect`.

<!-- options: ConnectCantonPrivyOptions -->

| Option       | Type            | Default            | What it does, and when to change it                                                                |
| ------------ | --------------- | ------------------ | -------------------------------------------------------------------------------------------------- |
| `url`        | `string`        | required           | Your route.                                                                                        |
| `getHeaders` | `() => headers` | none               | The headers of each call: send Privy's two tokens ([example](integration-guide.md#without-react)). |
| `timeoutMs`  | `number`        | no deadline        | As for [useCantonPrivy](#usecantonprivy).                                                          |
| `fetch`      | `typeof fetch`  | the global `fetch` | For tests or a wrapper.                                                                            |

`listParties(wallet, options)` answers `{ parties, complete, suggestedHint }`. With `complete: false` the participant's
list was cut short: a party that is not listed may still exist, so do not offer to create one because the list is empty.

<!-- options: CantonPrivyListPartiesOptions -->

| Option     | Type          | Default  | What it does, and when to change it |
| ---------- | ------------- | -------- | ----------------------------------- |
| `hintBase` | `string`      | `wallet` | The start of `suggestedHint`.       |
| `signal`   | `AbortSignal` | none     | Cancels it.                         |

`onboard(wallet, options)`:

<!-- options: CantonPrivyOnboardOptions -->

| Option             | Type          | Default                                   | What it does, and when to change it                                          |
| ------------------ | ------------- | ----------------------------------------- | ---------------------------------------------------------------------------- |
| `partyHint`        | `string`      | the key's existing party, else a new hint | Names the party exactly, and skips the party listing.                        |
| `hintBase`         | `string`      | `wallet`                                  | The start of a new hint.                                                     |
| `requestId`        | `string`      | a stable ID of the audience and party     | Your own ID for this request. A retry with the same one is the same request. |
| `maxPreparedTtlMs` | `number`      | 5 minutes                                 | At least the server's `ttlMs`, up to 24 hours.                               |
| `signal`           | `AbortSignal` | none                                      | Cancels it.                                                                  |

`connect(wallet, options)`:

<!-- options: CantonPrivyConnectOptions -->

| Option             | Type                   | Default   | What it does, and when to change it                             |
| ------------------ | ---------------------- | --------- | --------------------------------------------------------------- |
| `partyId`          | `string`               | required  | The party to act as: what `onboard` returned.                   |
| `allowMessage`     | `(message) => boolean` | allow     | Your own rule for `signMessage`, on top of the built-in checks. |
| `maxPreparedTtlMs` | `number`               | 5 minutes | At least the server's `ttlMs`, up to 24 hours.                  |
| `signal`           | `AbortSignal`          | none      | Cancels the config read.                                        |

## userWallet

<!-- options: CantonPrivyUserWalletOptions -->

| Option                    | Type                    | Default                   | What it does, and when to change it                                    |
| ------------------------- | ----------------------- | ------------------------- | ---------------------------------------------------------------------- |
| `user`                    | Privy's user            | required                  | `usePrivy().user`.                                                     |
| `signRawHash`             | Privy's function        | required                  | `useSignRawHash().signRawHash` from Privy's `extended-chains` entry.   |
| `confirm`                 | `CantonPrivyAppConfirm` | required                  | Your approval dialog.                                                  |
| `address`                 | `string`                | the first `canton` wallet | Picks one when the user has several.                                   |
| `excludedWalletAddresses` | list of `string`        | none                      | Organization wallets, never picked.                                    |
| `signingTimeoutMs`        | `number`                | 2 minutes                 | How long Privy may take to sign after the approval, at most 5 minutes. |

## createCantonPrivyConfirmQueue

The approval queue behind `useConfirmQueue`, for any framework.

<!-- options: CantonPrivyConfirmQueueOptions -->

| Option           | Type                            | Default | What it does, and when to change it       |
| ---------------- | ------------------------------- | ------- | ----------------------------------------- |
| `describers`     | list of `CantonChoiceDescriber` | none    | Your own words for your own Daml choices. |
| `knownContracts` | `() => CantonKnownContracts`    | none    | Contracts you already read.               |

## createCantonPrivyProvider

What `connect` builds for you. Use it only with your own transport.

<!-- options: CantonPrivyProviderOptions -->

| Option             | Type                    | Default    | What it does, and when to change it            |
| ------------------ | ----------------------- | ---------- | ---------------------------------------------- |
| `wallet`           | `CantonPrivyUserWallet` | required   | From `userWallet`.                             |
| `audience`         | `string`                | required   | The server's `audience`.                       |
| `partyId`          | `string`                | required   | The party, after onboarding completed.         |
| `networkId`        | `string`                | required   | The server's `networkId`.                      |
| `transport`        | `CantonPrivyTransport`  | required   | Usually `createCantonPrivyFetchTransport`.     |
| `allowMessage`     | `(message) => boolean`  | allow      | Your own rule for `signMessage`.               |
| `maxPreparedTtlMs` | `number`                | 5 minutes  | At least the server's `ttlMs`, up to 24 hours. |
| `now`              | `() => number`          | `Date.now` | The clock, for tests.                          |

## createCantonPrivySession

The state machine behind the hook, for another framework or for full control of each step.

<!-- options: CantonPrivySessionOptions -->

| Option                | Type                                  | Default                       | What it does, and when to change it                               |
| --------------------- | ------------------------------------- | ----------------------------- | ----------------------------------------------------------------- |
| `transport`           | `({ purpose, signal }) => transport`  | required                      | A transport for each call, so headers can vary by purpose.        |
| `loadContext`         | `(signal) => context`                 | required                      | Answers `{ audience, networkId, partyPolicy? }` from your server. |
| `confirm`             | `CantonPrivyAppConfirm`               | required                      | Your approval dialog.                                             |
| `refreshPolicy`       | `(signal) => partyPolicy`             | `loadContext`'s `partyPolicy` | Reads the party policy again after a party was chosen or created. |
| `hintBase`            | `string`                              | `wallet`                      | The start of a new party's ID.                                    |
| `maxPreparedTtlMs`    | `number`                              | 5 minutes                     | At least the server's `ttlMs`, up to 24 hours.                    |
| `storage`             | `CantonPrivyStorageLike \| null`      | `localStorage`                | Remembers the party hint. `null` turns it off.                    |
| `storageKey`          | `string`                              | `canton-privy`                | The prefix of that entry.                                         |
| `latch`               | `CantonPrivyWriteLatch`               | the session's own             | Share it with the page's other writes, so two never overlap.      |
| `latchLabel`          | `string`                              | `privy`                       | The label the session holds the latch with.                       |
| `identityTokenReader` | `createPrivyIdentityTokenReader(...)` | none                          | Pass your reader, so a token of another user is never used.       |

`session.update(state)` takes what the page reads from Privy at each render:

<!-- options: CantonPrivyHookState -->

| Option                    | Type                    | Default                            | What it does, and when to change it                                                            |
| ------------------------- | ----------------------- | ---------------------------------- | ---------------------------------------------------------------------------------------------- |
| `ready`                   | `boolean`               | required                           | `usePrivy().ready`.                                                                            |
| `authenticated`           | `boolean`               | required                           | `usePrivy().authenticated`.                                                                    |
| `user`                    | Privy's user, or `null` | required                           | `usePrivy().user`.                                                                             |
| `signRawHash`             | Privy's function        | required                           | `useSignRawHash().signRawHash`.                                                                |
| `createWallet`            | Privy's function        | none: no wallet is created         | `useCreateWallet().createWallet`.                                                              |
| `login`                   | `() => unknown`         | none: a signed-out user is refused | Your login. `connect` calls it once.                                                           |
| `wallets`                 | list of wallets         | the user's linked `canton` wallets | Your own list, each with its `publicKey`.                                                      |
| `walletsReady`            | `boolean`               | `ready`                            | `false` until your wallet or exclusion list has loaded.                                        |
| `excludedWalletAddresses` | list of `string`        | none                               | Organization wallets, never picked. Keep `walletsReady` false until your server answered them. |
