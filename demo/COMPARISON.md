# canton-node-sdk and DA wallet-sdk, as a consumer writes them

This compares the consumer code of the playground's two token-wallet paths: what a developer writes
to get the same features from `@fairmint/canton-node-sdk` `0.0.301` and from DA's
`@canton-network/wallet-sdk` `1.7.0`. Both implement
[`integrations/tokenWallet.ts`](integrations/tokenWallet.ts), read the same simulated ledger and
submit through the same CIP-0103 provider. Each path's folder holds all of its code, page half and
app server half, HTTP routes and client included; the shared simulation and page (`server/`, `src/`)
only mount them and are left out of every count.

Method: line counts are code lines (no blanks or comments). The path totals come from
`node scripts/check-integrations.mjs`; every range in the tables below comes from
`npm run comparison:lines`, which counts each line-range link in this file with the same rule. If
the code moves, rerun both and update the links and numbers. The playground is a simulation: it says
nothing about either SDK's behavior on a live network, and the costs that only the simulation causes
are listed apart ([Simulation-only costs](#simulation-only-costs)).

## Summary

| Dimension                   | node-sdk                                                           | wallet-sdk                                                                            | Cleaner            |
| --------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------- | ------------------ |
| Code lines, whole path      | 99 (228 with the static build's stand-in)                          | 504                                                                                   | node-sdk           |
| Hand-written ledger details | none                                                               | template id, choice name, choice context, ExtraArgs, memo key, trust check            | node-sdk           |
| Casts in path code          | 0 (2 in the static build's stand-in)                               | 3, all at untyped JSON: raw ACS `createArgument`, the registry's choice context, HTTP | node-sdk           |
| Runs in the page            | yes                                                                | no: `SDK.create` reads `/v2/authenticated-user`, which a dApp provider does not serve | node-sdk           |
| App server routes           | 2, the SDK's own handlers (`handleChallenge`, `handleVerify`)      | 4, written by hand with their body checks, and a client for them                      | node-sdk           |
| Command transparency        | commands are hidden in the SDK                                     | every command is a typed value the app can inspect                                    | wallet-sdk         |
| Typed ledger reads          | typed state, per token (`walletTokens`)                            | typed `pending` and `utxos`; untyped raw ACS                                          | node-sdk           |
| Errors                      | `WalletSubmitError` with `outcome`                                 | plain errors; provider errors raw                                                     | node-sdk           |
| Test seams                  | `registry.fetch`, the ownership client's `fetch`                   | `ledgerProvider` for the ledger; registry calls use the global `fetch`                | node-sdk, narrowly |
| Browser-safe verifier       | n/a for a real app: verification belongs on the server             | n/a for a real app                                                                    | even               |
| Maturity signal             | `0.0.x`; used across Fairmint's own services, no outside consumers | `1.x`, published by DA                                                                | wallet-sdk         |

**Overall: node-sdk lets this consumer write cleaner code.** The path is a fifth of the size, has no
casts, hides every template id and choice context, runs where the user is, and ships both halves of
the ownership check. The gap is mostly scope: wallet-sdk has no call for DA Utility Registry mint
offers, balances, offer direction or ownership proofs, and cannot start on a dApp provider, so the
consumer writes those and an HTTP layer between page and server. wallet-sdk is cleaner where it shows
its work: every command is a typed value the app can check before anyone signs.

## Capability by capability

Links go to the line ranges. Lines are code lines in that range.

### Setup

|            | node-sdk                                                                                                                  | wallet-sdk                                                                                                                                                                                                  |
| ---------- | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code       | [`createWallet({ provider, partyId, network, registry, cantonCoin, isActive })`](integrations/node-sdk/wallet.ts#L37-L47) | [`SDK.create({ ledgerClientUrl, auth, synchronizerId, logAdapter, token })`](integrations/wallet-sdk/server.ts#L104-L126), plus a lazy create that retries after a failure                                  |
| Lines      | 8                                                                                                                         | 19                                                                                                                                                                                                          |
| Needs      | the user's CIP-0103 provider, a registry URL                                                                              | a participant URL, a participant user's bearer token, the synchronizer id, the registry URL                                                                                                                 |
| Workaround | none                                                                                                                      | `ledgerProvider: new LedgerProvider(...)` does not type-check unless `SDK.create`'s ledger type parameter (default `DappLedgerRpc`) is spelled out ([comment](integrations/wallet-sdk/server.ts#L109-L111)) |

### Balance

|       | node-sdk                                                                                                               | wallet-sdk                                                                                                                                               |
| ----- | ---------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | [`walletTokens(state)`, the DEMO entry's `available`](integrations/node-sdk/wallet.ts#L51-L57)                         | [`utxos.list`, filtered by instrument and summed with decimal.js](integrations/wallet-sdk/server.ts#L133-L140)                                           |
| Lines | 7                                                                                                                      | 7                                                                                                                                                        |
| Notes | node-sdk's `sameInstrument` and `instrumentKey` are not exported from `wallets`, so the instrument is compared by hand | Needs `decimal.js` as an extra dependency; the 10-place output format is the consumer's choice ([`toFixed(10)`](integrations/wallet-sdk/server.ts#L193)) |

### Incoming and outgoing transfer offers

|       | node-sdk                                                                                                  | wallet-sdk                                                                                                                                                                               |
| ----- | --------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | [the DEMO entry's `offers.incoming` / `.outgoing`](integrations/node-sdk/wallet.ts#L60-L61)               | [`transfer.pending`, filtered by instrument, split by sender and receiver, memo read from the `splice.lfdecentralizedtrust.org/reason` key](integrations/wallet-sdk/server.ts#L141-L156) |
| Lines | 2                                                                                                         | 14                                                                                                                                                                                       |
| Notes | The memo is `string \| null`, and DA's `""` reason comes through as `""`: the page treats both as no memo | The CIP-56 metadata key is hand-written, and DA's `""` is mapped to null here                                                                                                            |

### Mint offers (DA Utility Registry)

|        | node-sdk                                                             | wallet-sdk                                                                                                                                                                                                                                              |
| ------ | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read   | [the DEMO entry's `mintOffers`](integrations/node-sdk/wallet.ts#L59) | [An ACS read by template through `acsReader.raw`, a cast of `createArgument`, and a trust check of provider, holder and instrument against `token.find(...).admin`](integrations/wallet-sdk/server.ts#L157-L191)                                        |
| Accept | [`wallet.acceptMintOffer(cid)`](integrations/node-sdk/wallet.ts#L64) | [A `fetch` of the Utilities API choice context, then a hand-written `ExerciseCommand` for `MintOffer_Accept` with `ExtraArgs`](integrations/wallet-sdk/server.ts#L301-L338), plus the template id [constant](integrations/wallet-sdk/server.ts#L70-L71) |
| Lines  | 2                                                                    | 32 + 38 + 2 = 72                                                                                                                                                                                                                                        |
| Notes  | none                                                                 | Template id, choice name, registry URL path and `ExtraArgs` shape are all hand-written. Forgetting the trust check would list offers from any provider                                                                                                  |

### Transfer

|       | node-sdk                                                                            | wallet-sdk                                                                                                                                                                                                                            |
| ----- | ----------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | [`planTransfer(...)` then `plan.submit()`](integrations/node-sdk/wallet.ts#L65-L78) | [`transfer.create(...)` on the server](integrations/wallet-sdk/server.ts#L204-L215), [submitted from the page](integrations/wallet-sdk/wallet.ts#L42-L55)                                                                             |
| Lines | 13                                                                                  | 12 + 14                                                                                                                                                                                                                               |
| Notes | The plan names the registry's transfer kind before signing                          | DA drops the registry's `transferKind`, so the UI cannot say "direct" or "offer" before signing. The page sends `sender`, which the server must check against the signed-in user ([comment](integrations/wallet-sdk/routes.ts#L1-L5)) |

### Accept, reject, withdraw an offer

|       | node-sdk                                                 | wallet-sdk                                                                                                                                                                            |
| ----- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | [one call each](integrations/node-sdk/wallet.ts#L79-L81) | [`transfer[action.kind]({ transferInstructionCid, registryUrl })`](integrations/wallet-sdk/server.ts#L216-L226), [submitted from the page](integrations/wallet-sdk/wallet.ts#L56-L61) |
| Lines | 3                                                        | 11 + 6                                                                                                                                                                                |
| Notes | none                                                     | Clean on the server: one typed call for three choices. The cost is the round trip                                                                                                     |

### Submit

|       | node-sdk                                                 | wallet-sdk                                                                                                                                                                                                                                                      |
| ----- | -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | inside the SDK (`prepareExecuteAndWait` on the provider) | [`submit`](integrations/wallet-sdk/wallet.ts#L26-L37)                                                                                                                                                                                                           |
| Lines | 0                                                        | 12                                                                                                                                                                                                                                                              |
| Notes | none                                                     | The consumer writes the CIP-0103 request and the command id. Typed end to end with DA's own CIP-0103 types: the provider is a `Provider<DappLedgerRpc>`, the built command is DA's `PrepareExecuteParams`, and the result's `tx.payload.updateId` needs no cast |

### Session end (`isActive`)

|       | node-sdk                                                           | wallet-sdk                                                                                                                    |
| ----- | ------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| Code  | [an option of `createWallet`](integrations/node-sdk/wallet.ts#L46) | checked by hand [before](integrations/wallet-sdk/wallet.ts#L29) and [after](integrations/wallet-sdk/wallet.ts#L31) each build |
| Lines | 1                                                                  | 2                                                                                                                             |

### Ownership proof

|                | node-sdk                                                                                                                                                                                                  | wallet-sdk                                                                                                                                                                                                                                                                                            |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Page           | [`requestWalletOwnershipVerdict`](integrations/node-sdk/wallet.ts#L83-L90): challenge, sign and verify in one call, plus [the two route URLs](integrations/node-sdk/wallet.ts#L23-L26)                    | [the challenge, `signMessage` and `getPrimaryAccount` through the provider, then the verify call](integrations/wallet-sdk/wallet.ts#L62-L78)                                                                                                                                                          |
| Message format | the SDK's (`buildWalletOwnershipMessage`)                                                                                                                                                                 | [the app's own](integrations/wallet-sdk/server.ts#L77-L91)                                                                                                                                                                                                                                            |
| Server         | [`createWalletOwnershipChallenger` and its two handlers](integrations/node-sdk/server.ts#L11-L39): MACed challenge tokens, a nonce store, the TTL, and `verifyWalletOwnership` against every issued field | [message rebuild, expiry, DER to raw key, hex or base64 signature, `keys.fingerprint`, `verifySignedTxHash`](integrations/wallet-sdk/server.ts#L232-L294), plus [encoding helpers](integrations/wallet-sdk/server.ts#L341-L354) and the playground's [challenge store](server/ownershipChallenges.ts) |
| Binds to user  | yes: the token carries the signed-in user (`subject`) and the host; only they can have it verified                                                                                                        | no: the consumer adds that check ([comment](integrations/wallet-sdk/server.ts#L245))                                                                                                                                                                                                                  |
| Lines          | 8 + 4 + 24                                                                                                                                                                                                | 17 + 15 + 62 + 12                                                                                                                                                                                                                                                                                     |
| Notes          | none                                                                                                                                                                                                      | Every security check is the consumer's: message binding, expiry, key-to-party binding, single use. `verifySignedTxHash` is a transaction-hash API reused for a message, so the message is base64-encoded first                                                                                        |

### App server wiring

The wallet-sdk path's page reaches its server over HTTP for every read and build, so it needs routes
and a client. The node-sdk path's server has the ownership check only, and the SDK ships its routes.

|        | node-sdk                                                                                   | wallet-sdk                                                                                                                     |
| ------ | ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| Routes | [2: challenge, verify](integrations/node-sdk/server.ts#L24-L38), the challenger's handlers | [4: state, build, challenge, verify](integrations/wallet-sdk/routes.ts), each body checked by hand (`readAction`, `readProof`) |
| Client | none: `requestWalletOwnershipVerdict` is the client                                        | [`createWalletSdkClient`](integrations/wallet-sdk/client.ts), one cast of the JSON answer                                      |
| Types  | none of its own                                                                            | [the action, the proof and the API](integrations/wallet-sdk/server.ts#L26-L65)                                                 |
| Lines  | 15                                                                                         | 102 + 37 + 31                                                                                                                  |

## By dimension

**Lines.** node-sdk 99, wallet-sdk 504. node-sdk's 228 counts the static build's stand-in, which a
real app does not write (see below). Of wallet-sdk's lines, about 180 are mint offers and the
ownership proof (two features wallet-sdk does not have) and about 170 are the HTTP layer and its
types, which exist because `SDK.create` does not start on a dApp provider.

**Imports and packages.** node-sdk: one package for a real app, `@fairmint/canton-node-sdk` (the
`wallets` entry in the page, the root on the server); the stand-in adds
`@fairmint/canton-protocol`. wallet-sdk: three packages, `@canton-network/wallet-sdk`,
`@canton-network/core-signing-lib` and `decimal.js`, plus DA's CIP-0103 types
(`@canton-network/core-provider-dapp`, `core-splice-provider`, `core-wallet-dapp-rpc-client`), which
wallet-sdk already depends on but does not re-export.

**Concepts the consumer must learn.** node-sdk: a wallet, its state and tokens, a transfer plan, an
ownership challenger. wallet-sdk: a participant user and its token, the synchronizer id, the token
namespace (`v1.utxos`, `v1.transfer`, `find`), the ACS reader and its cached and raw forms, template
ids, choice contexts, disclosed contracts, `ExtraArgs`, the CIP-56 reason key, Canton key
fingerprints and DER keys. node-sdk asks for far less.

**Hand-written ledger details.** node-sdk: none. wallet-sdk: the `MintOffer` template id, the
`MintOffer_Accept` choice and its `ExtraArgs`, the Utilities API choice-context URL, the reason key,
the registrar trust check and the ownership message format.

**Type safety.** node-sdk path: no casts; the server's handlers validate the `unknown` proof and
token. wallet-sdk path: three casts, each where data arrives as untyped JSON: `createArgument` (raw
ACS is untyped), the choice-context answer, and the HTTP client's answer. Everything DA types is used
as typed: `pending` returns `PrettyContract<TransferInstructionView>`, the built command is DA's
`PrepareExecuteParams`, and the provider is DA's `Provider<DappLedgerRpc>`, so its results need no
cast. The routes check every body instead of casting it.

**Error handling.** node-sdk throws `WalletSubmitError` with an `outcome` that says whether a retry
is safe, and registry errors name the registry. The wallet-sdk path throws plain `Error`s it writes
itself ([L29](integrations/wallet-sdk/wallet.ts#L29), [L311-L315](integrations/wallet-sdk/server.ts#L311-L315))
and passes the provider's raw CIP-0103 error. Neither path's panel branches on errors today, so this
is capability, not used code.

**Async and IO shape.** node-sdk: page to provider, page to registry; one hop per action. wallet-sdk:
page to app server to participant and registry, then page to provider; two hops per write, a
server holding a participant credential, and a build endpoint that must authorize every action it
builds.

**Workarounds forced by the SDK.** node-sdk: none in a real app (the static build's stand-in is a
simulation cost). wallet-sdk: the app server and its HTTP layer (`SDK.create` reads the participant
user), `ledgerClientUrl` instead of a typed `LedgerProvider`, the hand-written mint offer and
ownership proof.

### Simulation-only costs

These come from the playground, not from either SDK:

- **node-sdk's static-build stand-in.** node-sdk's challenger and `verifyWalletOwnership` are
  Node-only by design: "a check in the browser proves nothing", since any script can call it with
  made-up input. The static Pages build has no server, so
  [`pageVerifier.ts`](integrations/node-sdk/pageVerifier.ts) (129 lines) answers the same two routes in
  the page. The page code is unchanged: it gets the stand-in as `requestWalletOwnershipVerdict`'s
  `fetch`. The wallet-sdk path's server runs in the page in the static build too, for the same
  reason; that it can is a fact about the simulation, not a feature a real app uses.
- **`acsReader.raw`.** DA's cached ACS reader follows `/v2/updates`, which every real participant
  serves and the simulated one does not; the path uses the uncached reader, as DA's token namespace
  does.
- **An unsigned JWT.** DA's auth provider decodes any token as a JWT; the simulated participant's
  token is one. A real participant token is a JWT anyway.
- **The global `fetch` wraps.** DA's registry client calls the global `fetch` and takes no `fetch`
  option, so the simulation answers the simulated participant and registry there
  ([`simulatedNetwork.ts`](server/simulatedNetwork.ts#L1-L48)). The node-sdk page's registry proxy
  wraps the global `fetch` too ([`installSimulatedRegistryProxy`](server/simulatedNetwork.ts#L50-L84)),
  by choice: node-sdk takes `registry.fetch`, which the path leaves out as production does.

### Why wallet-sdk cannot run in the page

DA's `SDK.create` takes a CIP-0103 provider: its `ledgerProvider` option is a
`Provider<DappLedgerRpc>` by default, and wallet-sdk sends every ledger call through it as
`ledgerApi`. What stops it is its first read: `SDK.create` reads the participant user from
`/v2/authenticated-user` and throws "Not an authenticated user" without one. A CIP-0103 dApp provider
does not serve that read; canton-privy-sdk's provider serves ledger-end, active-contracts and
updates. The test
["cannot start on the user's CIP-0103 provider"](integrations/wallet-sdk/walletSdk.test.ts) shows
`SDK.create({ ledgerProvider: provider })` failing at exactly that read. The token reads the path
uses (`utxos.list`, `transfer.pending`) go through active-contracts, so a provider that answered
`/v2/authenticated-user` (or an `SDK.create` that did not need it) would let the path run in the page.

## Recommendations

### For canton-node-sdk, where DA is cleaner

1. **Expose built commands.** Let a consumer get the command and disclosed contracts of any action
   before submit (as `planTransfer` does for kinds), so an app server can check exactly what will be
   signed. DA's build-then-submit split is the cleaner model for audited apps.
2. **Export `sameInstrument` from `wallets`**, so picking a token by instrument id needs no
   hand-written comparison.
3. **Normalize DA's empty reason to null.** A transfer offer's `memo` is `string | null`, but DA
   writes the reason key as `""` without a memo, and that comes through as `""`.
4. **Reach `1.0`.** A `0.0.301` version tells a consumer nothing about stability; DA's `1.x` does.

### For DA wallet-sdk (to raise upstream, or wrap in our docs)

1. **Let `SDK.create` run without a participant user over a dApp provider**, so a page can read and
   build through its CIP-0103 provider without an app server.
2. **Report the registry's transfer kind** from `transfer.create`.
3. **Take a `fetch` option** on the registry (token-standard) client; the ledger already takes a
   provider.
4. **Add a balance call and split pending transfers** by direction.
5. **Add an ownership proof** (prove and verify), or a documented message format.
6. **Type the raw ACS reader** by template, and return typed errors with an outcome.
7. **Re-export the CIP-0103 types** (`Provider`, `DappLedgerRpc`, `PrepareExecuteParams`) from
   `wallet-sdk`, so a consumer does not add three packages for them.
8. DA Utility Registry mint offers are DA's own registry; a call for them belongs in an SDK DA
   ships.
