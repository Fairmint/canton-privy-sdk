# wallet-sdk and canton-node-sdk, side by side

This compares the consumer code of the playground's two token-wallet paths: what a developer writes
to get the same features from Canton's official `@canton-network/wallet-sdk` `1.9.0` and from
`@fairmint/canton-node-sdk` `0.0.329`. Both implement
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

## Which one to use

**Start with wallet-sdk.** It is Canton's official SDK, and the one this repository's guides lead with. Choose
canton-node-sdk when its extra wallet features save you code you would otherwise write.

|                              | wallet-sdk                                                           | canton-node-sdk                                 |
| ---------------------------- | -------------------------------------------------------------------- | ----------------------------------------------- |
| Published by                 | Digital Asset, `1.x`                                                 | Fairmint, `0.0.x`                               |
| Runs in                      | Your app server, which reads the participant and builds commands     | The page, on the user's CIP-0103 provider       |
| You see each command         | Yes: a typed value to check before anyone signs                      | Hidden in the SDK (`wallet.prepare` returns it) |
| Transfers and answers        | Built in                                                             | Built in                                        |
| Balance, offer direction     | You sum and split them                                               | Built in                                        |
| Mint offers, ownership proof | You write them                                                       | Built in                                        |
| Code in this playground      | 504 lines, about 180 of them the mint offers and the ownership proof | 99 lines (228 with the static build's stand-in) |

The rest of this page shows the code behind each row.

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

## Beyond the tables

**Lines.** node-sdk 99, wallet-sdk 504. node-sdk's 228 counts the static build's stand-in, which a real app does not
write. Of wallet-sdk's lines, about 180 are mint offers and the ownership proof (two features it does not have) and
about 170 are the HTTP layer and its types, which exist because `SDK.create` does not start on a dApp provider.

**Packages.** node-sdk: `@fairmint/canton-node-sdk` only (its `wallets` entry in the page, the root on the server;
the stand-in adds `@fairmint/canton-protocol`). wallet-sdk:
`@canton-network/wallet-sdk`, `@canton-network/core-signing-lib` and `decimal.js`, plus DA's CIP-0103 types
(`@canton-network/core-provider-dapp`, `core-splice-provider`, `core-wallet-dapp-rpc-client`), which wallet-sdk depends
on but does not re-export.

**Concepts to learn.** node-sdk: a wallet, its state and tokens, a transfer plan, an ownership challenger. wallet-sdk:
a participant user and its token, the synchronizer id, the token namespace (`v1.utxos`, `v1.transfer`, `find`), the
ACS reader and its cached and raw forms, template ids, choice contexts, disclosed contracts, `ExtraArgs`, the CIP-56 reason key, Canton key
fingerprints and DER keys.

**Types.** The node-sdk path has no casts; its server's handlers validate the `unknown` proof and token. The wallet-sdk path has three, each at untyped JSON: `createArgument` (raw
ACS), the choice-context answer, and the HTTP client's answer. Everything DA types is used as typed, and the routes
check every body instead of casting it.

**Errors.** node-sdk throws `WalletSubmitError` with an `outcome` that says whether a retry is safe, and registry
errors name the registry. The wallet-sdk path throws plain `Error`s
([L29](integrations/wallet-sdk/wallet.ts#L29), [L311-L315](integrations/wallet-sdk/server.ts#L311-L315)) and passes the
provider's raw CIP-0103 error. Neither panel branches on errors today, so this is capability, not used code.

**Preapproval create.** node-sdk has `createTransferPreapproval` (tested only); wallet-sdk has no
call for it.

**IO shape.** node-sdk: one hop per action (page to provider, page to registry). wallet-sdk: page to app server to
participant and registry, then page to provider; two hops per write, a server holding a participant credential, and a
build endpoint that must authorize every action it builds.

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
