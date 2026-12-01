# canton-node-sdk and DA wallet-sdk, as a consumer writes them

This compares the consumer code of the playground's two token-wallet paths: what a developer writes
to get the same features from `@fairmint/canton-node-sdk` `0.0.301` and from DA's
`@canton-network/wallet-sdk` `1.7.0`. Both implement
[`integrations/tokenWallet.ts`](integrations/tokenWallet.ts), read the same simulated ledger and
submit through the same CIP-0103 provider. The shared simulation and page (`server/`, `src/`) are
left out of every count unless a row says otherwise.

Method: line counts are code lines (no blanks or comments), counted per range of the path's own
files; the totals match `node scripts/check-integrations.mjs` (node-sdk 194, wallet-sdk 378). If
the code moves, rerun that script and update the links. The playground is a simulation: it says nothing
about either SDK's behavior on a live network.

## Summary

| Dimension                   | node-sdk                            | wallet-sdk                                                                 | Cleaner            |
| --------------------------- | ----------------------------------- | -------------------------------------------------------------------------- | ------------------ |
| Code lines, whole path      | 194 (118 without the page verifier) | 378                                                                        | node-sdk           |
| Hand-written ledger details | none                                | template id, choice name, choice context, ExtraArgs, memo key, trust check | node-sdk           |
| Casts in path code          | 0                                   | 5 (`as`), plus 2 unchecked casts on HTTP bodies in the shared server       | node-sdk           |
| Runs in the page            | yes                                 | no: needs an app server with a participant token                           | node-sdk           |
| Command transparency        | commands are hidden in the SDK      | every command is a value the app can inspect                               | wallet-sdk         |
| Typed ledger reads          | typed state object                  | typed `pending` and `utxos`; untyped raw ACS                               | node-sdk, narrowly |
| Errors                      | `WalletSubmitError` with `outcome`  | plain errors; provider errors raw                                          | node-sdk           |
| Test seams                  | `registry.fetch`                    | none: global `fetch` only                                                  | node-sdk           |
| Browser-safe verifier       | no (Node-only root export)          | yes (`core-signing-lib`, `keys.fingerprint`)                               | wallet-sdk         |
| Maturity signal             | `0.0.x`, one consumer               | `1.x`, published by DA                                                     | wallet-sdk         |

**Overall: node-sdk lets this consumer write cleaner code.** The path is half the size, has no
casts, hides every template id and choice context, and runs where the user is. The gap is mostly
scope: wallet-sdk has no call for DA Utility Registry mint offers, balances, offer direction or
ownership proofs, so the consumer writes them. wallet-sdk is cleaner where it shows its work: every
command is a typed value the app can check before anyone signs, and its key and signature helpers
run in a browser.

## Capability by capability

Links go to the line ranges. Lines are code lines in that range.

### Setup

|            | node-sdk                                                                                                      | wallet-sdk                                                                                                                                                                                               |
| ---------- | ------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code       | [`createWallet({ provider, partyId, network, registry, isActive })`](integrations/node-sdk/wallet.ts#L38-L46) | [`SDK.create({ ledgerClientUrl, auth, synchronizerId, logAdapter, token })`](integrations/wallet-sdk/server.ts#L99-L121), plus a lazy create that retries after a failure                                |
| Lines      | 14                                                                                                            | 27                                                                                                                                                                                                       |
| Needs      | the user's CIP-0103 provider, a registry URL                                                                  | a participant URL, a participant user's bearer token, the synchronizer id, the registry URL                                                                                                              |
| Workaround | none                                                                                                          | Passing `ledgerProvider: new LedgerProvider(...)` does not type-check under `moduleResolution: "Bundler"` without spelling out a type parameter ([comment](integrations/wallet-sdk/server.ts#L104-L106)) |

### Balance

|       | node-sdk                                                                                   | wallet-sdk                                                                                                                                               |
| ----- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | [`state.balances[0]?.unlocked`](integrations/node-sdk/wallet.ts#L52)                       | [`utxos.list`, filtered by instrument and summed with decimal.js](integrations/wallet-sdk/server.ts#L126-L133)                                           |
| Lines | 1                                                                                          | 9                                                                                                                                                        |
| Notes | Takes the first balance, not the DEMO one: fine with one instrument, a latent bug with two | Needs `decimal.js` as an extra dependency; the 10-place output format is the consumer's choice ([`toFixed(10)`](integrations/wallet-sdk/server.ts#L189)) |

### Incoming and outgoing transfer offers

|       | node-sdk                                                                                    | wallet-sdk                                                                                                                                                       |
| ----- | ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | [`transferOffers.incoming` / `.outgoing`](integrations/node-sdk/wallet.ts#L55-L59)          | [`transfer.pending`, split by sender and receiver, memo read from the `splice.lfdecentralizedtrust.org/reason` key](integrations/wallet-sdk/server.ts#L135-L152) |
| Lines | 5                                                                                           | 17                                                                                                                                                               |
| Notes | The consumer still drops an empty memo ([L56-L59](integrations/node-sdk/wallet.ts#L56-L59)) | The CIP-56 metadata key is hand-written                                                                                                                          |

### Mint offers (DA Utility Registry)

|        | node-sdk                                                             | wallet-sdk                                                                                                                                                                                                                                              |
| ------ | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read   | [`state.mintOffers`](integrations/node-sdk/wallet.ts#L54)            | [An ACS read by template through `acsReader.raw`, a cast of `createArgument`, and a trust check of provider, holder and instrument against `token.find(...).admin`](integrations/wallet-sdk/server.ts#L153-L187)                                        |
| Accept | [`wallet.acceptMintOffer(cid)`](integrations/node-sdk/wallet.ts#L62) | [A `fetch` of the Utilities API choice context, then a hand-written `ExerciseCommand` for `MintOffer_Accept` with `ExtraArgs`](integrations/wallet-sdk/server.ts#L295-L332), plus the template id [constant](integrations/wallet-sdk/server.ts#L65-L67) |
| Lines  | 2                                                                    | 78                                                                                                                                                                                                                                                      |
| Notes  | none                                                                 | Template id, choice name, registry URL path and `ExtraArgs` shape are all hand-written. The cached ACS reader follows `/v2/updates`, so the path uses the uncached one. Forgetting the trust check would list offers from any provider                  |

### Transfer

|       | node-sdk                                                                            | wallet-sdk                                                                                                                                                                                                         |
| ----- | ----------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Code  | [`planTransfer(...)` then `plan.submit()`](integrations/node-sdk/wallet.ts#L63-L76) | [`transfer.create(...)` on the server](integrations/wallet-sdk/server.ts#L200-L210), [submitted from the page](integrations/wallet-sdk/wallet.ts#L45-L58)                                                          |
| Lines | 13                                                                                  | 14 + 14                                                                                                                                                                                                            |
| Notes | The plan names the registry's transfer kind before signing                          | DA drops the registry's `transferKind`, so the UI cannot say "direct" or "offer" before signing. The page sends `sender`, which the server must check against the signed-in user ([comment](server/index.ts#L178)) |

### Accept, reject, withdraw an offer

|       | node-sdk                                                 | wallet-sdk                                                                                                                                                                            |
| ----- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code  | [one call each](integrations/node-sdk/wallet.ts#L77-L79) | [`transfer[action.kind]({ transferInstructionCid, registryUrl })`](integrations/wallet-sdk/server.ts#L211-L219), [submitted from the page](integrations/wallet-sdk/wallet.ts#L59-L64) |
| Lines | 3                                                        | 9 + 6                                                                                                                                                                                 |
| Notes | none                                                     | Clean on the server: one typed call for three choices. The cost is the round trip                                                                                                     |

### Submit

|       | node-sdk                                                 | wallet-sdk                                                                                                                                                               |
| ----- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Code  | inside the SDK (`prepareExecuteAndWait` on the provider) | [`submit`](integrations/wallet-sdk/wallet.ts#L25-L40) and [`built`](integrations/wallet-sdk/server.ts#L335-L347)                                                         |
| Lines | 0                                                        | 17 + 11                                                                                                                                                                  |
| Notes | none                                                     | The consumer writes the CIP-0103 request, the command id and a cast of the result. `built` throws away DA's typed `PreparedCommand` to fit the provider's untyped params |

### Session end (`isActive`)

|       | node-sdk                                                           | wallet-sdk                                                                               |
| ----- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------- |
| Code  | [an option of `createWallet`](integrations/node-sdk/wallet.ts#L45) | [checked by hand before and after each build](integrations/wallet-sdk/wallet.ts#L28-L30) |
| Lines | 1                                                                  | 2                                                                                        |

### Ownership proof

|                | node-sdk                                                                                                                | wallet-sdk                                                                                                                                                                                                                      |
| -------------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Page           | [`proveWalletOwnership`](integrations/node-sdk/wallet.ts#L80-L87)                                                       | [`signMessage` and `getPrimaryAccount` through the provider, two casts](integrations/wallet-sdk/wallet.ts#L65-L81)                                                                                                              |
| Message format | the SDK's (`buildWalletOwnershipMessage`)                                                                               | [the app's own](integrations/wallet-sdk/server.ts#L73-L87)                                                                                                                                                                      |
| Server         | [`verifyWalletOwnership(proof, expected)`](integrations/node-sdk/server.ts#L15-L52), which validates an `unknown` proof | [message rebuild, expiry, DER to raw key, hex or base64 signature, `keys.fingerprint`, `verifySignedTxHash`](integrations/wallet-sdk/server.ts#L225-L288), plus [encoding helpers](integrations/wallet-sdk/server.ts#L349-L362) |
| Static build   | [a 76-line page verifier](integrations/node-sdk/pageVerifier.ts) because the verifier is Node-only                      | the same server code runs in the page                                                                                                                                                                                           |
| Lines          | 8 + 44 (+ 76 page verifier)                                                                                             | 18 + 15 + 63 + 12                                                                                                                                                                                                               |
| Notes          | The page verifier reimplements the check with WebCrypto and `@fairmint/canton-protocol`                                 | Every security check is the consumer's: message binding, expiry, key-to-party binding. `verifySignedTxHash` is a transaction-hash API reused for a message, so the message is base64-encoded first                              |

### Wiring outside the path

Each path also needs routes in the shared server. They are not in the counts above.

|         | node-sdk                                                                                                                                               | wallet-sdk                                                                                                                                                       |
| ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Routes  | [1: verify](server/index.ts#L160-L171)                                                                                                                 | [3: state, build, verify](server/index.ts#L173-L198), plus [the app server](server/index.ts#L48-L55) and [3 client calls](src/api.ts#L76-L87)                    |
| Casts   | none                                                                                                                                                   | [`body["action"] as WalletSdkAction`](server/index.ts#L182) and [`body["proof"] as WalletSdkOwnershipProof`](server/index.ts#L195), unvalidated                  |
| Network | the page calls the registry; on the local server a [proxy route](server/simulatedNetwork.ts#L48-L83) stands in. A real page needs CORS on the registry | the server calls participant and registry; the simulation must [wrap the global `fetch`](server/simulatedNetwork.ts#L1-L46) because DA's clients take no `fetch` |

## By dimension

**Lines.** node-sdk 194, wallet-sdk 378. Without node-sdk's page verifier, which a real app with a
server does not need: 118 against 378. About 190 of wallet-sdk's lines are mint offers and the
ownership proof, two features wallet-sdk does not have.

**Imports and packages.** node-sdk: `@fairmint/canton-node-sdk/wallets` in the page, the package
root on the server, and `@fairmint/canton-protocol/party` for the page verifier only. wallet-sdk:
`@canton-network/wallet-sdk`, `@canton-network/core-signing-lib`, `decimal.js`, and the provider type
from `@fairmint/canton-privy-sdk/browser` (DA has no CIP-0103 type). Even: three each, but
wallet-sdk's set is chosen by the consumer.

**Concepts the consumer must learn.** node-sdk: a wallet, its state, a transfer plan, an ownership
challenge. wallet-sdk: a participant user and its token, the synchronizer id, the token namespace
(`v1.utxos`, `v1.transfer`, `find`), the ACS reader and its cached and raw forms, template ids,
choice contexts, disclosed contracts, `ExtraArgs`, the CIP-56 reason key, the CIP-0103 request
shapes, Canton key fingerprints and DER keys. node-sdk asks for far less.

**Hand-written ledger details.** node-sdk: none. wallet-sdk: the `MintOffer` template id, the
`MintOffer_Accept` choice and its `ExtraArgs`, the Utilities API choice-context URL, the reason key,
the registrar trust check and the ownership message format.

**Type safety.** node-sdk path: no casts; the server's `proof: unknown` is validated by the SDK.
wallet-sdk path: casts on `createArgument` (raw ACS is untyped), the choice-context JSON, and three
provider results; DA's typed `PreparedCommand` is widened to `Record<string, unknown>` to cross to
the provider. DA's own namespaces are typed well (`pending` returns `PrettyContract<TransferInstructionView>`);
the casts come from where DA stops.

**Error handling.** node-sdk throws `WalletSubmitError` with an `outcome` that says whether a retry
is safe, and registry errors name the registry. The wallet-sdk path throws plain `Error`s it writes
itself ([L28](integrations/wallet-sdk/wallet.ts#L28), [L305-L309](integrations/wallet-sdk/server.ts#L305-L309))
and passes the provider's raw CIP-0103 error. Neither path's panel branches on errors today, so this
is capability, not used code.

**Async and IO shape.** node-sdk: page to provider, page to registry; one hop per action. wallet-sdk:
page to app server to participant and registry, then page to provider; two hops per write, a
server holding a participant credential, and a build endpoint that must authorize every action it
builds.

**Workarounds forced by the SDK.** node-sdk: the page verifier (Node-only verifier), the registry
proxy route (registry called from the page). wallet-sdk: the global `fetch` wrap (no `fetch`
option), `acsReader.raw` (cached reader needs `/v2/updates`), `ledgerClientUrl` instead of a typed
`LedgerProvider`, an unsigned JWT for the simulated participant (the auth provider decodes any token
as a JWT), the hand-written mint offer and ownership proof.

## Recommendations

### For canton-node-sdk, where DA is cleaner

1. **Export `verifyWalletOwnership` from the browser-safe `wallets` entry.** It forced the 76-line
   page verifier. DA's equivalent pieces run in a browser.
2. **Expose built commands.** Let a consumer get the command and disclosed contracts of any action
   before submit (as `planTransfer` does for kinds), so an app server can check exactly what will be
   signed. DA's build-then-submit split is the cleaner model for audited apps.
3. **Key balances by instrument.** `balances[0]` invites a bug; a `balanceOf(instrumentId)` or a map
   would remove it.
4. **Return an absent memo, not an empty string**, so consumers stop writing
   [the memo strip](integrations/node-sdk/wallet.ts#L56-L59).
5. **Reach `1.0`.** A `0.0.301` version tells a consumer nothing about stability; DA's `1.x` does.

### For DA wallet-sdk (to raise upstream, or wrap in our docs)

1. **Run on a CIP-0103 provider**, so a page can read and submit without an app server.
2. **Report the registry's transfer kind** from `transfer.create`.
3. **Take a `fetch` option** on the ledger and registry clients.
4. **Add a balance call and split pending transfers** by direction.
5. **Add an ownership proof** (prove and verify), or a documented message format.
6. **Type the raw ACS reader** by template, and return typed errors with an outcome.
7. DA Utility Registry mint offers are DA's own registry; a call for them belongs in an SDK DA
   ships.
