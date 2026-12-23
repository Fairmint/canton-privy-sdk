# Ledger clients

How the SDK server reaches your participant's Ledger JSON API, and what a custom client must do. Read it when you pick
or write a client. The SDK depends on no Canton client library: you pass any client as `ledgerApi`, an object with one
`request` method. Your app keeps its own client for everything else (reads, registry calls, building commands).

<!-- docs-typecheck: prelude
import type { CantonLedgerApi, CantonPrivyPolicy } from "@fairmint/canton-privy-sdk/server";
declare const ledgerApi: CantonLedgerApi;
declare const audience: string;
declare const secret: string;
declare const policy: CantonPrivyPolicy<{ subject: string }>;
-->

```ts
import { createCantonPrivyServer } from "@fairmint/canton-privy-sdk/server";

const server = await createCantonPrivyServer({
  ledgerApi, // one of the clients below
  userId: "app-backend", // the participant user that prepares and executes
  audience,
  networkId: "canton:devnet",
  secret, // openssl rand -hex 32; the same on every instance
  policy,
});
```

## The clients

There is no default transport: you always give the URL and token. The options take one of two shapes. The compiler
refuses any other, and the server checks the same at runtime.

- **`ledgerApi` and `userId`** (`identityProviderId` is optional, default `""`). The server builds its ledger and party
  ports over the transport. You may replace one of them, `ledger` or `parties` (`parties: false` turns onboarding off),
  but not both, or `ledgerApi` would serve nothing. To search a large participant for parties, raise
  [`partyListing`](configuration.md#partylisting) before you write a party port of your own.
- **Your own `ledger` (a `CantonLedgerPort`)**, with no `ledgerApi`, `userId` or `identityProviderId`. Onboarding is
  offered only with a party port in `parties`.

| Client                                             | How you pass it                                                                                               | Notes                                                                                                                                                                                                                                                       |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Built-in fetch transport                           | `ledgerApi: createLedgerApiFetch({ url, token })` (`/server`)                                                 | A minimal `fetch` transport, no client library. `token` returns the participant user's bearer token per request. It never retries.                                                                                                                          |
| DA `LedgerProvider` (`@canton-network/wallet-sdk`) | `ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider })`                                             | Assigns as it is (`test/types/ledger-clients.types.test.ts`). It rejects with the bare Canton error body and no HTTP status; the SDK classifies that body. It retries gRPC-shaped errors only.                                                              |
| canton-node-sdk (`@fairmint/canton-node-sdk`)      | A 20-line adapter over `LedgerJsonApiClient` (`examples/devnet-reference/node-sdk-transport.ts`)              | Version 0.0.329, the one the example pins, also has a `LedgerJsonApiClient.request` of this shape. It typechecks as `ledgerApi: client`, but this repository has not run it against a participant. The adapter lives in the example, never in this package. |
| Your own port                                      | `ledger: myLedgerPort` (a `CantonLedgerPort`), and `parties: myPartyPort` or `parties: false` (no onboarding) | Replaces the built-in ports. Follow the port contract below.                                                                                                                                                                                                |

`examples/devnet-reference` runs one backend with either DA's `LedgerProvider` or the node-sdk adapter
(`LEDGER_CLIENT=wallet-sdk|node-sdk`). CI checks that the two `createCantonPrivyServer` calls differ only in the
`ledgerApi` line.

### Deadlines

No request to the participant has a deadline by default, except two reads of the built-in party port: the participant's
ID (10 seconds) and the party listing (`partyListing.timeoutMs`). With the built-in transport, add one through `fetch`:

<!-- docs-typecheck: prelude
declare const url: string;
declare function token(): Promise<string>;
-->

```ts
import { createLedgerApiFetch } from "@fairmint/canton-privy-sdk/server";

const ledgerApi = createLedgerApiFetch({
  url,
  token,
  fetch: (input, init) =>
    fetch(input, {
      ...init,
      signal: AbortSignal.any([
        AbortSignal.timeout(60_000),
        ...(init?.signal ? [init.signal] : []),
      ]),
    }),
});
```

It covers every request, `executeAndWait` and `allocate` included. One of those that runs out ends as [outcome
unknown](integration-guide.md#when-the-outcome-is-unknown), so keep the deadline well above your participant's usual
time. `token` is outside it: give the token request its own.

### When the access token fails

Before an execute, the built-in ledger port reads the ledger end. When the built-in transport cannot get a valid token
for that read, the port does not send the execute. Nothing was sent by this call, and the answer depends on the
replay store:

| Replay store                          | The answer                                              |
| ------------------------------------- | ------------------------------------------------------- |
| Declares `shared: true`               | `-32603`, `submitted: false`, `category: "unavailable"` |
| Any other (the in-memory default too) | `-32002`, outcome unknown, `category: "unavailable"`    |

A store without [`shared: true`](replay-stores.md#when-to-set-shared-true) cannot rule out that another instance, or
this one before a restart, executed the operation earlier.

The operation's replay claim is spent either way: sending the same signed operation again answers `-32002`. After
`submitted: false`, prepare a new operation and ask the user to approve again. After `-32002`,
[look the outcome up](integration-guide.md#when-the-outcome-is-unknown) first.

An organization's proposal ends the same way: with `submitted: false`, `status`, `approve` and `resumeByIntent` answer
`{ state: "failed", code: "BACKEND_REFUSED" }`. Store it and propose again.

When the token fails only on the execute itself, the answer stays outcome unknown. A transport may retry, so an earlier
attempt may have reached the participant. An allocation request whose token fails is outcome unknown too, and so is an
execute through any other client.

## The transport contract

`CantonLedgerApi.request({ method: "ledgerApi", params }, { signal, semantics })`:

- `params.resource` is the Ledger JSON API path (`/v2/...`), with `{name}` placeholders filled from `params.path`.
  `params.query` is the query string (an array value repeats its key). `params.body` is a POST's JSON body.
- `semantics` is `"read"` for reads, `prepare`, `generate-topology` and the completions lookup, and `"mutation"` for
  `executeAndWait` and `allocate`.
- `signal` aborts the request. Reads and prepares get the caller's: it aborts when the caller's HTTP request ends.
  `executeAndWait` and `allocate` get none, so a client that disconnects does not stop a submission.

### Ledger API paths

If a gateway in front of your participant allows paths one by one, allow these. A minor release may add one
([versioning](versioning.md#what-the-10-api-covers)); its changelog entry says so.

| Path                                             | When the server calls it                                                                                       |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------- |
| `POST /v2/interactive-submission/prepare`        | Every transaction                                                                                              |
| `POST /v2/interactive-submission/executeAndWait` | Every transaction                                                                                              |
| `POST /v2/commands/completions`                  | After the participant refuses an execute as a duplicate                                                        |
| `GET /v2/state/ledger-end`                       | Before every execute, for reads through the provider, and before each `active-contracts` read below            |
| `GET /v2/state/connected-synchronizers`          | When you set no `synchronizerId`                                                                               |
| `POST /v2/state/active-contracts-page`           | Paged reads through the provider (Canton 3.5 does not serve it as `POST`)                                      |
| `POST /v2/state/active-contracts`                | The unpaged read through the provider, when a preapproval is created, and an offer that is not found by its ID |
| `POST /v2/events/events-by-contract-id`          | When an organization accepts or rejects a transfer or mint offer: reads that offer's deadline                  |
| `POST /v2/updates`                               | Reads through the provider                                                                                     |
| `GET /v2/parties`, `GET /v2/parties/{party}`     | Finding or creating a party                                                                                    |
| `GET /v2/parties/participant-id`                 | Creating a party                                                                                               |
| `POST /v2/parties/external/generate-topology`    | Creating a party                                                                                               |
| `POST /v2/parties/external/allocate`             | Creating a party                                                                                               |

Canton 3.8 deprecates `POST /v2/events/events-by-contract-id` and still serves it. On a participant that no longer
serves it, the SDK looks for the offer in `POST /v2/state/active-contracts`, which the participant refuses above its
list limit (200 by default).

### Retries

A transport may retry reads and prepares freely. It may also retry an execute, because a second copy is refused:

1. The core always sends a deduplication period that covers the prepared operation's whole lifetime plus clock skew.
   The participant refuses a second copy of the same submission with `DUPLICATE_COMMAND`, on any instance.
2. Before the execute, the built-in port reads the ledger end (`/v2/state/ledger-end`).
3. On a duplicate, it looks the earlier attempt up in `/v2/commands/completions` by its `submissionId`, for the same
   user and party, from that offset (bounded pages).
4. If the earlier attempt succeeded, the execute answers `executed` with its `updateId`. If it is not found, failed, or
   the lookup fails, the answer is outcome unknown (`LEDGER_OUTCOME_UNKNOWN`, -32002).

The SDK itself never sends an execute again. A port of your own should do the same lookup or throw the duplicate. This
covers one execute sent twice. For a payment your app wants to send again, see
[When the outcome is unknown](integration-guide.md#when-the-outcome-is-unknown).

### Your own ports

- `read`, `prepareSubmission`, `connectedSynchronizers`, `generateTopology`, `findParty` and `listParties` receive the
  caller's `signal`. `executeSubmissionAndWait` and `allocate` do not.
- `read` receives `/v2/events/events-by-contract-id` when an organization accepts or rejects an offer. Pass Canton's
  error on, `CONTRACT_EVENTS_NOT_FOUND` above all. If your port refuses the read, the SDK looks in the unpaged list,
  which fails once the party has more offers than the participant lists (200 by default).
- `participantId` receives none, and every onboarding waits for it: give it its own deadline.
- `listParties` answers `complete: false` when it could not read the whole list.

### Errors

On failure a transport throws (or rejects with) one of:

- a `CantonLedgerPortError` (`status`, `cantonError { code, errorCategory, grpcCodeValue, definiteAnswer, retryInfo }`,
  `outcomeUnknown`);
- a Canton error body (`JsCantonError`, what DA's client rejects with);
- any error with a numeric `status`.

The built-in ports map each into a `CantonLedgerPortError`, and the classifier reads only that shape. It prefers
Canton's numeric `errorCategory` and `definiteAnswer` over error IDs and HTTP status, so an error with no status is
still classified correctly.

- A transport that cannot tell whether a mutation reached the participant throws `outcomeUnknown: true`. The SDK then
  answers -32002 and never resubmits.
- A port error never carries a token, a request or response body, or the participant's message.

## What the core always sends

Whichever client carries it, the server builds every prepare and execute itself:

- `actAs: [party]` and `readAs: []`. The browser cannot widen either.
- The application's `commands` in order (1 to `MAX_COMMANDS_PER_SUBMISSION`, 32), the disclosed contracts, the
  synchronizer, the command ID and the backend's `hashingSchemeVersion` (V3 by default).
- Under `HASHING_SCHEME_VERSION_V3` or `HASHING_SCHEME_VERSION_V4`, the operation's expiry as `maxRecordTime`, which the
  prepared transaction must carry. V2's hash cannot cover it, so none is sent. V4 needs a synchronizer on protocol
  version 36 or later (the participant refuses it on an older one), and external calls currently need a dev-protocol
  synchronizer ([supported-versions.md](supported-versions.md#v4-and-external-calls)).
- On execute, the deduplication period above and the party's Ed25519 signature (`SIGNATURE_FORMAT_RAW`).
- The prepared-transaction hash is recomputed from the transaction with `@fairmint/canton-protocol/transaction`, never
  taken from the participant's answer.

Do not route the execute through wallet-sdk's `sdk.ledger.execute`: in wallet-sdk 1.9.0 it always sends hashing scheme
V2 and an empty deduplication period (`{ Empty: {} }`), which drops the replay guard above. Pass the `LedgerProvider`
as `ledgerApi` instead, and let the SDK send the execute.

## Building an organization action

Your app builds an organization wallet's transaction with any client, then proposes it to the members with
`org.propose({ kind: "transaction", action?, submission: { commands, disclosedContracts } })`, acting as the
organization's party.

- A token action (`action`, a `CantonTokenActionRequest`) is exactly one command, bound to that action.
- A raw submission (no `action`) carries 1 to 32 commands of the app's own templates.
- The command policy judges every command at prepare and again at execute, as it does any write.

How to build the command:

- **wallet-sdk:** the token namespace builds without submitting and returns `[command, disclosedContracts]`:

  <!-- docs-typecheck: prelude
  import type { Cip103Command, Cip103DisclosedContract } from "@fairmint/canton-privy-sdk";
  import type { CantonPrivyOrganization } from "@fairmint/canton-privy-sdk/server";
  declare const sdk: { token: { v1: { transfer: { accept(options: { transferInstructionCid: string; registryUrl: string }): Promise<[Cip103Command, Cip103DisclosedContract[]]> } } } };
  declare const org: CantonPrivyOrganization<{ subject: string }>;
  declare const caller: { subject: string };
  declare const transferInstructionCid: string;
  declare const registryUrl: string;
  declare const ttlMs: number;
  -->

  ```ts
  const [command, disclosedContracts] = await sdk.token.v1.transfer.accept({
    transferInstructionCid,
    registryUrl,
  });
  await org.propose({
    kind: "transaction",
    action: { type: "transfer.accept", contractId: transferInstructionCid },
    submission: { commands: [command], disclosedContracts },
  });
  ```

  `sdk.token.v1.transfer.create(...)` and `.reject(...)` return the same pair (`examples/devnet-reference/commands.ts`
  uses them).

- **canton-node-sdk:** `wallet.prepare(action)` returns the submission without signing or sending it
  ([example](organizations.md#building-the-command)).
- **DA Utility Registry actions** (mint offers, burns, preapprovals) that wallet-sdk does not build:
  `buildCntnRegistryCommand({ type, contractId, choiceContext })` (root entry, browser-safe, no I/O) builds the
  command and its disclosed contracts from the registry's choice-context answer. See
  [Organizations](organizations.md#token-actions-over-client-built-submissions).

A transfer's or burn request's `executeBefore` must leave at least 60 minutes after the members' approval window. The
SDK shortens the proposal's window (down to 1 minute) to keep that gap, and refuses a deadline that leaves less.
