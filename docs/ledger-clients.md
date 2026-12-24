# Ledger clients

How your server reaches the participant's Ledger JSON API. The SDK depends on no Canton client: you pass one as
`ledgerApi`, an object with one `request` method. Your app keeps its own client for everything else, such as reads and
building commands.

| Client                                | Choose it when                                     |
| ------------------------------------- | -------------------------------------------------- |
| [`wallet-sdk`](#canton-wallet-sdk)    | You want Canton's official client. The docs use it |
| [Built-in `fetch`](#built-in-fetch)   | You want no other dependency, or your own `fetch`  |
| [`canton-node-sdk`](#canton-node-sdk) | Your backend already uses it                       |
| [Your own port](#your-own-ports)      | Your participant is behind something of your own   |

## Choosing a client

### Canton wallet-sdk

`LedgerProvider` is a `ledgerApi` as it is. `AuthTokenProvider` fetches the participant user's token and renews it:

<!-- docs-typecheck: prelude
declare const env: Record<"LEDGER_API_URL" | "LEDGER_OIDC_CONFIG_URL" | "LEDGER_CLIENT_ID" | "LEDGER_CLIENT_SECRET" | "LEDGER_AUDIENCE", string>; -->

```ts
import { AuthTokenProvider } from "@canton-network/core-wallet-auth";
import { LedgerProvider } from "@canton-network/wallet-sdk";

// createCantonPrivyServer({ ledgerApi, userId, ... })
const ledgerApi = new LedgerProvider({
  baseUrl: env.LEDGER_API_URL,
  accessTokenProvider: new AuthTokenProvider({
    method: "client_credentials",
    configUrl: env.LEDGER_OIDC_CONFIG_URL,
    credentials: {
      clientId: env.LEDGER_CLIENT_ID,
      clientSecret: env.LEDGER_CLIENT_SECRET,
      audience: env.LEDGER_AUDIENCE,
      scope: undefined,
    },
  }),
});
```

- For a LocalNet that accepts shared-secret tokens, use `method: "self_signed"`
  ([`env.ts`](../examples/devnet-reference/env.ts) shows each method).
- It has no deadline setting, and it retries only errors shaped like Canton's own.
- **Never call wallet-sdk's own `sdk.ledger.execute`** for these transactions. In 1.9.0 it always sends hashing scheme V2 and
  an empty deduplication period, which drops the [replay guard](#retries). `createCantonPrivyServer` sends the execute
  through this `ledgerApi` itself.

### Built-in fetch

`createLedgerApiFetch` (`/server`) adds no dependency. It asks `token` for each request, so cache the token. It never
retries.

<!-- docs-typecheck: prelude
declare function token(): Promise<string>; -->

```ts
import { createLedgerApiFetch } from "@fairmint/canton-privy-sdk/server";

const ledgerApi = createLedgerApiFetch({
  url: process.env.LEDGER_API_URL!,
  token, // your function: the participant user's access token
});
```

### canton-node-sdk

`@fairmint/canton-node-sdk` needs a small adapter over its `LedgerJsonApiClient`: copy
[`node-sdk-transport.ts`](../examples/devnet-reference/node-sdk-transport.ts), which is written for 0.0.329.

[`examples/devnet-reference`](../examples/devnet-reference/README.md) runs one backend with either `wallet-sdk` or
node-sdk. CI checks that the two servers differ only in the `ledgerApi` line.

<details>
<summary><b>What goes with <code>ledgerApi</code></b></summary>

You always give the URL and token: there is no default. The server's options take one of two shapes, checked by the
compiler and at runtime:

- **`ledgerApi` and `userId`** (`identityProviderId` is optional, default `""`). The server builds its ledger and party
  ports over the client. You may replace one of them, `ledger` or `parties` (`parties: false` turns onboarding off), but
  not both. To search a large participant for parties, raise [`partyListing`](configuration.md#partylisting) before you
  write a party port of your own.
- **Your own `ledger` (a `CantonLedgerPort`)**, with none of those three. Onboarding is offered only with a party port in
  `parties`.

</details>

## Commands from generated code

Canton's code generators turn your Daml package into TypeScript or Java types, so a wrong field or choice name fails to
compile. What they build goes to the wallet as it is: `prepareExecuteAndWait` takes it from the page's own code, or from
your backend's answer.

<!-- docs-typecheck: skip needs the bindings generated from the example DAR -->

```ts
// `dpm codegen-js` made this module from the DAR.
import { Note } from "@daml.js/canton-privy-note-0.1.0/lib/Note/module.js";

const command = {
  CreateCommand: {
    templateId: Note.templateId,
    createArguments: Note.encode({ owner: partyId, text: "Hello" }),
  },
};
await dapp.prepareExecuteAndWait({ commands: [command] });
```

[`examples/daml/bindings`](../examples/daml/bindings/README.md) does this in TypeScript and in Java. CI builds and checks
both. The server still needs [a rule](token-standard.md#app-rules) for each of your choices.

## Deadlines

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
unknown](outcomes.md), so keep the deadline well above your participant's usual
time. `token` is outside it: give the token request its own.

## When the access token fails

Before an execute, the server reads the ledger end. If the built-in client can get no valid token for that read, nothing is
sent, and the operation cannot be used again: prepare a new one.

<details>
<summary><b>What the caller gets</b></summary>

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
[look the outcome up](outcomes.md) first.

An organization's proposal ends the same way: with `submitted: false`, `status`, `approve` and `resumeByIntent` answer
`{ state: "failed", code: "BACKEND_REFUSED" }`. Store it and propose again.

When the token fails only on the execute itself, the answer stays outcome unknown. A transport may retry, so an earlier
attempt may have reached the participant. An allocation request whose token fails is outcome unknown too, and so is an
execute through any other client.

</details>

## The transport contract

`CantonLedgerApi.request({ method: "ledgerApi", params }, { signal, semantics })`:

- `params.resource` is the Ledger JSON API path (`/v2/...`), with `{name}` placeholders filled from `params.path`.
  `params.query` is the query string (an array value repeats its key). `params.body` is a POST's JSON body.
- `semantics` is `"read"` for reads, `prepare`, `generate-topology` and the completions lookup, and `"mutation"` for
  `executeAndWait` and `allocate`.
- `signal` aborts the request. Reads and prepares get the caller's: it aborts when the caller's HTTP request ends.
  `executeAndWait` and `allocate` get none, so a client that disconnects does not stop a submission.

### Ledger API paths

If a gateway in front of your participant allows paths one by one, allow these. Check the list again when you upgrade.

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
[When the outcome is unknown](outcomes.md).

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
