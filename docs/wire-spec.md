# canton-privy-rpc v1: wire specification

The protocol between a browser that holds a Privy `canton` wallet and the app's backend, which talks to a Canton
participant. Read this to implement the backend in another language, or to check what the TypeScript server does. The
spec and the vectors in [`vectors/`](vectors/) are enough to build one. The TypeScript server
(`createCantonPrivyServer` in `@fairmint/canton-privy-sdk/server`) and
[`examples/conformance-python/`](../examples/conformance-python/) are two implementations.

The protocol is `canton-privy-rpc`, version `1`. Version 1 is frozen for 1.0: fields and codes are only added, never
renamed or removed, and a field only [as described below](#how-version-1-grows). MUST, MUST NOT, SHOULD and MAY are used
as in RFC 2119.

Supported Canton, protocol, hashing-scheme, Splice and Privy versions are in [supported-versions.md](supported-versions.md).
Every SDK error code is in [errors.md](errors.md).

## Contents

- [Roles](#roles)
- [How version 1 grows](#how-version-1-grows)
- [Transport](#transport)
- [Configuration (GET)](#configuration-get)
- [Request envelope](#request-envelope)
- [Accounts, keys and parties](#accounts-keys-and-parties)
- [Responses and errors](#responses-and-errors)
- [Operations](#operations)
- [Prepared operation](#prepared-operation)
- [Binding token](#binding-token)
- [Identifiers and idempotency keys](#identifiers-and-idempotency-keys)
- [Replay rejection](#replay-rejection)
- [Times: expiry, clock skew and deduplication](#times-expiry-clock-skew-and-deduplication)
- [Prepared-transaction checks](#prepared-transaction-checks)
- [Party topology checks](#party-topology-checks)
- [Retry and timeout](#retry-and-timeout)
- [Error codes on the wire](#error-codes-on-the-wire)
- [Vectors and conformance](#vectors-and-conformance)
- [Negative tests](#negative-tests)
- [Verified against Privy](#verified-against-privy)

## Roles

- The **browser** holds the user's Privy `canton` wallet (an Ed25519 key). It proposes commands, shows the user what
  will be signed, signs a 32-byte prepared-transaction hash (or a 34-byte topology multi-hash) with Privy's raw-hash
  signing, and sends the signature back. It never talks to the participant.
- The **backend** authenticates the caller, applies the app's policy, asks the participant to prepare, recomputes the
  hash from the transaction bytes, binds the result to the caller in a binding token, verifies the signature, claims
  the operation once and asks the participant to execute.
- The **participant** is trusted for a transaction's ledger effects, never for its hash. See
  [Prepared-transaction checks](#prepared-transaction-checks).

## How version 1 grows

Outside the configuration, both sides refuse most fields they do not know, and a released app cannot be changed. So a
new field is sent only where the other side accepts it:

- **Configuration (`GET`):** a backend may add fields. A client MUST ignore the ones it does not know.
- **Requests:** a client sends a new field or operation only when the backend's configuration announces it. An older
  backend refuses it (`-32600`, `-32601` or `-32602`, or `4100` for a field of `account`) and submits nothing.
- **Answers to a `POST`:** a backend adds a field to a prepared operation, a receipt or a party list only when its
  operator turned on an option for it, as for [`hosting`](#party-hosting). Deploy the pages that know the field before
  you turn the option on, on every server instance too, and turn it off before you roll back: an instance that does not
  know the field answers `4100` with `submitted: false`, even for an operation another instance executed. An older page
  refuses a prepared operation with an unknown field before it asks the user to
  sign. It also refuses such a receipt, but by then the party may exist.
- **Organization tickets:** pages and servers refuse a field they do not know. A new one follows the rule above, option
  included.
- **The `state` of a binding token** is the backend's own data. But a page that checks an organization ticket refuses a
  field of its token's `state` that it does not know, so a new one there follows the rule above.
- **A new value of an existing field** follows the same rules. An older page refuses, for example, a receipt with an
  `outcome` it does not know. New error codes and categories need no option: a client reads the ones it does not know as
  the [error rules](#responses-and-errors) say.

An older 1.x page therefore keeps working with a newer 1.x backend whose options did not change.

## Transport

- One HTTP route (for example `/api/canton`). `GET` returns the configuration; `POST` carries one call. Any other
  method is `405` with `Allow: GET, POST` and error `-32600`, `OPTIONS` included: a page on another origin needs CORS
  answers from the app ([how](integration-guide.md#a-frontend-on-another-origin)).
- Request and response bodies are JSON in UTF-8. A `POST` MUST have `Content-Type: application/json` (parameters such
  as `; charset=utf-8` allowed); otherwise `415` and `-32600`.
- Every response has `Content-Type: application/json; charset=utf-8` and SHOULD have `Cache-Control: no-store`.
- Body limit: 4 MiB by default (configurable up to 16 MiB). A larger body, by `Content-Length` or as read, is `413`
  and `-32600`. Stop reading at the limit.
- Authentication is the app's: the SDK's browser transport sends whatever headers the app gives it (for example
  `Authorization: Bearer <Privy access token>` and an identity-token header). A request the backend cannot
  authenticate is `401` and `4100`. Every authenticated caller has a stable subject (for example the Privy DID).
- Rate limits are per subject and per minute. The TypeScript server has three budgets: 120 reads; 10 writes that prepare
  (`prepare`, `prepareParty`, and `findParty` when the backend records found parties); and 10 writes that finish
  (`execute`, `allocateParty`), so preparing never uses up the budget a signed operation needs. `GET` is not limited. A
  refused call is `429`, `-32005`, `Retry-After: 60` and
  `data: { category: "rate-limited", retryAfterMs: 60000, submitted: false }`. A limiter that cannot answer refuses
  (`503`, `-32603`, `submitted: false`).
- A backend that could not ask Privy who the caller is, what they may do, or who an organization's signers are answers
  `503`, not `401` or a denial: `-32603` with `category: "unavailable"` and `backendCode: "PRIVY_UNAVAILABLE"`, or
  `-32005` with `category: "rate-limited"` and `backendCode: "PRIVY_RATE_LIMITED"`. Both carry `submitted: false`, and
  `retryAfterMs` with a `Retry-After` header when Privy gave a wait. At `execute`, two cases answer `-32002` instead
  ([Binding token](#binding-token), step 9).

A `POST` is checked in this order. The first failure answers.

1. Method (`405`), declared body size (`413`), content type (`415`), the body itself (`400`, `-32600` "The request body
   could not be read."; `413` when it proves too large as it is read), JSON (`400`, `-32700`). Each carries
   `submitted: false`.
2. `op` is one of the callable operations (`404`, `-32601`). `organizationAction` is not callable over HTTP.
3. Authentication (`401`, `4100`).
4. Rate limit (`429`, `-32005`), then the app's write gate for writes (`400`, `-32000`, `category: "not-allowed"`).
5. The envelope (`400`, `-32600`), the operation's availability (`404`, `-32601`), the account (`401`, `4100`), then
   the operation's params and its own checks.

## Configuration (GET)

`GET` with the caller's credentials answers `200` with at least these five fields. A client ignores any other field
([why](#how-version-1-grows)).

```json
{
  "protocol": "canton-privy-rpc",
  "version": 1,
  "audience": "conformance.example",
  "networkId": "canton:conformance",
  "onboarding": false
}
```

- `audience`: the binding audience. Every prepared operation carries it; the browser refuses any other.
- `networkId`: `canton:<name>`, where `<name>` is 1-32 of `[A-Za-z0-9_-]` (for example `canton:devnet`).
- `onboarding`: true when the backend offers the party ops (`findParty`, `listParties`, `prepareParty`,
  `allocateParty`). Without them those ops are `404`, `-32601`.

An unauthenticated `GET` is `401`, `4100`.

## Request envelope

A `POST` body is one object with exactly these five keys. Any other key, another `protocol` or another `version` is
`400`, `-32600` "Invalid request.".

```json
{
  "protocol": "canton-privy-rpc",
  "version": 1,
  "op": "prepare",
  "account": { "partyId": "alice::1220…", "publicKeyDer": "MCowBQYDK2VwAyEA…" },
  "params": {}
}
```

| Field      | Type                 | Rule                                                                             |
| ---------- | -------------------- | -------------------------------------------------------------------------------- |
| `protocol` | string               | Exactly `canton-privy-rpc`.                                                      |
| `version`  | number               | Exactly `1`.                                                                     |
| `op`       | string               | One of the [operations](#operations).                                            |
| `account`  | object               | Exactly `{ partyId, publicKeyDer }`. See [Accounts](#accounts-keys-and-parties). |
| `params`   | object (op-specific) | Unknown keys are `-32602` with `submitted: false`.                               |

The browser always sends the canonical DER form of the key as `publicKeyDer`.

## Accounts, keys and parties

- **Key.** An Ed25519 public key in base64 (standard or URL alphabet, padding optional). Either the raw 32 bytes or
  the DER `SubjectPublicKeyInfo` (44 bytes: `302a300506032b6570032100` and the raw key). The canonical form, which the
  backend emits, is the DER form in standard base64 with padding. A non-canonical point encoding, an off-curve or a
  small-order key is refused.
- **Fingerprint.** Canton's hash of the raw key under hash purpose 12: `1220` followed by the lowercase hex of
  `SHA-256(int32be(12) || rawKey)` (68 characters).
- **Party ID.** `hint::namespace`, with exactly one `::`. For this protocol the namespace MUST be the key's
  fingerprint. A party hint is at most 185 characters, holds no `::` and does not end with `:`.
- **Identifier.** Every other string identifier (party IDs, synchronizer IDs, request IDs) is 1-256 characters (512 for
  the account fields), with no leading or trailing space and no CR or LF.

The backend checks the account before any op-specific work: the fields above, then that the party's namespace is the
key's fingerprint (else `401`, `4100`, "The account's party namespace is not its key's fingerprint."), then the app's
account policy (for example that the key is a Privy `canton` wallet linked to the caller's verified identity; else
`401`, `4100`). The backend acts only as that party: `prepare` acts as it alone, `execute` accepts only its own
operations, and `ledgerApi` reads are filtered to it.

## Responses and errors

Success is `200`:

```json
{ "result": {} }
```

Failure is the HTTP status from the table in [Error codes on the wire](#error-codes-on-the-wire) and:

```json
{
  "error": {
    "code": -32602,
    "message": "commandId is invalid.",
    "data": { "submitted": false }
  }
}
```

- `code`: a CIP-0103 (EIP-1193 / EIP-1474) integer code.
- `message`: one line, at most 300 characters, safe to show. Never a secret, a token, a signature or a key.
- `data` (optional object). The fields a client reads:

| Field            | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `submitted`      | `false`: this call handed nothing to the ledger; preparing again is safe, unless the outcome of an earlier send of the same action is still unknown. Never sent after the ledger was handed the operation, and never with `-32002`.                                                                                                                                                                                                                                                                                 |
| `category`       | One of the categories in [errors.md](errors.md) (for example `not-allowed`, `integrity`, `ledger-rejected`).                                                                                                                                                                                                                                                                                                                                                                                                        |
| `backendCode`    | A finer reason: `POLICY_DENIED`, `DISCLOSED_CONTRACT_REFUSED`, `EXTERNAL_CALL_REFUSED`, `HASHING_SCHEME_CHANGED`, `PRIVY_UNAVAILABLE`, `PRIVY_RATE_LIMITED`. A provider passes on no other name for a transaction. It sets its own for a signature it did not get (`MANAGED_POLICY_DENIED`, `PRIVY_POLICY_DENIED`, `PRIVY_MFA_REQUIRED`, `PRIVY_MFA_FAILED`, `PRIVY_RATE_LIMITED`, `PRIVY_SIGNING_FAILED`, `PRIVY_SIGNATURE_INVALID`, `SIGNING_REQUEST_EXPIRED`, `SIGNING_TIMEOUT`), or the backend's numeric code. |
| `cantonErrorId`  | The Canton error ID the participant named (`[A-Z][A-Z0-9_]{2,79}`), for example `CONTRACT_NOT_FOUND`.                                                                                                                                                                                                                                                                                                                                                                                                               |
| `reason`         | The app's own reason for a refusal: one line, at most 300 characters.                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `retryAfterMs`   | How long to wait before retrying (0 to 86,400,000).                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `commandId`      | The command a transaction failure is about.                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `superseded`     | `true` when an organization's signers changed after the operation was prepared (then `submitted: false`).                                                                                                                                                                                                                                                                                                                                                                                                           |
| `hostingChanged` | `true` when the server's hosts changed after an organization's party was proposed, and the proposal was closed (then `submitted: false`).                                                                                                                                                                                                                                                                                                                                                                           |
| `transport`      | Client side only: `network` or `timeout` (see [Retry and timeout](#retry-and-timeout)).                                                                                                                                                                                                                                                                                                                                                                                                                             |

What happened to the operation (the **outcome**) is read from the code and `submitted`:

- `-32003`: `rejected`. The ledger refused it; nothing executed.
- `-32002`: `unknown`. **It may have executed.** Never resubmit it automatically; look the outcome up by command ID
  ([how](integration-guide.md#when-the-outcome-is-unknown)). A browser reads `/v2/updates` through
  [`ledgerApi`](#ledgerapi); the participant's completions are for server code only. A server answers `-32002` for:
  - an operation already claimed (a replay), or a replay store that could not answer;
  - an expired binding token at `execute` (expiry is checked before the claim, so the server cannot know that an earlier
    submission did not execute);
  - a command policy's refusal at `execute`, or an operation that no longer fits the server's settings, when the replay
    store does not declare `shared: true`;
  - an `execute` it could not send, because it got no ledger access token, when the replay store does not declare
    `shared: true`;
  - a lost or unreadable ledger answer, and a duplicate command.
- `4001`, `4100`, `4200`, `4900`, `4901`, `-32700`, `-32600`, `-32601`, `-32602`, `-32000`, `-32001`, `-32004`,
  `-32005`: `not-submitted`.
- Any other code (in practice `-32603`): `not-submitted` when `data.submitted` is `false`, else `unknown`.

A backend MUST send `submitted: false` with every refusal it makes before handing the operation to the ledger, and
MUST NOT send it with `-32002`, or once an execute request may have reached the ledger. The category is `data.category` when sent, else the code's (the table
below).

## Operations

Callable over HTTP: `prepare`, `execute`, `ledgerApi`, `findParty`, `listParties`, `prepareParty`, `allocateParty`.
In process only: `organizationAction`. Request and answer examples are in
[`vectors/envelopes.json`](vectors/envelopes.json) (`prepare`, `execute`, the ledger-end read of `ledgerApi`, and the
refusals of a backend without onboarding) and [`vectors/party-envelopes.json`](vectors/party-envelopes.json) (the party
ops, with onboarding on).

### `prepare`

Prepares one interactive submission as the account's party. Params:

| Param                          | Type             | Rule                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------ | ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `commandId`                    | string           | Required. 1-255 of `[A-Za-z0-9._:-#/ ]`, no leading or trailing space. Names the action; the ledger deduplicates on it for a [limited time](#times-expiry-clock-skew-and-deduplication).                                                                                                                                                                                                              |
| `commands`                     | array            | Required. 1 to 32 commands, in order, prepared as one transaction (for an `organization` operation too: an action proposal carries exactly one, a raw submission 1 to 32). Each is exactly one of `CreateCommand`, `ExerciseCommand`, `CreateAndExerciseCommand`, `ExerciseByKeyCommand`, whose value is a JSON object (Ledger JSON API form), at most 262,144 characters of JSON and 64 levels deep. |
| `disclosedContracts`           | array            | Optional. At most 100 of `{ contractId, createdEventBlob, templateId?, synchronizerId? }`; each blob at most 1 MiB, all blobs at most 2 MiB.                                                                                                                                                                                                                                                          |
| `synchronizerId`               | string           | Optional. Else the synchronizer the disclosed contracts name (one only), else the backend's.                                                                                                                                                                                                                                                                                                          |
| `packageIdSelectionPreference` | array of strings | Optional. At most 100 package IDs.                                                                                                                                                                                                                                                                                                                                                                    |
| `organization`                 | `{ ttlMs? }`     | Optional. An organization (key-quorum) wallet's operation; `ttlMs` from 1 s to the backend's `organization.maxTtlMs` (24 h at most). `-32602` on a backend without organization support.                                                                                                                                                                                                              |

A body with `command` instead of `commands` is `-32602`.

The backend MUST:

1. Ask the app's command policy (deny by default; a denial is `-32000`, `category: "not-allowed"`, `submitted: false`,
   with `backendCode` and `reason` when the policy gave them).
2. Ask the participant to prepare with `actAs: [partyId]` and `readAs: []` (see
   [Prepared-transaction checks](#prepared-transaction-checks)), the command ID, disclosed contracts, synchronizer,
   package preference and hashing scheme. Under hashing scheme V3 or V4 it also sends `maxRecordTime` = the
   operation's expiry.
3. Recompute the hash from the transaction bytes and check the transaction's metadata and times. Any failure is
   `-32603`, `category: "integrity"`, `submitted: false`, and nothing is signed.
4. Issue a [prepared operation](#prepared-operation) with purpose `interactive-submission`, `requestId` = `commandId`,
   `payloadHex` = the recomputed hash and `context: { commandId, hashingSchemeVersion }`. Under V4 it also reads every
   external call the transaction makes from the bytes it hashed and returns them as `externalCalls` (see
   [External calls](#external-calls)).

A ledger failure during prepare is `-32602` (the command is invalid), `-32003` (the ledger refused it), `-32005`
(rate-limited) or `-32603`, each with `submitted: false` and the ledger's `category` and `cantonErrorId`. One caused by
the caller closing the request has `category: "aborted"`.

### `execute`

Submits a signed prepared operation. Params, exactly:

| Param             | Type   | Rule                                                               |
| ----------------- | ------ | ------------------------------------------------------------------ |
| `operationId`     | string | The prepared operation's.                                          |
| `requestId`       | string | The prepared operation's.                                          |
| `bindingToken`    | string | The prepared operation's, unchanged. At most 1,048,576 characters. |
| `publicKeyDer`    | string | The signer's key (any accepted encoding).                          |
| `signatureBase64` | string | The 64-byte Ed25519 signature over the payload bytes, base64.      |
| `organization`    | `true` | Optional. Required for an organization operation's token.          |

A missing, empty or extra field is `-32602`. The backend verifies the token
([Binding token](#binding-token), verification order), then claims the operation once
([Replay rejection](#replay-rejection)), then asks the participant to execute with the prepared transaction from the
token's state, the signature, the key's fingerprint, `submissionId` = `operationId` and the deduplication period from
[Times](#times-expiry-clock-skew-and-deduplication). The participant's answer is awaited. Result:

```json
{
  "commandId": "conformance-ok-1",
  "updateId": "1220…",
  "completionOffset": 101
}
```

`updateId` is a non-empty string and `completionOffset` a non-negative safe integer; anything else is `-32002`. The
browser refuses a result whose `commandId` is not its own (`-32603`).

After the claim, a definite ledger refusal is `-32003` with `commandId`, `category` and `cantonErrorId`; a duplicate or
any other failure is `-32002`. Definite refusals are an invalid command, a contract not found, a Daml error, and
Canton's final verdicts on a sequenced transaction: `LOCAL_VERDICT_LOCKED_CONTRACTS`,
`LOCAL_VERDICT_INACTIVE_CONTRACTS`, `LOCAL_VERDICT_LEDGER_TIME_OUT_OF_BOUND`,
`LOCAL_VERDICT_PREPARATION_TIME_OUT_OF_BOUND`, `LOCAL_VERDICT_MAX_RECORD_TIME_EXCEEDED`, `LOCAL_VERDICT_TIMEOUT`,
`MEDIATOR_SAYS_TX_TIMED_OUT` and `NOT_SEQUENCED_TIMEOUT`. Canton marks some of these `definiteAnswer: false`; they are
final all the same. An answer the transport itself lost (an HTTP 5xx, say) stays `-32002`, whatever it names.

### `ledgerApi`

A read relayed to the participant, filtered to the account's party. Params `{ requestMethod, resource, body?, query? }`;
`requestMethod` is `get` or `post` (any case); a `path` key is `4200`. Only four reads are served; anything else is
`4200` "This ledger read is not offered.":

| Method | Resource                          | Body                                                                                                       | `query`                                                   |
| ------ | --------------------------------- | ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `get`  | `/v2/state/ledger-end`            | None.                                                                                                      | None.                                                     |
| `post` | `/v2/state/active-contracts`      | `{ activeAtOffset, eventFormat: { filtersByParty: { <account party>: filter }, verbose? }, verbose? }`     | Optional `limit`, `stream_idle_timeout_ms`.               |
| `post` | `/v2/state/active-contracts-page` | As above, plus `maxPageSize?` (1 to the backend's maximum, 1000 by default; always sent) and `pageToken?`. | None.                                                     |
| `post` | `/v2/updates`                     | `{ beginExclusive, endInclusive?, updateFormat: { includeTransactions?, includeReassignments? } }`         | Optional `limit` (always sent), `stream_idle_timeout_ms`. |

`activeAtOffset` and `beginExclusive` are required (non-negative integers); `endInclusive` is not before
`beginExclusive`. `query` holds only `limit` (1 to the backend's maximum page size) and `stream_idle_timeout_ms` (at
most 30,000), each an integer or its digits; the updates read always sends a `limit` (the maximum when the caller gave
none). Every event format is rebuilt for the account's party alone: a filter for any party (`filtersForAnyParty`)
becomes the account's, a filter for any other party is `4100`, and the deprecated `filter` field is `4100`. Unknown body
fields are `-32602`. A participant answering `404`, `405` or `501` is `4200` (Canton 3.5 serves the paged read as `GET`
only, so clients fall back to the unpaged read). The result is the participant's JSON, unchanged.

### `findParty`

Looks up the exact party `partyHint::fingerprint` of the account's key ([the call](#ledger-api-calls-for-a-party)).
Creates nothing. Params exactly `{ partyHint }`; the account's `partyId` MUST be `partyHint::fingerprint` (else
`-32602`). Result `{ partyId, exists }`. A party that exists but is not hosted on this participant is `-32000`,
`category: "not-allowed"`. When the backend records parties, a hit is recorded and `findParty` counts as a write.

### `listParties`

Every party of the account's key this participant knows. Params `{ hints? }`, at most 8 hints, each looked up exactly
as well when the list does not show it. The account is any party in the key's namespace. Result:

```json
{
  "parties": [
    { "partyId": "alice::1220…", "partyHint": "alice", "hostedHere": true }
  ],
  "complete": true
}
```

`parties` is sorted by hint. `complete` is false when the participant's list ran out of pages or time. A server may
cache the participant's list (the TypeScript server does, for 30 seconds), but shows at once a party it allocated.

### `prepareParty`

Prepares an external party's topology for the account's key. Params `{ requestId, partyHint, organization? }`; the
account's `partyId` MUST be `partyHint::fingerprint` (else `-32602`). The backend:

1. Asks the app's party policy. A denial is `-32000` "Party not allowed.".
2. Asks the participant to [generate the topology](#ledger-api-calls-for-a-party). A failure is answered as a ledger
   failure during [`prepare`](#prepare).
3. Checks the topology and recomputes its multi-hash ([Party topology checks](#party-topology-checks)). A failure is
   `-32603`, `category: "integrity"`, `submitted: false`, and nothing is signed.
4. Issues a [prepared operation](#prepared-operation) with purpose `external-party-topology`, `requestId` as given,
   `payloadHex` = the recomputed multi-hash (34 bytes, `1220…`) and `context: { partyHint }`. The binding token's
   `state` keeps the topology transactions exactly as the participant returned them. It expires the backend's lifetime
   after `issuedAt`.

`organization: { ttlMs? }` makes it an organization's party proposal, up to 72 hours. It is `-32602` on a backend
without organization support.

### `allocateParty`

Allocates the party once its multi-hash is signed. Params: the five `execute` fields, and `organization: true` for an
organization's proposal. The backend:

1. Verifies the token and the signature as for `execute` ([Binding token](#binding-token), steps 1 to 7), with purpose
   `external-party-topology`.
2. Checks the topology from the token's state again, with the same [checks](#party-topology-checks), against the
   operation: its party, its key and `payloadHex` as the multi-hash. A failure is `-32603`, `category: "integrity"`,
   `submitted: false`.
3. Sends the transactions and the signature to the participant
   ([the call](#ledger-api-calls-for-a-party)). From here on a failure is `-32002` "The party allocation outcome is
   unknown.", never `submitted: false`.
4. Records the party, when the backend records parties. If that fails, the party exists, so the answer is `-32603` with
   `submitted: true` and `partyId`; `findParty` then records it.

Result, the **receipt**:

```json
{
  "operationId": "op_…",
  "requestId": "onboard-alice",
  "partyId": "alice::1220…",
  "outcome": "created",
  "completedAt": "2026-01-01T00:00:03.000Z"
}
```

`outcome` is `created` or `already-existed`; `result` is optional. A plain allocation is not claimed in the replay
store: the ledger's allocation of the same party is idempotent, so a retry learns a lost allocation's outcome
(`already-existed`). An organization's proposal is claimed (once only).

### `organizationAction`

In process only (the organization functions call it; over HTTP it is `404`, `-32601`). Params
`{ action, kind?, operationId, requestId, bindingToken, ... }`, where `kind` is `party` for a party proposal. The
backend checks the binding token: this backend's, this account's, an organization operation, and not expired unless
`action` is `inspect`, `close` or `release`.

- `approve` (with `approver?`) and `reject` ask the app's organization actor policy. They claim and sign nothing.
- `inspect` reads the operation and decides nothing.
- `close` (with `payloadHex` and `intentStatus`) claims the operation in the replay store and answers only when that
  claim was the first (else `-32002`). It asks the actor policy unless the operation expired.
- `hold` and `release` (with `approver`; `release` also with `attempt`) bracket a member's signature approval: `execute`
  and `allocateParty` refuse the operation while a hold is undecided. `close` with `reason: "attribution-mismatch"`
  records that Privy counted another member, and the operation never executes.

Result `{ operationId, action, operation, claimed?, attempt? }`, where `operation` is the prepared operation the token
authenticates.

## Prepared operation

What `prepare` and `prepareParty` return. Exactly these fields; a browser refuses any other field.

| Field                  | Type   | Value                                                                                                              |
| ---------------------- | ------ | ------------------------------------------------------------------------------------------------------------------ |
| `protocol`             | string | `canton-privy-rpc`                                                                                                 |
| `version`              | number | `1`                                                                                                                |
| `audience`             | string | The backend's audience.                                                                                            |
| `operationId`          | string | See [Identifiers](#identifiers-and-idempotency-keys).                                                              |
| `requestId`            | string | The `commandId` (prepare) or `requestId` (prepareParty).                                                           |
| `purpose`              | string | `interactive-submission` or `external-party-topology`.                                                             |
| `partyId`              | string | The account's party.                                                                                               |
| `publicKeyDer`         | string | The account's key, canonical DER base64.                                                                           |
| `publicKeyFingerprint` | string | The key's fingerprint (`1220…`, lowercase).                                                                        |
| `synchronizerId`       | string | The synchronizer the transaction or topology is for.                                                               |
| `payloadHex`           | string | The exact bytes to sign, lowercase hex: a 32-byte transaction hash or a 34-byte multi-hash.                        |
| `payloadBase64`        | string | The same bytes, standard base64 with padding.                                                                      |
| `issuedAt`             | string | ISO-8601 with offset; the SDK emits UTC with milliseconds (`2026-01-01T00:00:01.000Z`).                            |
| `expiresAt`            | string | Same format; after `issuedAt`.                                                                                     |
| `bindingToken`         | string | See [Binding token](#binding-token). At most 1,048,576 characters.                                                 |
| `context`              | object | Optional. String, finite number, boolean or null values: `{ commandId, hashingSchemeVersion }` or `{ partyHint }`. |
| `hosting`              | object | Optional. Where a new party is hosted (see [Party hosting](#party-hosting)).                                       |
| `externalCalls`        | array  | Optional. A V4 transaction's external calls, 1 to 32, in node order (see [External calls](#external-calls)).       |

### Party hosting

A backend may create parties on several participants (the TypeScript server's `partyHosting` option). The operation of
such a party carries `hosting`, which the backend reads from the topology it hashed and signs in the binding token:

| Field          | Type   | Value                                                                                               |
| -------------- | ------ | --------------------------------------------------------------------------------------------------- |
| `participants` | array  | Every host once: `{ participantUid, permission }`, permission `CONFIRMATION` or `OBSERVATION`.      |
| `threshold`    | number | How many hosts must confirm the party's transactions: 1 to the number of hosts with `CONFIRMATION`. |

The browser refuses any other shape, a `SUBMISSION` host included, and shows every host and the threshold before it
signs. Without the option, `hosting` is absent and the party is on the backend's one participant.

`allocateParty` compares the operation with the hosting the backend is configured with then. When they differ it
allocates nothing and answers `-32002`, because the operation may have been sent before the setting changed. An
organization's proposal answers `-32000` with `submitted: false` instead once the backend has taken its replay claim
itself, in a store that every instance shares (`shared: true`): then no other instance has sent it or can.

**What the browser verifies** before it shows anything or signs (and again before and after the signature):

1. The shape above, strictly (no other field; bounded strings; even-length hex).
2. `audience` is the configured audience; `publicKeyDer` is the wallet's key.
3. `purpose`, `requestId` (the `commandId` it sent) and `partyId` (or, when onboarding, the party hint) are the
   request's.
4. `issuedAt` is no more than 30 seconds in the browser's future; `expiresAt` is after `issuedAt`; the lifetime is at
   most the browser's `maxPreparedTtlMs` (5 minutes by default, 24 hours at most); and it has not expired.
5. The party's namespace, `publicKeyFingerprint` and the key's own fingerprint are one value.
6. `payloadBase64` and `payloadHex` are the same bytes.

The browser signs `payloadHex`'s bytes as they are (no rehash, no prefix) and verifies its own signature against the key
before it sends anything. The binding token is opaque to it: the browser cannot check the MAC. (The organization
ticket check reads the token's body to compare it with the ticket; it trusts no field it cannot recompute.) The
browser never sees the prepared transaction, so the backend, not the browser, recomputes the hash.

## Binding token

A binding token makes the backend stateless: any instance holding the secret can verify a submission. Format:

```text
bindingToken = "cpb1" "." body "." mac
body         = base64url( UTF-8( JSON { "operation": operation, "state": state? } ) )
mac          = base64url( HMAC-SHA256( secret, ASCII( "cpb1" "." body ) ) )
```

- base64url is RFC 4648 section 5, without padding.
- `secret` is at least 32 bytes, shared by every instance of the backend. A string secret is its UTF-8 bytes.
- A verifier MAY also accept the MAC of a replaced secret, so that a rotation does not refuse operations waiting for a
  signature (the TypeScript server's `previousSecrets`, 3 at most). It issues under `secret` alone. Once a secret is no
  longer accepted, its tokens are `4100` with `submitted: false`, even for an operation that already executed: look the
  outcome up before you prepare that one again.
- The MAC input is the first two parts **exactly as sent**, joined by `.`. JSON key order and spacing do not matter
  to a verifier, which MACs the received text.
- `operation` is the prepared operation without `bindingToken`: exactly the other fields of the table above.
- `state` is the backend's own data to finish the operation. The TypeScript server keeps `preparedTransaction`,
  `hashingSchemeVersion`, `commandId`, `commands`, `disclosedContracts`, and `requestedSynchronizerId` and
  `packageIdSelectionPreference` when the caller gave them, for a transaction, and
  `{ topologyTransactions, partyHint }` for a party, plus organization fields. It is signed but **not encrypted**:
  the browser can read it, so it never holds a secret.

**What any server must emit:** a token in this format whose `operation` equals the prepared operation it returns,
field for field. [`vectors/binding-token.json`](vectors/binding-token.json) holds an issued token, its signing input,
its MAC and the decoded body.

**Verification order** at `execute` and `allocateParty` (the first failure answers; every one before the claim
carries `submitted: false`):

1. The token has three parts, the first is `cpb1`, it is at most 1,048,576 characters, and the MAC verifies in
   constant time. Else `4100` "The binding token is not valid for this account.".
2. The body decodes to JSON, `operation` has the prepared-operation shape, its `audience` is this backend's, and the
   submission's `operationId` and `requestId` equal the operation's. Else `4100`.
3. The submitted `publicKeyDer` decodes. Else `4100`.
4. Times: `issuedAt` no more than 30 seconds in the future and before `expiresAt`, and the lifetime at most 24 hours
   (7 days for a topology). Else `4100`. **Expired** (`now >= expiresAt`): `-32002`, without `submitted`.
5. The operation's party namespace, fingerprint and key, and the submitted key, are one key. Else `4100`.
6. The signature verifies over the payload bytes with the operation's key. Else `-32602` "The signature does not
   cover the prepared operation.".
7. The operation's purpose, party and key are the account's. Else `4100` "The prepared operation belongs to another
   account.".
8. The token's transaction (or topology) still hashes to `payloadHex` and still matches the operation (party, command,
   synchronizer, times). Else `-32603`, `category: "integrity"`. At `execute` it must also still fit the server's
   settings: a transaction prepared under another hashing scheme than the server now uses is `-32603`,
   `category: "conflict"`, `backendCode: "HASHING_SCHEME_CHANGED"`, and one making an external call the server no longer
   allows is `-32000`, `backendCode: "EXTERNAL_CALL_REFUSED"`. Before any of these answers at `execute`, a server whose
   replay store can look a claim up without claiming does so: already claimed, or no clear answer, is `-32002`. An
   operation that no longer fits the settings is also `-32002` when the store cannot look claims up or, except for an
   organization's operation, does not declare `shared: true`: the server may have executed it under its earlier settings.
9. At `execute`, the app's command policy is asked again (`operation: "execute"`, or `"organization.execute"` after
   the organization's checks) with the commands, disclosed contracts, synchronizer and package preference the token
   kept, so the policy in force now decides. A denial is `-32000`, `category: "not-allowed"` (`4100` for an
   organization operation). A token that kept no commands (issued by an earlier version) is refused with `4100`.
   - **An organization's operation** stays unclaimed on a refusal. When a hook could not ask Privy (`503`), send the same
     `execute` again; do not propose a second operation. Every refusal of one here is `-32002` when the operation is
     already claimed, as in step 8.
   - **Any other operation** is claimed first (step 10). Already claimed answers `-32002`. A first claim closes the
     operation in that store, for good. The refusal carries `submitted: false` only when the replay store declares
     `shared: true` ([when it may](replay-stores.md#when-to-set-shared-true)): preparing again is then safe. Any other
     store (the in-memory default among them) cannot rule out that another instance or an earlier process executed the
     operation, so the answer is `-32002`: look the outcome up first. A denial keeps its `category`, `backendCode` and
     `reason` there. A policy that could not ask Privy is `503` "Privy could not be asked; nothing was submitted.
     Prepare the operation again." with a shared store, and `-32002` with only `commandId` otherwise.
10. The [claim](#replay-rejection). Already claimed: `-32002`. Expiry is checked again after the claim; expired then:
    `-32002`.

Every tamper case in [`vectors/binding-token.json`](vectors/binding-token.json) is answered before the claim, so the
genuine submission still executes afterwards.

## Identifiers and idempotency keys

- **`requestId` / `commandId`.** The client's name for one action. `prepare` binds `requestId` = `commandId`; the
  participant's transaction carries the same command ID, which the ledger deduplicates, but only for the
  [deduplication period](#times-expiry-clock-skew-and-deduplication).
- **Stable ID.** `stableId(prefix, parts)` = normalized prefix + `_` + base64url(SHA-256(for each part: its UTF-8
  length as a 4-byte big-endian unsigned integer, then its UTF-8 bytes)). The prefix is trimmed, each run of
  characters outside `[A-Za-z0-9_-]` becomes `_`, and it is cut to its first 20 characters. Vectors:
  [`vectors/stable-ids.json`](vectors/stable-ids.json).
- **`operationId`** = `stableId("op", [audience, purpose, partyId, payloadHex])`. It does not depend on the request ID:
  the signature covers only the payload, so one payload is one operation (one claim) however many requests name it.
  A token issued again for the same payload (a party's topology, for example) has the same `operationId`. A new
  `prepare` of a transaction is another operation, even with the same `commandId`: its payload is new (a new preparation
  time, for one), so its `operationId` is too, and the claim on the first does not refuse it. Only the ledger's
  deduplication of the command ID stands between the two, for a limited time.
- **Privy idempotency keys.** The server-side wallets derive the key they send with every Privy raw-sign request
  and wallet creation (`idempotency_key`), so a retry after a lost answer is the same request at Privy:
  - server wallet, transaction:
    `stableId("privy_raw_sign", [walletId, operationId, purpose, partyId, publicKeyFingerprint, synchronizerId, policyId, payloadHex, expiresAt, ...approvers])`;
  - server wallet, message:
    `stableId("privy_raw_sign_message", [walletId, policyId, payloadHex, expiresAt, ...approvers])`;
  - wallet creation: `stableId("privy_wallet", [resourceKey, externalId])`;
  - a user's canton wallet (`pregenerateCantonPrivyUserWallet`):
    `stableId("privy_user_wallet", [userId, signerId, ...overridePolicyIds])`, with the canonical user ID (no
    `did:privy:`), `""` for no signer, and the policy IDs sorted. A user whose canton wallet is archived gets no new one
    (`WALLET_OWNERSHIP_MISMATCH`: restore it in Privy).

  `expiresAt` is the ISO form, so a retry derives the same key. `approvers` is empty, or `"quorum"`, one `"app-key"`
  per authorization key and the sorted user IDs.

- **Organization intent keys.** The organization core also derives a key for each intent it opens. These keys are
  the SDK's own (they are in [`vectors/stable-ids.json`](vectors/stable-ids.json)) and are **not** sent to Privy:
  - organization transaction intent:
    `stableId("privy_raw_sign_intent", [walletId, operationId, policyId, payloadHex, expiresAt])`;
  - organization party intent:
    `stableId("privy_raw_sign_party_intent", [walletId, operationId, requestId, policyId, payloadHex, expiresAt])`.

  Privy offers no idempotency key for intent creation, so opening the same draft twice opens two intents over the
  same hash. Both sign one operation, which executes at most once, but
  approvals may be split between them: open a draft once and store its ticket.

## Replay rejection

- A backend accepts each transaction operation **once**. After every check passes and just before handing it to the
  ledger, it claims the operation's ID in a replay store; the claim MUST atomically return true the first time and
  false every time after. False is `-32002`. A store that fails to answer is `-32002` too (the claim may have been
  recorded).
- Claims MUST NOT lapse when a token expires: a token issued later for the same payload would accept the old
  signature again. Keep claims permanently, or at least while the ledger could still accept the payload.
- A refusal before the claim (any step 1-8 above, and step 9 for an organization operation) leaves the operation
  unclaimed, so a correct submission still works. Step 9 for any other operation claims it.
- On several instances, use one shared store (a unique database row, Redis `SET NX` without expiry), or rely on the
  ledger's deduplication (below).
- `allocateParty` without `organization` is not claimed (allocation is idempotent). An organization's party proposal
  is claimed under `stableId("organization_party_proposal", [operationId, requestId, issuedAt])`, because every
  proposal of one party has the same topology and so the same `operationId`.

## Times: expiry, clock skew and deduplication

| Rule                                   | Value                                                                                                                                                                      |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Prepared-operation lifetime (default)  | 5 minutes (`DEFAULT_PREPARED_TTL_MS`). Approval spends it.                                                                                                                 |
| Prepared-operation lifetime (maximum)  | 24 hours (`MAX_PREPARED_TTL_MS`), inside CIP-0107's 24-hour window for end-user transactions and Canton's default `preparationTimeRecordTimeTolerance`. At least 1 second. |
| Organization transaction               | Up to `organization.maxTtlMs`: 15 minutes to 24 hours, 24 hours by default.                                                                                                |
| Organization party or signers proposal | Up to 72 hours (`PRIVY_INTENT_MAX_TTL_MS`), 15 minutes at least, with 30 seconds of clock skew allowed on the intent's expiry. Privy honours 72 hours and refused 7 days.  |
| `issuedAt` in the future               | At most 30 seconds (browser and backend).                                                                                                                                  |
| Participant clock skew                 | 5 minutes (`CLOCK_SKEW_MS`): the transaction's `preparationTime` lies in `[start of the prepare call - 5 min, end of the call + 5 min]`.                                   |
| Ledger deduplication period            | max(backend `ttlMs`, the operation's `expiresAt - issuedAt`) + 5 minutes (`DEDUPLICATION_MARGIN_MS`).                                                                      |

- **Expiry.** `expiresAt` = the earliest of: the start of the prepare call + the lifetime; a transfer's or burn
  request's `executeBefore`; for a transfer, its `requestedAt` + 24 hours minus a safety margin (Splice 0.10.x refuses
  an older `requestedAt`); and the transaction's `maxRecordTime` when it has one. Less than one second left is refused
  (`-32602` when a command deadline caused it, else `-32603`; `submitted: false`). The lifetime is measured from the
  start of the prepare call, so `expiresAt - issuedAt` is at most the lifetime.
- **V3 and V4.** Under hashing scheme V3 or V4 (whose hash covers the metadata as V3's does) the backend sends
  `maxRecordTime` = the expiry to the participant and requires the transaction to carry it (no later than requested,
  after `preparationTime`), so the synchronizer refuses the transaction after the operation expires too. V2 cannot
  carry it.
- **Deduplication.** `execute` passes `submissionId` = `operationId` and the deduplication period above. The
  participant then refuses a replay of the same signed command on any instance (`DUPLICATE_COMMAND`, answered as
  `-32002`). The participant's maximum deduplication duration (Canton's default is 7 days) MUST stay above the longest
  lifetime plus 5 minutes.
- An operation that waits on several people (an organization's) is bounded by these maxima, not by the 5-minute
  default.

## Prepared-transaction checks

The participant returns a prepared transaction and its hash. The backend never trusts that hash. Before anything is
signed it:

1. Refuses an answer under another hashing scheme than requested (V2, V3 or V4; see
   [supported-versions.md](supported-versions.md)).
2. Recomputes the hash from the transaction bytes (the TypeScript server uses `@fairmint/canton-protocol/transaction`
   over DA's `@canton-network/core-tx-hashing`; another language uses its Canton hashing library, or implements Canton's
   [hashing specification](https://docs.canton.network/appdev/deep-dives/external-signing-hashing-algorithm)) and
   refuses a mismatch: a **substituted payload**.
3. Checks the metadata: `actAs` is exactly the account's party, the command ID is the request's, the synchronizer is
   the requested one.
4. Checks the times above (`preparationTime` within the skew window; V3 or V4 `maxRecordTime`).
5. Under V4, reads every external call from the same bytes and refuses a transaction whose calls cannot all be shown
   in full (see [External calls](#external-calls)).
6. Under V4, refuses a transaction making an external call the server's `externalCalls` option does not allow.

Each failure is `-32603`, `submitted: false` (`category: "integrity"` for 1 to 4), except 6: `-32000`,
`category: "not-allowed"`, `backendCode: "EXTERNAL_CALL_REFUSED"`, `submitted: false`. The issued `payloadHex` is the
recomputed hash.

### External calls

Under hashing scheme V4 (Canton 3.6, a synchronizer on protocol version 36 or later; external calls currently need a
dev-protocol synchronizer, see [supported-versions.md](supported-versions.md#v4-and-external-calls)) an exercise can
call an extension service of the participant; the transaction carries each call's result so validators replay it, and
the V4 hash covers it. The commands do not show them, so the backend reads every call of every exercise node, root or
not, in node order (`@fairmint/canton-protocol/transaction`'s `decodePreparedTransaction`) from the bytes it hashed, and
returns them in the prepared operation, signed with it in the binding token:

| Field         | Type   | Value                                                                     |
| ------------- | ------ | ------------------------------------------------------------------------- |
| `extensionId` | string | The extension service, 1 to 256 characters.                               |
| `functionId`  | string | The function within it, 1 to 256 characters.                              |
| `config`      | string | The hash of the extension's configuration: lowercase hex, possibly empty. |
| `input`       | string | What was sent: lowercase hex, possibly empty.                             |
| `output`      | string | What the extension returned: lowercase hex, possibly empty.               |

Each hex string is at most 16,384 characters (8 KiB), and there are at most 32 calls: a transaction with more, or a
larger value, is refused at `prepare` (`-32603`, `submitted: false`) rather than shown cut. `externalCalls` is absent
when there are none, and always under V2 and V3, whose hash refuses a transaction that makes one. The browser shows
every call before it signs (`describeCantonPrivySigningIntent`). `execute` reads them again and refuses an operation
whose `externalCalls` are not the transaction's. The calls are shown as the transaction states them, never interpreted.

A server may limit them with its `externalCalls` option (the TypeScript server's `createCantonPrivyServer` option; a
server in another language offers the same choice). Omitted, every call is allowed and shown. `"refuse"` refuses a
transaction that makes any; `{ "allowExtensions": [ids] }` refuses one that calls an extension whose `extensionId` is
not listed, exactly (an empty list refuses every call). The check reads every call, a child node's included. A refused
`prepare` answers `-32000` with `data: { category: "not-allowed", backendCode: "EXTERNAL_CALL_REFUSED", submitted:
false }` before anything is signed, and `execute` checks the same option in force then, before the replay claim (same
answer, with `commandId`), so an operation prepared before the option was tightened, or on another instance, is not
executed. The message and `data` never carry the call; the server's own log may name its extension, never its bytes.
The client reads the refusal as `POLICY_DENIED`.

Not compared, by design:

- **`readAs` is always `[]` and not hashed.** The backend always sends `readAs: []`. `readAs` is not part of the
  prepared transaction (only the prepare request carries it); it widens what interpretation may read and is never
  confirmed or signed. A browser `prepareExecuteAndWait` may pass `readAs`/`actAs` only as the wallet's own party.
- **Disclosed contracts** appear as the transaction's `inputContracts`, which both schemes hash; a contract ID
  authenticates its contents on the synchronizer. Their `createdEventBlob` is not compared byte for byte.
- **Ledger effects.** The transaction's nodes, `mediatorGroup` and `transactionUuid` are not compared with the command:
  the participant is trusted for them. The app's command policy decides what may be prepared.

[`vectors/prepared-transactions.json`](vectors/prepared-transactions.json) lists transactions (two captured from
Canton 3.5.10 by Digital Asset, the rest conformance fixtures) with their recomputed hash and metadata.

## Party topology checks

To create a party, the participant generates a topology transaction and its multi-hash, and the party's key signs the
multi-hash. The backend trusts neither. It decodes the transaction, compares every field with the request, and
recomputes the multi-hash from the same bytes. [`examples/conformance-python/`](../examples/conformance-python/) does
all of this with the Python standard library.

### What the topology must be

Checked in this order. Any failure refuses the whole topology.

1. **One transaction.** The participant's list holds exactly one. Canton 3.4 and later generate one. The three
   transactions of Canton 3.3 and earlier are refused, even when all are the party's own.
2. **Its text.** At most 4096 characters of standard base64, with padding, and canonical (encoding the decoded bytes
   gives the same text).
3. **Its encoding.** A strictly encoded `PartyToParticipant` of version 30 or 31 ([Decoding](#decoding-the-transaction)).
4. **Its content:**
   - the operation is `ADD_REPLACE` (1) and the serial is 1;
   - `party` is the account's party;
   - `threshold` is 1, and there is one host: this participant, with permission `CONFIRMATION` (2). With
     [party hosting](#party-hosting), the threshold, the hosts and their permissions are exactly the configured ones,
     in any order, each host once;
   - under version 31, the state of every host is `ACTIVE` (4);
   - the party has signing keys, with threshold 1, and exactly one key: format 4 (DER `SubjectPublicKeyInfo`), key spec
     1 (Ed25519), the account's key in its 44-byte DER form, and usages 1, 4 and 5 (`NAMESPACE`, `PROTOCOL`,
     `PROOF_OF_OWNERSHIP`), each once, in any order and no other.
5. **Its multi-hash.** The participant's multi-hash, decoded from base64, is the one the backend
   [recomputes](#multi-hash).

This is why the signature authorizes only what the user asked for. A `SUBMISSION` host could act without the party's
key, another host could confirm for it, another key could sign for it, and a second transaction could do anything.

### Decoding the transaction

The bytes are protobuf messages, nested like this. Fields are written `number: name (type)`.

```text
UntypedVersionedMessage    1: data (bytes: a TopologyTransaction)   2: version (varint: 30 or 31)
TopologyTransaction        1: operation (varint)   2: serial (varint)   3: mapping (TopologyMapping)
TopologyMapping            9: party_to_participant (PartyToParticipant)

PartyToParticipant, 30     1: party (string)   2: threshold (varint)   3: participants (repeated HostingParticipant)
                           6: party_signing_keys (SigningKeysWithThreshold)
PartyToParticipant, 31     1, 2 and 3 as in 30   4: party_signing_keys (SigningKeysWithThreshold)
HostingParticipant, 30     1: participant_uid (string)   2: permission (varint)
HostingParticipant, 31     1 and 2 as in 30   3: state (varint)

SigningKeysWithThreshold   1: keys (repeated SigningPublicKey)   2: threshold (varint)
SigningPublicKey           2: format (varint)   3: public_key (bytes)   5: usage (repeated varint, packed)
                           6: key_spec (varint)
```

Enum values: operation 1 `ADD_REPLACE`, 2 `REMOVE`; permission 1 `SUBMISSION`, 2 `CONFIRMATION`, 3 `OBSERVATION`; state
4 `ACTIVE`; usage 1 `NAMESPACE`, 3 `SEQUENCER_AUTHENTICATION`, 4 `PROTOCOL`, 5 `PROOF_OF_OWNERSHIP`.

A field starts with a varint tag: `number * 8 + wire type`. Wire type 0 is a varint. Wire type 2 is a varint length and
that many bytes, for messages, strings, bytes and the packed `usage`. A varint holds 7 bits per byte, the lowest first,
and every byte but the last has its high bit set.

A usual protobuf parser accepts bytes that a stricter reader would read differently or refuse. The multi-hash covers the
bytes, so the backend refuses every encoding but the canonical one:

- a field the list above does not have for that version. So a deprecated `scheme` (4) in a key, and a version 30 host
  still being onboarded (3), are refused, and so is a mapping of any other type than 9;
- a field with another wire type;
- fields out of order. Numbers only go up; only a repeated message (`participants`, `keys`) may follow itself;
- a field that holds its default: a varint of 0, or an empty string or bytes. The encoder leaves those out, and a field
  left out reads as its default. A message may be empty;
- a varint, tags and lengths included, that is longer than it must be (it has several bytes and the last is 0), over 5
  bytes, or above 2,147,483,647. The single byte 0 is the length of an empty message;
- a length past the end of its message, or bytes left over;
- a string with a byte outside printable ASCII (hex 20 to 7e);
- a wrapper without data, a transaction without a mapping, or a mapping that is empty.

### Multi-hash

`cantonHash(purpose, bytes)` is `1220` followed by `SHA-256(int32be(purpose) || bytes)`: 34 bytes. `int32be` is a 4-byte
big-endian integer.

```text
transactionHash = cantonHash(11, the decoded base64 of the transaction, wrapper included)
multiHash       = cantonHash(55, int32be(n) || int32be(34) || hash_1 || ... || int32be(34) || hash_n)
```

`hash_1` to `hash_n` are the transaction hashes, each once, sorted by their lowercase hex. An accepted topology has
`n = 1`. The user signs the 34 bytes of `multiHash`. Canton documents `cantonHash` and the
[hash purposes](https://docs.canton.network/appdev/deep-dives/external-signing-topology), and
[what the multi-hash is for](https://docs.canton.network/appdev/deep-dives/external-signing-onboarding). Those two pages
do not give the formula of `multiHash`. The `digital-asset-` entries of [`vectors/topology.json`](vectors/topology.json)
check it against answers Digital Asset published.

### Ledger API calls for a party

These are the calls of the TypeScript server, on the participant's Ledger JSON API. The access token's user needs
`ParticipantAdmin` or identity-provider admin ([more](integration-guide.md#what-you-need-from-canton)).

**The participant's own UID**, for the expected host: `GET /v2/parties/participant-id` answers `{ participantId }`. It
does not change, so a server may keep it.

**Generate the topology:** `POST /v2/parties/external/generate-topology`.

```json
{
  "synchronizer": "global-domain::1220…",
  "partyHint": "alice",
  "publicKey": {
    "format": "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
    "keyData": "MCowBQYDK2VwAyEA…",
    "keySpec": "SIGNING_KEY_SPEC_EC_CURVE25519"
  },
  "localParticipantObservationOnly": false,
  "confirmationThreshold": 0
}
```

`keyData` is the key's DER form in base64. With one host, a `confirmationThreshold` of 0 gives a threshold of 1. With
[party hosting](#party-hosting) the request also has `otherConfirmingParticipantUids` and `observingParticipantUids`,
`localParticipantObservationOnly` says whether this participant only observes, and `confirmationThreshold` is the number
itself, because Canton reads 0 as every confirming host.

The answer is `{ partyId, publicKeyFingerprint, topologyTransactions, multiHash }`, with the transactions and the
multi-hash in base64. An answer for another party or key, or one with no transaction or no readable multi-hash, is
`-32603` with `submitted: false`; its `category` need not be `integrity`. Generating writes nothing to the ledger.

**Allocate:** `POST /v2/parties/external/allocate`.

```json
{
  "synchronizer": "global-domain::1220…",
  "identityProviderId": "",
  "onboardingTransactions": [{ "transaction": "CvABCAEQ…" }],
  "multiHashSignatures": [
    {
      "format": "SIGNATURE_FORMAT_RAW",
      "signature": "…",
      "signedBy": "1220…",
      "signingAlgorithmSpec": "SIGNING_ALGORITHM_SPEC_ED25519"
    }
  ],
  "userId": "app-backend"
}
```

`transaction` is the participant's text, unchanged. `signature` is the 64-byte Ed25519 signature over the multi-hash's
bytes, base64. `signedBy` is the key's fingerprint. With `userId`, the participant lets that user act as the new party
(`CanActAs`), which `prepare` and `execute` need. An answer `{ partyId }` that names the signed party is `created`; any
other is `-32002`. With several hosts the party exists only once the others accept it: the server looks it up once, and
answers `-32002` with `partyPending: true` and `partyId` while it is not there.

**A party that already exists** makes `allocate` fail with HTTP 400 and code `INVALID_ARGUMENT`, or with an
`ALREADY_EXISTS` code. That answer alone proves nothing, since a bad request looks the same. The server looks the party
up: found with `isLocal: true` is `already-existed`, and anything else is `-32002`.

**Look one party up:** `GET /v2/parties/{party}` answers `{ partyDetails: [{ party, isLocal }] }`. HTTP 404, code
`PARTY_NOT_FOUND`, or a list without the party means it does not exist. `isLocal` says whether this participant hosts
it.

**List parties:** `GET /v2/parties?pageSize=1000` answers `{ partyDetails, nextPageToken }`; pass a non-empty
`nextPageToken` back as `pageToken` for the next page. Keep only the parties whose namespace is the account's
fingerprint.

[`vectors/topology.json`](vectors/topology.json) holds transactions with their decoded fields and hashes, and encodings
to refuse. [`vectors/party-envelopes.json`](vectors/party-envelopes.json) holds the party ops with the participant calls
each one made.

## Retry and timeout

What to do after a failure:

| Answer                           | Meaning                                                                  | Do                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| -------------------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `not-submitted`                  | This call submitted nothing.                                             | Preparing again is safe, unless the outcome of an earlier send of the same action is still unknown. A new prepare of a transaction gets a new payload, so a new `operationId` and token.                                                                                                                                                                                                                                                                                                                                                          |
| `-32003`                         | The ledger refused this submission; it did not execute.                  | Fix the cause (`cantonErrorId` names it when known), then preparing again is safe, with the same exception: an earlier send that did execute may be the cause, having spent the contracts.                                                                                                                                                                                                                                                                                                                                                        |
| `-32002`                         | The outcome is unknown.                                                  | Never resubmit automatically. Look the `commandId` up on the ledger ([how](integration-guide.md#when-the-outcome-is-unknown)). Send again only when the first transaction can no longer execute, and only with the **same** `commandId`. A new prepare is a new operation, which the replay claim does not cover: the ledger refuses the repeated `commandId` within the [deduplication period](#times-expiry-clock-skew-and-deduplication) and not after it. A party is the exception: `allocateParty` without `organization` may be sent again. |
| `-32603` / `503`                 | The backend could not ask Privy or its rate limiter. `submitted: false`. | Send the same call again after `retryAfterMs`, or a few seconds. When the message says to prepare again, do that.                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `-32005` / `429` or `503`        | Rate limited.                                                            | Retry after `retryAfterMs`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Privy failure on the server side | Privy refused or failed.                                                 | Retry a connection failure, 408, 429 and 5xx. A Privy 415, a 400 on intent creation and a 400 on raw signing are not retryable ([errors.md](errors.md#privy-failures)).                                                                                                                                                                                                                                                                                                                                                                           |

Browser transport failures:

- `timeoutMs` bounds one call from its start, the app's `getHeaders` included, to the answer, for `GET` and `POST`
  alike. There is no deadline by default. A call that runs out is aborted and is `-32603` with
  `data.transport: "timeout"`. When it ran out before it was sent, it also has `submitted: false`. When it was sent, a
  write's outcome is unknown.
- The config `GET` (`connectCantonPrivy`) and a read `POST` of `onboard` always have `submitted: false`, since a read
  submits nothing. Concurrent callers share one config read; each caller's signal ends only its own wait, as an abort
  before dispatch.
- A `getHeaders` that throws is `-32603` "getHeaders failed; nothing was sent." with `transport: "network"` and
  `submitted: false`. A network failure after the request was sent has no `submitted` (unknown).
- An abort before dispatch is not submitted (`4900` when the provider disconnected).
- The SDK reads a timeout and a network failure as `TRANSPORT_FAILED` (category `timeout` for a timeout,
  `unavailable` for a network failure), retryable only when `submitted` is false: a call never sent, or one that
  submits nothing.
- A provider's `execute` that times out or loses its answer is `-32002` (outcome unknown,
  `LEDGER_OUTCOME_UNKNOWN`): never resubmit automatically. Onboarding's `allocateParty` answers the same, but the
  allocation is idempotent: onboarding again finds the party or creates that same one. With
  `data.partyPending: true` the participant took the party, and its other hosts have not accepted it yet: onboard again
  with the same `partyHint` once they have.
- The provider marks `submitted: false` on its `ledgerApi` reads (`-32603`), and reports a failed prepare, or an
  `execute` that failed before it was sent (its `getHeaders` threw), as `-32000` with `submitted: false`, keeping
  `data.transport`. Onboarding marks `prepareParty`, `listParties` and `findParty` the same way. Any other sent call
  keeps outcome unknown.

## Error codes on the wire

Each code's HTTP status, and what the SDK's client reads from it when `data` adds nothing. A server MUST use these HTTP
statuses, except the transport refusals in [Transport](#transport) (405, 413, 415, and 503 for an unavailable rate
limiter or Privy). The table is generated from the built package into
[`vectors/rpc-codes.json`](vectors/rpc-codes.json). The SDK codes, with their outcome, category, wire code and retry
rule, are in [errors.md](errors.md).

<!-- generated:rpc-codes (npm run docs:vectors) -->

| Code     | Name                | HTTP | Outcome         | Category          | Client code               |
| -------- | ------------------- | ---- | --------------- | ----------------- | ------------------------- |
| `4001`   | userRejected        | 500  | `not-submitted` | `user-rejected`   | `USER_REJECTED`           |
| `4100`   | unauthorized        | 401  | `not-submitted` | `not-allowed`     | `POLICY_DENIED`           |
| `4200`   | unsupportedMethod   | 500  | `not-submitted` | `invalid-input`   | `BACKEND_REFUSED`         |
| `4900`   | disconnected        | 500  | `not-submitted` | `aborted`         | `SIGNING_ABORTED`         |
| `4901`   | chainDisconnected   | 500  | `not-submitted` | `aborted`         | `BACKEND_REFUSED`         |
| `-32700` | parseError          | 400  | `not-submitted` | `invalid-input`   | `BACKEND_REFUSED`         |
| `-32600` | invalidRequest      | 400  | `not-submitted` | `invalid-input`   | `BACKEND_REFUSED`         |
| `-32601` | methodNotFound      | 404  | `not-submitted` | `invalid-input`   | `BACKEND_REFUSED`         |
| `-32602` | invalidParams       | 400  | `not-submitted` | `invalid-input`   | `INVALID_SIGNING_REQUEST` |
| `-32603` | internalError       | 500  | `unknown`       | `unknown`         | `BACKEND_REFUSED`         |
| `-32000` | invalidInput        | 400  | `not-submitted` | `invalid-input`   | `BACKEND_REFUSED`         |
| `-32001` | resourceNotFound    | 500  | `not-submitted` | `unknown`         | `BACKEND_REFUSED`         |
| `-32002` | resourceUnavailable | 500  | `unknown`       | `unknown`         | `LEDGER_OUTCOME_UNKNOWN`  |
| `-32003` | transactionRejected | 500  | `rejected`      | `ledger-rejected` | `LEDGER_REJECTED`         |
| `-32004` | methodNotSupported  | 500  | `not-submitted` | `invalid-input`   | `BACKEND_REFUSED`         |
| `-32005` | limitExceeded       | 429  | `not-submitted` | `rate-limited`    | `RATE_LIMITED`            |

<!-- /generated:rpc-codes -->

## Vectors and conformance

`npm run docs:vectors` computes these files from the built server, `@canton-network/core-tx-hashing` and `node:crypto`
(all but the tickets, which are the tests' own files). `npm run docs:vectors:check` fails CI when they drift.

| File                                                                                                       | Holds                                                                                                                                                     |
| ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`vectors/conformance.json`](vectors/conformance.json)                                                     | The conformance configuration and test keys (public seeds).                                                                                               |
| [`vectors/envelopes.json`](vectors/envelopes.json)                                                         | Requests and the TypeScript server's exact answers, without onboarding: configuration, `prepare`, `execute`, `ledgerApi`'s ledger-end read, and refusals. |
| [`vectors/party-envelopes.json`](vectors/party-envelopes.json)                                             | The same with onboarding: the party ops, their refusals, and the participant calls each one made.                                                         |
| [`vectors/topology.json`](vectors/topology.json)                                                           | Topology transactions with their fields, hashes and multi-hashes, and encodings to refuse.                                                                |
| [`vectors/binding-token.json`](vectors/binding-token.json)                                                 | An issued token, its MAC inputs, and the answer to each tampered submission.                                                                              |
| [`vectors/stable-ids.json`](vectors/stable-ids.json)                                                       | Operation IDs and Privy idempotency keys.                                                                                                                 |
| [`vectors/prepared-transactions.json`](vectors/prepared-transactions.json)                                 | Prepared transactions, recomputed hashes and metadata.                                                                                                    |
| [`vectors/ledger-fixtures/conformance.json`](vectors/ledger-fixtures/conformance.json)                     | A participant's canned prepare, execute and read answers.                                                                                                 |
| [`vectors/ledger-fixtures/parties.json`](vectors/ledger-fixtures/parties.json)                             | A participant's answers for party onboarding: good, altered and existing parties.                                                                         |
| [`vectors/rpc-codes.json`](vectors/rpc-codes.json), [`vectors/error-codes.json`](vectors/error-codes.json) | The code tables.                                                                                                                                          |
| [`test/vectors/tickets/`](../test/vectors/tickets/)                                                        | Organization ticket v1, one per kind: transaction, party, signers, message, each change.                                                                  |
| [`vectors/derivations/stable-ids.json`](vectors/derivations/stable-ids.json)                               | Wallet external IDs, Privy idempotency keys and other internal derivations.                                                                               |

The tickets are the tests' golden vectors, linked where they live, not computed by the script. The derivations are a
copy of `test/vectors/derivations/` with each one recomputed.

**Conformance runner.** `node scripts/conformance.mjs <url>` drives the package's own browser provider and raw HTTP
against a backend and prints each check with its basis: `real` (the server must compute it: configuration, envelope
validation, the binding token's MAC and fields, tamper refusals, expiry, claim-once replay, idempotency-key reuse, a
random account, and with onboarding the topology checks and multi-hash) or `fixture` (the ledger's answer or the
prepared transaction's hash comes from the vectors). The server under test:

- uses the configuration in `vectors/conformance.json`: audience `conformance.example`, network
  `canton:conformance`, the secret given there, `ttlMs` 4000, the synchronizer given there, and
  `Authorization: Bearer conformance-caller` as its only credential;
- answers the ledger from `vectors/ledger-fixtures/conformance.json` (by command ID) and the Canton hash and
  metadata from `vectors/prepared-transactions.json` (by the transaction's base64), or computes them;
- prepares under hashing scheme V2 (`hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2"`): the fixture transactions
  were prepared once and carry no `maxRecordTime`;
- runs its clock from the fixture epoch (`2026-01-01T00:00:00.000Z`) at the moment it starts, so the fixture
  transactions' `preparationTime` stays inside the 5-minute skew window for 5 minutes;
- with `onboarding: true`, answers the participant's party calls from `vectors/ledger-fixtures/parties.json`, whose
  description says how, and keeps the parties allocated in the run. Start it anew for each run. With
  `onboarding: false` the runner skips the party checks and checks that the party ops are refused. Pass
  `--onboarding on` or `--onboarding off` to fail a server that answers the other value.

`npm run conformance:ts` runs it against the TypeScript server, with onboarding off and on.
[`examples/conformance-python/`](../examples/conformance-python/) is a Python standard-library server written from this
page, and CI runs the runner against it both ways too.

## Negative tests

Each refusal below has a stable test. The conformance runner checks some of them against any backend on the wire:
party fingerprint mismatch and payload substitution, and the topology refusals when the backend offers onboarding.

| Refusal                                    | Test file                                 | Test name                                                                                                                                    | Conformance check                            |
| ------------------------------------------ | ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| Wrong linked key                           | `test/unit/server/handler.test.ts`        | "createCantonPrivyServer end to end › refuses a key that is not linked to the caller's identity with 4100"                                   | (app policy: not on the wire)                |
| Wrong linked key                           | `test/integration/index.test.ts`          | "server identity › rejects an unlinked key, and a missing identity"                                                                          |                                              |
| Party fingerprint mismatch                 | `test/integration/index.test.ts`          | "server wallet resolution and onboarding › refuses a canton wallet whose address is not exactly its key's fingerprint, before any signature" | `envelope.fingerprint-mismatch`              |
| Payload substitution                       | `test/integration/cip103.test.ts`         | "CIP-0103 provider › refuses execute when a transport substitutes the prepared transaction"                                                  | `hash.substitution`                          |
| Payload substitution (participant's hash)  | `test/unit/server/prepared-hash.test.ts`  | "refuses a participant's hash of another transaction (a substituted transaction)"                                                            | `hash.substitution`                          |
| Substituted party topology                 | `test/unit/server/party-topology.test.ts` | "checkPartyTopology › refuses a topology for another party, key or participant"                                                              | `topology.substituted`, `topology.wrong-key` |
| More than one topology transaction         | `test/unit/server/party-topology.test.ts` | "checkPartyTopology › refuses any number of transactions but one, a repeat and the three-transaction shape"                                  | `topology.count`                             |
| Managed path without the authorization key | `test/integration/index.test.ts`          | "server wallet resolution and onboarding › refuses onboarding with no authorization key, creating no wallet and allocating nothing"          | (server wallet: in process)                  |
| Managed path without the authorization key | `test/integration/cip103.test.ts`         | "server provider › refuses a wallet with no authorization key, before Privy, without leaking it"                                             | (server wallet: in process)                  |

## Verified against Privy

What was checked live against Privy, and what was not. Intent lifetimes (checked live on 30 November 2026: Privy
honours 72 hours and refuses 7 days) are in [Times](#times-expiry-clock-skew-and-deduplication); policy denial and
other Privy failures are in [errors.md](errors.md#privy-failures); more checks are in
[privy-setup.md](privy-setup.md#verified-against-privy).

Checked on 10 December 2026:

- The reject JSON body (`{}`) is answered `rejected`. Without a body Privy answers 415.
- A member's browser reads its pending intent with its own access token. CORS allows it; a made-up token gets 401 and
  an unknown intent 404. A user outside the quorum is refused the read (404).
- The signature `useAuthorizationSignature` makes over the SDK helper's request is accepted, and the intent executes.

Not verified live yet:

- A delivery from Privy itself. Webhook verification runs live on self-signed deliveries
  (`test/live/webhook.test.ts`, and with the app's configured `PRIVY_WEBHOOK_SECRET` in `test/live/privy.test.ts`),
  not on a delivery Privy sent. The record-time tolerance is the ledger's, not Privy's. A LocalNet check shows a late
  approval executing inside a lowered (180-second) tolerance and refused past it; an approval near the 24-hour default
  is not verified here ([signing-boundary.md](signing-boundary.md)).
