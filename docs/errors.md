# Errors

Every SDK function but a provider's `request` throws only `CantonPrivyError`. A provider's `request` rejects with
`CantonProviderError`, whose `code` is a CIP-0103 number. Both carry the same typed `outcome` and `category`, so an
app can branch the same way on either.

The codes, categories and outcomes are frozen for 1.0: each list only grows, a new value goes at the end, and no value
is renamed or removed. The tables below are generated from the built package (`CANTON_PRIVY_ERROR_CODES`,
`CIP103_ERROR_CODES`) by `npm run docs:vectors`; `npm run docs:vectors:check` fails when a code is added without a row
here. The same data is in [`vectors/error-codes.json`](vectors/error-codes.json) and
[`vectors/rpc-codes.json`](vectors/rpc-codes.json).

## Reading an error

- `outcome`: what happened to the operation.
  - `not-submitted`: nothing reached the ledger. Preparing again is safe.
  - `unknown`: the ledger may have executed it. Never resubmit automatically; look the outcome up.
  - `rejected`: the ledger refused it. Nothing executed.
- `category`: why it failed, a bounded value to branch on: `invalid-input`, `not-allowed`, `user-rejected`, `aborted`,
  `identity`, `integrity`, `expired`, `conflict`, `invalid-command`, `ledger-rejected`, `duplicate`, `rate-limited`,
  `timeout`, `unavailable`, `schema`, `unknown`.
- `rpcCode`: on a `CantonPrivyError` that wraps a backend failure, the backend's CIP-0103 code.
- `retryable`: true when retrying the same call may succeed. A wrapped backend failure is retryable when its category
  is `rate-limited`, `timeout` or `unavailable`.
- `retryAfterMs`, `cantonErrorId`, `reason`: when the refusing service gave them.
- `message` and `safeContext` never hold a secret, a token, a signature or a key. `cause` (not enumerable) holds what
  threw, for server logs only.

`isCantonPrivyUserRejection(error)` is true for the user declining (`4001` or `USER_REJECTED`) and nothing else. A
server wallet's policy denial is not the user.

## SDK codes

Outcome and category are each code's defaults; a throw site may name its own (for example
`INVALID_SIGNING_REQUEST` with category `schema` for a Privy 415). "rpcCode" is the wire code (and `data`) a backend
answers with that the client reads as this code; "none" means the code never comes from the wire.

<!-- generated:sdk-codes (npm run docs:vectors) -->

| Code                               | Outcome         | Category          | rpcCode                               | Retryable                                                    | Meaning                                                                                                                                                                                                                                                                        |
| ---------------------------------- | --------------- | ----------------- | ------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `INVALID_SIGNING_REQUEST`          | `not-submitted` | `invalid-input`   | `-32602`                              | no                                                           | A request, an option, a prepared operation or a binding token is malformed or out of range. Also a Privy HTTP 415 (category `schema`: a request shape Privy does not accept) and a Privy HTTP 400 on intent creation (for example an expiry beyond 72 hours). Never transient. |
| `SIGNING_REQUEST_EXPIRED`          | `not-submitted` | `expired`         | none                                  | no: prepare a new operation                                  | The prepared operation expired before it was signed. A backend answers an expired binding token at `execute` with -32002, not with this code: the operation may have executed earlier.                                                                                         |
| `SIGNER_PARTY_MISMATCH`            | `not-submitted` | `identity`        | none                                  | no                                                           | The party, the key and the fingerprint do not name one key, or the prepared operation belongs to another party or key. A backend answers it with 4100.                                                                                                                         |
| `PRIVY_IDENTITY_REQUIRED`          | `not-submitted` | `identity`        | none                                  | no                                                           | A verified Privy identity (identity token) is required and was not given.                                                                                                                                                                                                      |
| `PRIVY_LINKED_WALLET_REQUIRED`     | `not-submitted` | `identity`        | none                                  | no                                                           | The key is not a Privy `canton` wallet linked to the caller's verified identity (the wrong linked key). A backend answers it with 4100.                                                                                                                                        |
| `USER_REJECTED`                    | `not-submitted` | `user-rejected`   | `4001`                                | no                                                           | The user declined: the app's confirm dialog answered false, or the user cancelled Privy's MFA step. A normal outcome, not a failure.                                                                                                                                           |
| `SIGNING_ABORTED`                  | `not-submitted` | `aborted`         | `4900`                                | no                                                           | The caller cancelled (its signal aborted) or the provider disconnected.                                                                                                                                                                                                        |
| `SIGNING_TIMEOUT`                  | `not-submitted` | `timeout`         | none                                  | yes                                                          | Privy did not sign within the signing timeout (120 seconds by default).                                                                                                                                                                                                        |
| `PRIVY_SIGNING_FAILED`             | `not-submitted` | `unavailable`     | none                                  | per throw site (`retryable` says)                            | Privy did not sign: a raw-sign request failed, or a raw-sign intent ended `failed` or `dismissed` for another reason than Privy's policy.                                                                                                                                      |
| `PRIVY_SIGNATURE_INVALID`          | `not-submitted` | `integrity`       | none                                  | no                                                           | The signature does not verify against the party's key and the prepared payload. A backend answers it with -32602.                                                                                                                                                              |
| `MANAGED_POLICY_DENIED`            | `not-submitted` | `not-allowed`     | `-32000` + `backendCode`              | no                                                           | The app's own policy for a server wallet refused to sign. Never the user.                                                                                                                                                                                                      |
| `MANAGED_POLICY_INVALID`           | `not-submitted` | `invalid-input`   | none                                  | no                                                           | A server wallet's policy is malformed or answered something other than a decision.                                                                                                                                                                                             |
| `MANAGED_WALLET_REQUIRES_RECOVERY` | `not-submitted` | `identity`        | none                                  | no                                                           | The server wallet is missing or not in the state its record says; recover it before signing.                                                                                                                                                                                   |
| `AUTHORIZATION_KEY_UNAVAILABLE`    | `not-submitted` | `unavailable`     | none                                  | per throw site (`retryable` says)                            | The authorization key a server or organization wallet signs with is missing or cannot be read. Nothing reaches Privy.                                                                                                                                                          |
| `WALLET_OWNERSHIP_MISMATCH`        | `not-submitted` | `identity`        | none                                  | no                                                           | The Privy wallet is owned by someone other than the expected owner or key quorum.                                                                                                                                                                                              |
| `WALLET_POLICY_MISMATCH`           | `not-submitted` | `identity`        | none                                  | no                                                           | The Privy wallet's policies are not the ones its spec names.                                                                                                                                                                                                                   |
| `WALLET_PUBLIC_KEY_MISMATCH`       | `not-submitted` | `identity`        | none                                  | no                                                           | The Privy wallet's key is not the key its record names.                                                                                                                                                                                                                        |
| `STATE_CONFLICT`                   | `not-submitted` | `conflict`        | none                                  | per throw site (`retryable` says)                            | The state changed under the operation: already claimed, closed or superseded, or a party list that came back incomplete.                                                                                                                                                       |
| `PRIVY_UNAVAILABLE`                | `unknown`       | `unavailable`     | none                                  | yes for a connection failure, 408, 429 and 5xx; no otherwise | A Privy request failed. Privy may have acted, so the outcome is `unknown`. `safeContext.privyStatus` holds the HTTP status.                                                                                                                                                    |
| `PRIVY_INVALID_RESPONSE`           | `unknown`       | `schema`          | none                                  | per throw site (`retryable` says)                            | Privy answered something the SDK cannot read. Privy may have acted, so the outcome is `unknown`.                                                                                                                                                                               |
| `TRANSPORT_FAILED`                 | `unknown`       | `unavailable`     | none                                  | no for a write (outcome unknown); yes for a read             | The browser could not reach the backend, or the call timed out after it was sent.                                                                                                                                                                                              |
| `TRANSPORT_INVALID_RESPONSE`       | `unknown`       | `schema`          | none                                  | no                                                           | The backend answered something the client cannot read (for example an invalid prepared operation).                                                                                                                                                                             |
| `WALLET_KIND_UNSUPPORTED`          | `not-submitted` | `invalid-input`   | none                                  | no                                                           | The wallet kind (`user`, `server`) is not the one this function or entry takes.                                                                                                                                                                                                |
| `QUORUM_APPROVALS_INSUFFICIENT`    | `not-submitted` | `not-allowed`     | `-32000` + `backendCode`              | no                                                           | The wallet's key quorum needs more approvals than were given; propose the operation for approval instead.                                                                                                                                                                      |
| `PRIVY_POLICY_DENIED`              | `not-submitted` | `not-allowed`     | `-32000` + `backendCode`              | no                                                           | Privy's policy refused: a synchronous raw sign answered HTTP 400, or a raw-sign intent ended `failed` with `action_result.status_code` 400. A provider rejects with -32000, `data.backendCode` and `category: "not-allowed"`.                                                  |
| `PRIVY_MFA_REQUIRED`               | `not-submitted` | `identity`        | none                                  | no                                                           | Reserved (H3): the wallet needs an MFA verification first.                                                                                                                                                                                                                     |
| `PRIVY_MFA_FAILED`                 | `not-submitted` | `identity`        | none                                  | no                                                           | Reserved (H3): the MFA verification failed.                                                                                                                                                                                                                                    |
| `PRIVY_RATE_LIMITED`               | `not-submitted` | `rate-limited`    | none                                  | yes, after `retryAfterMs`                                    | Reserved (H3): Privy rate-limited the request.                                                                                                                                                                                                                                 |
| `NO_CANTON_WALLET`                 | `not-submitted` | `identity`        | none                                  | no                                                           | Reserved (H4 browser facade): the Privy user has no `canton` embedded wallet.                                                                                                                                                                                                  |
| `SIGNER_NOT_GRANTED`               | `not-submitted` | `not-allowed`     | none                                  | no                                                           | Reserved (H3): the app's signer was not granted on the user's wallet.                                                                                                                                                                                                          |
| `WEBHOOK_INVALID`                  | `not-submitted` | `integrity`       | none                                  | no                                                           | Reserved (H3): a Privy webhook's signature or body is invalid.                                                                                                                                                                                                                 |
| `DISCLOSED_CONTRACT_REFUSED`       | `not-submitted` | `not-allowed`     | none                                  | no                                                           | The command policy refused a disclosed contract. On the wire: -32000 with `data.backendCode: "DISCLOSED_CONTRACT_REFUSED"` and `category: "not-allowed"`, which the client reads as `POLICY_DENIED`.                                                                           |
| `HASH_MISMATCH`                    | `not-submitted` | `integrity`       | `-32603` + `category: "integrity"`    | no                                                           | A prepared transaction's or topology's hash or content is not what was requested (a substituted payload, another party, another command, a preparation time outside the clock-skew window).                                                                                    |
| `LEDGER_OUTCOME_UNKNOWN`           | `unknown`       | `unknown`         | `-32002`                              | no: never resubmit automatically; look the outcome up        | The ledger may have executed the operation (a lost answer, a replayed or expired token, a duplicate).                                                                                                                                                                          |
| `SUBMISSION_MISMATCH`              | `not-submitted` | `integrity`       | none                                  | no                                                           | Reserved (H3): an organization action's submission is not that action.                                                                                                                                                                                                         |
| `UNSUPPORTED_TRANSACTION`          | `not-submitted` | `invalid-input`   | none                                  | no                                                           | Reserved (H2): a prepared transaction the SDK cannot read as commands; signers refuse it.                                                                                                                                                                                      |
| `POLICY_DENIED`                    | `not-submitted` | `not-allowed`     | `4100` + `category: "not-allowed"`    | no                                                           | A backend policy (writes, account, command, party, organization actor) refused the call. Read from -32000 or 4100 with `category: "not-allowed"`.                                                                                                                              |
| `LEDGER_REJECTED`                  | `rejected`      | `ledger-rejected` | `-32003`                              | no                                                           | The ledger refused the operation; nothing executed. `cantonErrorId` names Canton's error when known.                                                                                                                                                                           |
| `RATE_LIMITED`                     | `not-submitted` | `rate-limited`    | `-32005` + `category: "rate-limited"` | yes, after `retryAfterMs`                                    | The backend refused the call for now (429).                                                                                                                                                                                                                                    |
| `BACKEND_REFUSED`                  | `unknown`       | `unknown`         | `-32603`                              | no                                                           | Any other backend refusal; `rpcCode` and `category` say which. The outcome is `unknown` unless `data.submitted` is false.                                                                                                                                                      |

<!-- /generated:sdk-codes -->

## Wire codes

What a backend answers on the wire, the HTTP status it uses, and how a client reads the code when `data` adds nothing.
`data.category` replaces the category, `data.submitted: false` makes a `-32603` not submitted, and `data.backendCode`
names a finer SDK code (`MANAGED_POLICY_DENIED`, `PRIVY_POLICY_DENIED`, `QUORUM_APPROVALS_INSUFFICIENT`). See
[wire-spec.md](wire-spec.md#responses-and-errors).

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

## Privy failures

Checked live on DevNet on 30 November 2026:

- `PRIVY_POLICY_DENIED`: Privy's policy refused. A synchronous raw sign answered HTTP 400, or an intent ended `failed`
  with `action_result.status_code` 400. A provider rejects with `-32000`, `data.backendCode: "PRIVY_POLICY_DENIED"`
  and `category: "not-allowed"`. Not retryable.
- A Privy HTTP 415 and a Privy HTTP 400 on intent creation are `INVALID_SIGNING_REQUEST` (category `schema` for the
  415, outcome `not-submitted`), never transient.
- Any other Privy failure is `PRIVY_UNAVAILABLE` (outcome `unknown`), retryable for a connection failure, 408, 429 and
  5xx. `safeContext.privyStatus` holds Privy's HTTP status.
