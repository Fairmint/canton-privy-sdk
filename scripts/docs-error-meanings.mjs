/**
 * What `docs/errors.md` says about each `CantonPrivyError` code that the code itself cannot: its meaning, the wire code
 * a backend answers it with (`rpc`, checked by `docs-vectors.mjs` through the SDK's own mapping when `rpc.code` is set)
 * and when it is retryable. Outcome and category come from the built package; a code whose throw sites set them per
 * call gives the table's text in `outcome` and `category`. `docs:vectors:check` fails when a code
 * is missing here or listed here but not in `CANTON_PRIVY_ERROR_CODES`.
 */
export const ERROR_MEANINGS = {
  INVALID_SIGNING_REQUEST: {
    rpc: { code: -32602 },
    retryable: "no",
    meaning:
      "A request, an option, a prepared operation or a binding token is malformed or out of range. Also a Privy HTTP 415 (category `schema`: a request shape Privy does not accept) and a Privy HTTP 400 on intent creation (for example an expiry beyond 72 hours), and a command nobody describes whose JSON is too large to show in the approval (over 16,384 characters). Never transient.",
  },
  SIGNING_REQUEST_EXPIRED: {
    rpc: {
      code: -32000,
      data: { backendCode: "SIGNING_REQUEST_EXPIRED" },
    },
    retryable: "no: prepare a new operation",
    meaning:
      "The prepared operation expired before the user approved it or before it was signed. A provider rejects with -32000 and `data.backendCode`. A backend answers an expired binding token at `execute` with -32002, not with this code: the operation may have executed earlier.",
  },
  SIGNER_PARTY_MISMATCH: {
    retryable: "no",
    meaning:
      "The party, the key and the fingerprint do not name one key, or the prepared operation belongs to another party or key. A backend answers it with 4100.",
  },
  PRIVY_IDENTITY_REQUIRED: {
    retryable: "no",
    meaning:
      "A verified Privy identity (identity token) is required and was not given, or the session's `connect()` found the user logged out and its login did not report a session within its bound.",
  },
  PRIVY_LINKED_WALLET_REQUIRED: {
    retryable: "no",
    meaning:
      "The key is not a Privy `canton` wallet linked to the caller's verified identity (the wrong linked key). A backend answers it with 4100.",
  },
  USER_REJECTED: {
    rpc: { code: 4001 },
    retryable: "no",
    meaning:
      "The user declined: the app's confirm dialog answered false, or the user cancelled Privy's MFA step. A normal outcome, not a failure.",
  },
  SIGNING_ABORTED: {
    rpc: { code: 4900 },
    retryable: "no",
    meaning:
      "The caller cancelled (its signal aborted) or the provider disconnected. From the session's `connect()`, `outcome` is `unknown` once a party creation was sent: connect again, which finds the party.",
  },
  SIGNING_TIMEOUT: {
    rpc: {
      code: -32000,
      data: { backendCode: "SIGNING_TIMEOUT" },
    },
    retryable: "yes",
    meaning:
      "Privy did not sign within the signing timeout (120 seconds by default). A provider rejects a transaction with -32000 and a message with -32603, both with `data.backendCode`.",
  },
  PRIVY_SIGNING_FAILED: {
    rpc: {
      code: -32000,
      data: { backendCode: "PRIVY_SIGNING_FAILED" },
    },
    retryable: "per throw site (`retryable` says)",
    meaning:
      "Privy did not sign: a raw-sign request failed, or a raw-sign intent ended `failed` or `dismissed` for another reason than Privy's policy. Also the app's `confirm` failing (it threw, or resolved something other than a boolean). `cause` holds what threw. A provider rejects a transaction with -32000 and a message with -32603, both with `data.backendCode`.",
  },
  PRIVY_SIGNATURE_INVALID: {
    rpc: {
      code: -32000,
      data: { backendCode: "PRIVY_SIGNATURE_INVALID" },
    },
    retryable: "no",
    meaning:
      "The signature does not verify against the party's key and the prepared payload. A provider rejects a transaction with -32000 and a message with -32603, both with `data.backendCode`; a backend answers a submitted signature that does not verify with -32602.",
  },
  MANAGED_POLICY_DENIED: {
    rpc: {
      code: -32000,
      data: { backendCode: "MANAGED_POLICY_DENIED", category: "not-allowed" },
    },
    retryable: "no",
    meaning:
      "The app's own policy for a server wallet refused to sign. Never the user.",
  },
  MANAGED_POLICY_INVALID: {
    retryable: "no",
    meaning:
      "A server wallet's policy is malformed or answered something other than a decision.",
  },
  MANAGED_WALLET_REQUIRES_RECOVERY: {
    retryable: "no",
    meaning:
      "The server wallet is missing or not in the state its record says; recover it before signing.",
  },
  AUTHORIZATION_KEY_UNAVAILABLE: {
    rpc: {
      code: -32000,
      data: {
        backendCode: "AUTHORIZATION_KEY_UNAVAILABLE",
        retryable: true,
      },
    },
    retryable: "per throw site (`retryable` says)",
    meaning:
      "The authorization key a server, organization or delegated wallet signs with is missing, cannot be read, or (a KMS key) does not sign for its `publicKeyDer`. Retryable when a KMS `sign()` threw. Nothing reaches Privy.",
  },
  WALLET_OWNERSHIP_MISMATCH: {
    retryable: "no",
    meaning:
      "The Privy wallet's owner, signers or additional signers are not the declared ones, or its key was exported. Also an organization whose approved signers, owner or additional-signers change the app has not adopted yet.",
  },
  WALLET_POLICY_MISMATCH: {
    retryable: "no",
    meaning: "The Privy wallet's policies are not the ones its spec names.",
  },
  WALLET_PUBLIC_KEY_MISMATCH: {
    retryable: "no",
    meaning: "The Privy wallet's key is not the key its record names.",
  },
  STATE_CONFLICT: {
    retryable: "per throw site (`retryable` says)",
    meaning:
      "The state changed under the operation: already claimed, closed or superseded, or a party list that came back incomplete.",
  },
  PRIVY_UNAVAILABLE: {
    rpc: {
      code: -32000,
      data: { backendCode: "PRIVY_UNAVAILABLE", retryable: true },
    },
    outcome:
      "`unknown` for a request to Privy; `not-submitted` when Privy's SDK was not ready",
    retryable:
      "yes for a connection failure, 408, 429, 5xx and a Privy SDK not ready; no otherwise",
    meaning:
      "A Privy request failed. Privy may have acted, so the outcome is `unknown`. `safeContext.privyStatus` holds the HTTP status. Also a browser `connect()` whose Privy SDK was not ready within 30 seconds (outcome `not-submitted`, category `timeout`): check `PrivyProvider`, its app id and the origins the Privy app allows.",
  },
  PRIVY_INVALID_RESPONSE: {
    rpc: {
      code: -32000,
      data: { backendCode: "PRIVY_INVALID_RESPONSE", retryable: true },
    },
    retryable: "per throw site (`retryable` says)",
    meaning:
      "Privy answered something the SDK cannot read. Privy may have acted, so the outcome is `unknown`.",
  },
  TRANSPORT_FAILED: {
    outcome:
      "per call: `not-submitted` for a prepare, a read or a call never sent; `unknown` for any other call that was sent",
    category: "`timeout` or `unavailable`",
    retryable: "yes when not submitted; no when the outcome is unknown",
    meaning:
      "The browser transport's own failure: the backend could not be reached, its answer was lost, or the call ran out of `timeoutMs` (`safeContext.transport` `network`, category `unavailable`, or `timeout`, category `timeout`). `rpcCode` is -32603, or -32000 when a provider reports a prepare, or an `execute` never sent (its `getHeaders` threw), that failed this way. Not submitted, so retryable: a provider's or onboarding's prepare, a `ledgerApi` read, the config `GET`, `listParties`, `findParty`, and any call never sent. A provider reports a timed-out `execute` as -32002 (`LEDGER_OUTCOME_UNKNOWN`), and onboarding a timed-out `allocateParty` likewise. A backend's own `data.transport` is dropped when its reply is read, so it never reads as this code.",
  },
  TRANSPORT_INVALID_RESPONSE: {
    retryable: "no",
    meaning:
      "The backend answered something the client cannot read (for example an invalid prepared operation).",
  },
  WALLET_KIND_UNSUPPORTED: {
    retryable: "no",
    meaning:
      "The wallet kind (`user`, `server`, `delegated`) is not the one this function or entry takes.",
  },
  PRIVY_POLICY_DENIED: {
    rpc: {
      code: -32000,
      data: { backendCode: "PRIVY_POLICY_DENIED", category: "not-allowed" },
    },
    retryable: "no",
    meaning:
      'Privy\'s policy refused: a synchronous raw sign answered HTTP 400, or a raw-sign intent ended `failed` with `action_result.status_code` 400. A provider rejects with -32000, `data.backendCode` and `category: "not-allowed"`.',
  },
  PRIVY_MFA_REQUIRED: {
    retryable: "no",
    meaning:
      "Privy needs an MFA verification before it signs (Privy's `mfa_required` or `missing_mfa_enrollment`): a user's `signRawHash`, or a raw sign on a delegated wallet. Nothing was signed, so the outcome is `not-submitted`. A provider rejects with -32000 and `data.backendCode`.",
  },
  PRIVY_MFA_FAILED: {
    retryable: "no",
    meaning:
      "The MFA verification failed or timed out (Privy's `missing_or_invalid_mfa` or `expired_or_invalid_mfa_token`); nothing was signed. `retryable` says whether a new verification may succeed.",
  },
  PRIVY_RATE_LIMITED: {
    retryable: "yes, after `retryAfterMs`",
    meaning:
      "Privy rate-limited the request (HTTP 429 or `too_many_requests`). `retryAfterMs` holds Privy's wait when it sent one.",
  },
  NO_CANTON_WALLET: {
    retryable: "no",
    meaning:
      "The Privy user has no `canton` embedded wallet (or none at the requested address) that can sign here (`userWallet`, the session's wallet step, after a bounded wait while Privy's list still shows another login's wallet). Create one with Privy's `useCreateWallet`.",
  },
  SIGNER_NOT_GRANTED: {
    retryable: "no",
    meaning:
      "A delegated wallet does not have the app's key quorum as a signer: the user grants it in the browser (`grantCantonPrivyServerSigner`) before the server signs for them.",
  },
  WEBHOOK_INVALID: {
    retryable: "no",
    meaning:
      "A Privy webhook's svix headers, signature, timestamp or body is invalid (`verifyPrivyWebhook`). The error carries no payload, header or secret.",
  },
  DISCLOSED_CONTRACT_REFUSED: {
    retryable: "no",
    meaning:
      'The command policy refused a disclosed contract. On the wire: -32000 with `data.backendCode: "DISCLOSED_CONTRACT_REFUSED"` and `category: "not-allowed"`, which the client reads as `POLICY_DENIED`.',
  },
  HASH_MISMATCH: {
    rpc: { code: -32603, data: { category: "integrity", submitted: false } },
    retryable: "no",
    meaning:
      "A prepared transaction's or topology's hash or content is not what was requested (a substituted payload, another party, another command, a preparation time outside the clock-skew window).",
  },
  LEDGER_OUTCOME_UNKNOWN: {
    rpc: { code: -32002 },
    retryable: "no: never resubmit automatically; look the outcome up",
    meaning:
      "The ledger may have executed the operation (a lost answer, a replayed or expired token, a duplicate). With `safeContext.partyPending` `true`, a new party is signed and waits for its other hosts: connect again with the same `partyHint` once they have accepted it.",
  },
  SUBMISSION_MISMATCH: {
    retryable: "no",
    meaning:
      "An organization proposal's submission is not the action it names (`org.propose({ kind: \"transaction\", action, submission })`): the command is not exactly that action for the organization's party.",
  },
  UNSUPPORTED_TRANSACTION: {
    retryable: "no",
    meaning:
      "A prepared transaction the SDK cannot read as commands: the standalone signers (`createPrivyCantonSigner`, `createCantonPrivyBrowserSigner`) refuse to sign it.",
  },
  POLICY_DENIED: {
    rpc: { code: 4100, data: { category: "not-allowed" } },
    retryable: "no",
    meaning:
      'A backend policy (writes, account, command, party, organization actor, or the server\'s `externalCalls` option, as `data.backendCode: "EXTERNAL_CALL_REFUSED"`) refused the call. Read from -32000 or 4100 with `category: "not-allowed"`.',
  },
  LEDGER_REJECTED: {
    rpc: { code: -32003 },
    retryable: "no",
    meaning:
      "The ledger refused this submission; it did not execute. `cantonErrorId` names Canton's error when known. A contract another transaction took first (`LOCAL_VERDICT_LOCKED_CONTRACTS`, `LOCAL_VERDICT_INACTIVE_CONTRACTS`) and a time bound that passed are here too: prepare again, unless the outcome of an earlier send of the same payment is unknown. It may have executed and spent the contracts: look it up first.",
  },
  RATE_LIMITED: {
    rpc: {
      code: -32005,
      data: { category: "rate-limited", retryAfterMs: 60000 },
    },
    retryable: "yes, after `retryAfterMs`",
    meaning: "The backend refused the call for now (429).",
  },
  BACKEND_REFUSED: {
    rpc: { code: -32603 },
    retryable:
      "yes when `category` is `rate-limited`, `timeout` or `unavailable`; no otherwise",
    meaning:
      "Any other backend refusal; `rpcCode` and `category` say which (`unavailable`: the backend could not ask Privy, or got no ledger access token). The outcome is `unknown` unless `data.submitted` is false. Also a config `GET` the server refused: `safeContext.status` holds the HTTP status, and nothing was submitted.",
  },
  APPROVAL_ATTRIBUTION_MISMATCH: {
    retryable: "no: propose the action again",
    meaning:
      "Privy counted an organization member's signature approval as another member's (or more members') than the one it named. The proposal is refused: a pending intent is rejected at Privy, and a transaction or party operation never executes or allocates. The outcome is `not-submitted`, or `unknown` when an intent Privy already executed was a signers change.",
  },
};
