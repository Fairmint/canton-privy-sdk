/**
 * What `docs/errors.md` says about each `CantonPrivyError` code that the code itself cannot: its meaning, the wire code
 * a backend answers it with (`rpc`, checked by `docs-vectors.mjs` through the SDK's own mapping when `rpc.code` is set)
 * and when it is retryable. Outcome and category come from the built package. `docs:vectors:check` fails when a code
 * is missing here or listed here but not in `CANTON_PRIVY_ERROR_CODES`.
 */
export const ERROR_MEANINGS = {
  INVALID_SIGNING_REQUEST: {
    rpc: { code: -32602 },
    retryable: "no",
    meaning:
      "A request, an option, a prepared operation or a binding token is malformed or out of range. Also a Privy HTTP 415 (category `schema`: a request shape Privy does not accept) and a Privy HTTP 400 on intent creation (for example an expiry beyond 72 hours). Never transient.",
  },
  SIGNING_REQUEST_EXPIRED: {
    retryable: "no: prepare a new operation",
    meaning:
      "The prepared operation expired before it was signed. A backend answers an expired binding token at `execute` with -32002, not with this code: the operation may have executed earlier.",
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
      "The caller cancelled (its signal aborted) or the provider disconnected.",
  },
  SIGNING_TIMEOUT: {
    retryable: "yes",
    meaning:
      "Privy did not sign within the signing timeout (120 seconds by default).",
  },
  PRIVY_SIGNING_FAILED: {
    retryable: "per throw site (`retryable` says)",
    meaning:
      "Privy did not sign: a raw-sign request failed, or a raw-sign intent ended `failed` or `dismissed` for another reason than Privy's policy.",
  },
  PRIVY_SIGNATURE_INVALID: {
    retryable: "no",
    meaning:
      "The signature does not verify against the party's key and the prepared payload. A backend answers it with -32602.",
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
    retryable: "per throw site (`retryable` says)",
    meaning:
      "The authorization key a server or organization wallet signs with is missing or cannot be read. Nothing reaches Privy.",
  },
  WALLET_OWNERSHIP_MISMATCH: {
    retryable: "no",
    meaning:
      "The Privy wallet is owned by someone other than the expected owner or key quorum.",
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
    retryable: "yes for a connection failure, 408, 429 and 5xx; no otherwise",
    meaning:
      "A Privy request failed. Privy may have acted, so the outcome is `unknown`. `safeContext.privyStatus` holds the HTTP status.",
  },
  PRIVY_INVALID_RESPONSE: {
    retryable: "per throw site (`retryable` says)",
    meaning:
      "Privy answered something the SDK cannot read. Privy may have acted, so the outcome is `unknown`.",
  },
  TRANSPORT_FAILED: {
    retryable: "no for a write (outcome unknown); yes for a read",
    meaning:
      "The browser could not reach the backend, or the call timed out after it was sent.",
  },
  TRANSPORT_INVALID_RESPONSE: {
    retryable: "no",
    meaning:
      "The backend answered something the client cannot read (for example an invalid prepared operation).",
  },
  WALLET_KIND_UNSUPPORTED: {
    retryable: "no",
    meaning:
      "The wallet kind (`user`, `server`) is not the one this function or entry takes.",
  },
  QUORUM_APPROVALS_INSUFFICIENT: {
    rpc: {
      code: -32000,
      data: { backendCode: "QUORUM_APPROVALS_INSUFFICIENT" },
    },
    retryable: "no",
    meaning:
      "The wallet's key quorum needs more approvals than were given; propose the operation for approval instead.",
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
    meaning: "Reserved (H3): the wallet needs an MFA verification first.",
  },
  PRIVY_MFA_FAILED: {
    retryable: "no",
    meaning: "Reserved (H3): the MFA verification failed.",
  },
  PRIVY_RATE_LIMITED: {
    retryable: "yes, after `retryAfterMs`",
    meaning: "Reserved (H3): Privy rate-limited the request.",
  },
  NO_CANTON_WALLET: {
    retryable: "no",
    meaning:
      "The Privy user has no `canton` embedded wallet (or none at the requested address) that can sign here (`userWallet`, the session's wallet step, after a bounded wait while Privy's list still shows another login's wallet). Create one with Privy's `useCreateWallet`.",
  },
  SIGNER_NOT_GRANTED: {
    retryable: "no",
    meaning:
      "Reserved (H3): the app's signer was not granted on the user's wallet.",
  },
  WEBHOOK_INVALID: {
    retryable: "no",
    meaning: "Reserved (H3): a Privy webhook's signature or body is invalid.",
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
      "The ledger may have executed the operation (a lost answer, a replayed or expired token, a duplicate).",
  },
  SUBMISSION_MISMATCH: {
    retryable: "no",
    meaning:
      "Reserved (H3): an organization action's submission is not that action.",
  },
  UNSUPPORTED_TRANSACTION: {
    retryable: "no",
    meaning:
      "Reserved (H2): a prepared transaction the SDK cannot read as commands; signers refuse it.",
  },
  POLICY_DENIED: {
    rpc: { code: 4100, data: { category: "not-allowed" } },
    retryable: "no",
    meaning:
      'A backend policy (writes, account, command, party, organization actor) refused the call. Read from -32000 or 4100 with `category: "not-allowed"`.',
  },
  LEDGER_REJECTED: {
    rpc: { code: -32003 },
    retryable: "no",
    meaning:
      "The ledger refused the operation; nothing executed. `cantonErrorId` names Canton's error when known.",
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
    retryable: "no",
    meaning:
      "Any other backend refusal; `rpcCode` and `category` say which. The outcome is `unknown` unless `data.submitted` is false.",
  },
};
