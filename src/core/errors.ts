/**
 * The SDK's own error: `CantonPrivyError`, its codes, phases, categories and outcomes.
 *
 * Every SDK function but a provider's `request` throws only `CantonPrivyError`; `provider.request` rejects with
 * `CantonProviderError` (CIP-0103's numeric codes). Both carry the same typed `outcome` and `category`.
 *
 * The code, phase and category lists are append-only: a new value goes at the end, one line each.
 */

/** Where an SDK operation failed. */
export const CANTON_PRIVY_ERROR_PHASES = [
  "input",
  "identity",
  "browser-sign",
  "state",
  "authorization-key",
  "wallet",
  "policy",
  "raw-sign",
  "verify",
  "transport",
  "backend",
] as const;

/** Where an SDK operation failed: one of `CANTON_PRIVY_ERROR_PHASES`. */
export type CantonPrivyErrorPhase = (typeof CANTON_PRIVY_ERROR_PHASES)[number];

/**
 * Every `CantonPrivyError` code. Some are reserved for features that land later; a reserved code is never renamed.
 *
 * - `MANAGED_POLICY_DENIED`: the app's policy for a server wallet refused to sign (never the user).
 * - `HASH_MISMATCH`: a prepared transaction's or topology's hash or content is not what was requested (category
 *   `integrity`).
 * - `LEDGER_OUTCOME_UNKNOWN`: the ledger may have executed the operation: never resubmit automatically.
 * - `LEDGER_REJECTED`: the ledger refused this submission; it did not execute.
 * - `POLICY_DENIED`: a backend policy (writes, account, command, party, organization actor) refused the call.
 * - `RATE_LIMITED`: the backend refused the call for now; retry after `retryAfterMs` when given.
 * - `BACKEND_REFUSED`: any other backend refusal; `rpcCode` and `category` say which.
 * - `SUBMISSION_MISMATCH`: an organization action's submission is not that action.
 * - `UNSUPPORTED_TRANSACTION`: a prepared transaction the SDK cannot read as commands; signers refuse it.
 * - `APPROVAL_ATTRIBUTION_MISMATCH`: Privy counted a signature approval as another member's (or more members') than the
 *   one it named, so the SDK refused the proposal: a pending intent is rejected, and a transaction or party operation
 *   (held in the backend's replay store before the signature was relayed) never executes or allocates.
 */
export const CANTON_PRIVY_ERROR_CODES = [
  "INVALID_SIGNING_REQUEST",
  "SIGNING_REQUEST_EXPIRED",
  "SIGNER_PARTY_MISMATCH",
  "PRIVY_IDENTITY_REQUIRED",
  "PRIVY_LINKED_WALLET_REQUIRED",
  "USER_REJECTED",
  "SIGNING_ABORTED",
  "SIGNING_TIMEOUT",
  "PRIVY_SIGNING_FAILED",
  "PRIVY_SIGNATURE_INVALID",
  "MANAGED_POLICY_DENIED",
  "MANAGED_POLICY_INVALID",
  "MANAGED_WALLET_REQUIRES_RECOVERY",
  "AUTHORIZATION_KEY_UNAVAILABLE",
  "WALLET_OWNERSHIP_MISMATCH",
  "WALLET_POLICY_MISMATCH",
  "WALLET_PUBLIC_KEY_MISMATCH",
  "STATE_CONFLICT",
  "PRIVY_UNAVAILABLE",
  "PRIVY_INVALID_RESPONSE",
  "TRANSPORT_FAILED",
  "TRANSPORT_INVALID_RESPONSE",
  "WALLET_KIND_UNSUPPORTED",
  "PRIVY_POLICY_DENIED",
  "PRIVY_MFA_REQUIRED",
  "PRIVY_MFA_FAILED",
  "PRIVY_RATE_LIMITED",
  "NO_CANTON_WALLET",
  "SIGNER_NOT_GRANTED",
  "WEBHOOK_INVALID",
  "DISCLOSED_CONTRACT_REFUSED",
  "HASH_MISMATCH",
  "LEDGER_OUTCOME_UNKNOWN",
  "SUBMISSION_MISMATCH",
  "UNSUPPORTED_TRANSACTION",
  "POLICY_DENIED",
  "LEDGER_REJECTED",
  "RATE_LIMITED",
  "BACKEND_REFUSED",
  "APPROVAL_ATTRIBUTION_MISMATCH",
] as const;

/** One of `CANTON_PRIVY_ERROR_CODES`: branch on it, never on the message. */
export type CantonPrivyErrorCode = (typeof CANTON_PRIVY_ERROR_CODES)[number];

/**
 * Why an operation failed, as a bounded value an app can branch on. The backend sends the same values in
 * `error.data.category` (a wire value, so the list only grows):
 *
 * - `invalid-input`: a request, an option or an answer is malformed or out of range.
 * - `not-allowed`: a policy refused (the app's, Privy's or the command policy).
 * - `user-rejected`: the person declined.
 * - `aborted`: the caller cancelled (its signal aborted, or the provider disconnected).
 * - `identity`: the caller, wallet, key or party is not the one expected, or is missing.
 * - `integrity`: a hash, signature or content check failed (for example a prepared transaction that is not the
 *   requested command's).
 * - `expired`: the operation's time ran out.
 * - `conflict`: the state changed under the operation (closed, superseded, already used).
 * - `invalid-command`: the ledger found the command malformed (Canton `INVALID_ARGUMENT`).
 * - `ledger-rejected`: the ledger refused it (a contract not found, a Daml error, an unvetted package, permissions).
 * - `duplicate`: the ledger already has this command (`DUPLICATE_COMMAND`): it was submitted before.
 * - `rate-limited`, `timeout`, `unavailable`: a service throttled, did not answer in time, or was unreachable.
 * - `schema`: a client refused the request or the answer it got: usually a version mismatch.
 * - `unknown`: anything else.
 */
export const CANTON_PRIVY_ERROR_CATEGORIES = [
  "invalid-input",
  "not-allowed",
  "user-rejected",
  "aborted",
  "identity",
  "integrity",
  "expired",
  "conflict",
  "invalid-command",
  "ledger-rejected",
  "duplicate",
  "rate-limited",
  "timeout",
  "unavailable",
  "schema",
  "unknown",
] as const;

/** What kind of failure it was, across codes: one of `CANTON_PRIVY_ERROR_CATEGORIES`. */
export type CantonPrivyErrorCategory =
  (typeof CANTON_PRIVY_ERROR_CATEGORIES)[number];

/**
 * What happened to the operation:
 *
 * - `not-submitted`: this call submitted nothing. It is safe to prepare again, unless the outcome of an earlier send of
 *   the same payment is unknown: look that one up first.
 * - `unknown`: the ledger may have executed it; never resubmit automatically (look the outcome up instead).
 * - `rejected`: the ledger refused this submission; it did not execute. The same exception applies: an earlier send that
 *   did execute may be the cause, having spent the contracts.
 */
export const CANTON_PRIVY_ERROR_OUTCOMES = [
  "not-submitted",
  "unknown",
  "rejected",
] as const;

/** What the failure means for the ledger: one of `CANTON_PRIVY_ERROR_OUTCOMES`. */
export type CantonPrivyErrorOutcome =
  (typeof CANTON_PRIVY_ERROR_OUTCOMES)[number];

const CATEGORY_SET: ReadonlySet<string> = new Set(
  CANTON_PRIVY_ERROR_CATEGORIES,
);

/** Whether `value` is one of {@link CANTON_PRIVY_ERROR_CATEGORIES}. */
export function isCantonPrivyErrorCategory(
  value: unknown,
): value is CantonPrivyErrorCategory {
  return typeof value === "string" && CATEGORY_SET.has(value);
}

/** Each code's category, unless the error names its own. */
const DEFAULT_CATEGORY: Readonly<
  Record<CantonPrivyErrorCode, CantonPrivyErrorCategory>
> = {
  INVALID_SIGNING_REQUEST: "invalid-input",
  SIGNING_REQUEST_EXPIRED: "expired",
  SIGNER_PARTY_MISMATCH: "identity",
  PRIVY_IDENTITY_REQUIRED: "identity",
  PRIVY_LINKED_WALLET_REQUIRED: "identity",
  USER_REJECTED: "user-rejected",
  SIGNING_ABORTED: "aborted",
  SIGNING_TIMEOUT: "timeout",
  PRIVY_SIGNING_FAILED: "unavailable",
  PRIVY_SIGNATURE_INVALID: "integrity",
  MANAGED_POLICY_DENIED: "not-allowed",
  MANAGED_POLICY_INVALID: "invalid-input",
  MANAGED_WALLET_REQUIRES_RECOVERY: "identity",
  AUTHORIZATION_KEY_UNAVAILABLE: "unavailable",
  WALLET_OWNERSHIP_MISMATCH: "identity",
  WALLET_POLICY_MISMATCH: "identity",
  WALLET_PUBLIC_KEY_MISMATCH: "identity",
  STATE_CONFLICT: "conflict",
  PRIVY_UNAVAILABLE: "unavailable",
  PRIVY_INVALID_RESPONSE: "schema",
  TRANSPORT_FAILED: "unavailable",
  TRANSPORT_INVALID_RESPONSE: "schema",
  WALLET_KIND_UNSUPPORTED: "invalid-input",
  PRIVY_POLICY_DENIED: "not-allowed",
  PRIVY_MFA_REQUIRED: "identity",
  PRIVY_MFA_FAILED: "identity",
  PRIVY_RATE_LIMITED: "rate-limited",
  NO_CANTON_WALLET: "identity",
  SIGNER_NOT_GRANTED: "not-allowed",
  WEBHOOK_INVALID: "integrity",
  DISCLOSED_CONTRACT_REFUSED: "not-allowed",
  HASH_MISMATCH: "integrity",
  LEDGER_OUTCOME_UNKNOWN: "unknown",
  SUBMISSION_MISMATCH: "integrity",
  UNSUPPORTED_TRANSACTION: "invalid-input",
  POLICY_DENIED: "not-allowed",
  LEDGER_REJECTED: "ledger-rejected",
  RATE_LIMITED: "rate-limited",
  BACKEND_REFUSED: "unknown",
  APPROVAL_ATTRIBUTION_MISMATCH: "not-allowed",
};

/**
 * The codes whose answer was lost or unreadable: the service may have acted (Privy signed an intent, a participant
 * executed), so their outcome is `unknown` unless the throw site proves nothing was signed or submitted.
 */
const OUTCOME_UNKNOWN_CODES: ReadonlySet<CantonPrivyErrorCode> =
  new Set<CantonPrivyErrorCode>([
    "LEDGER_OUTCOME_UNKNOWN",
    "PRIVY_UNAVAILABLE",
    "PRIVY_INVALID_RESPONSE",
    "TRANSPORT_FAILED",
    "TRANSPORT_INVALID_RESPONSE",
    "BACKEND_REFUSED",
  ]);

/**
 * Each code's outcome, unless the error names its own: `rejected` for `LEDGER_REJECTED`, `unknown` for a code whose
 * answer was lost or unreadable ({@link OUTCOME_UNKNOWN_CODES}), else `not-submitted`.
 */
function defaultOutcome(code: CantonPrivyErrorCode): CantonPrivyErrorOutcome {
  if (code === "LEDGER_REJECTED") return "rejected";
  return OUTCOME_UNKNOWN_CODES.has(code) ? "unknown" : "not-submitted";
}

/** Extra facts about a failure, safe to log and to show: never a secret, a token, a signature or a key. */
export type CantonPrivySafeContext = Readonly<
  Record<string, string | number | boolean>
>;

/** The options of {@link CantonPrivyError}'s constructor. */
export interface CantonPrivyErrorOptions {
  /** Whether the same call may succeed later. Defaults to false. */
  readonly retryable?: boolean;
  /** Defaults to `{}`. */
  readonly safeContext?: CantonPrivySafeContext;
  /** What threw, for local logs only; not enumerable, and left out of `toSafe()`. */
  readonly cause?: unknown;
  /**
   * Defaults to the code's outcome: `unknown` for `LEDGER_OUTCOME_UNKNOWN`, `PRIVY_UNAVAILABLE`,
   * `PRIVY_INVALID_RESPONSE`, `TRANSPORT_FAILED`, `TRANSPORT_INVALID_RESPONSE` and `BACKEND_REFUSED` (an answer lost or
   * unreadable: the service may have acted), `rejected` for `LEDGER_REJECTED`, `not-submitted` for every other code.
   */
  readonly outcome?: CantonPrivyErrorOutcome;
  /** Defaults to the code's category. */
  readonly category?: CantonPrivyErrorCategory;
  /** The CIP-0103 code of the backend failure this error wraps. */
  readonly rpcCode?: number;
  /** The Canton error ID (for example `CONTRACT_NOT_FOUND`) the ledger answered, when it named one. */
  readonly cantonErrorId?: string;
  /** The app's own reason for a refusal, when its backend sent one (bounded, safe to show). */
  readonly reason?: string;
  /** How long to wait before retrying, in milliseconds, when the refusing service said. */
  readonly retryAfterMs?: number;
}

/**
 * The SDK's error. `message` and `safeContext` never carry a secret, a token, a signature or a key; `cause` (not
 * enumerable) holds what threw, for the app's server logs only.
 */
export class CantonPrivyError extends Error {
  /** What failed. Branch on it, never on `message`. */
  readonly code: CantonPrivyErrorCode;
  /** Where it failed. */
  readonly phase: CantonPrivyErrorPhase;
  /** Whether the same call may succeed later. It does not say that resubmitting is safe: read `outcome` first. */
  readonly retryable: boolean;
  /** Extra facts about the failure, safe to log and to show; `{}` when there are none. */
  readonly safeContext: CantonPrivySafeContext;
  /** Whether anything may have been submitted: on `unknown`, look the outcome up and never resubmit automatically. */
  readonly outcome: CantonPrivyErrorOutcome;
  /** What kind of failure it was, across codes. */
  readonly category: CantonPrivyErrorCategory;
  /** The CIP-0103 code of the backend failure this error wraps, when there is one. */
  declare readonly rpcCode?: number;
  /** The Canton error ID the ledger answered, when it named one. */
  declare readonly cantonErrorId?: string;
  /** The app's own reason for a refusal, when its backend sent one (bounded, safe to show). */
  declare readonly reason?: string;
  /** How long to wait before retrying, in milliseconds, when the refusing service said. */
  declare readonly retryAfterMs?: number;
  /** What threw, when something did. Not enumerable: for local logs only. */
  declare readonly cause?: unknown;

  constructor(
    code: CantonPrivyErrorCode,
    phase: CantonPrivyErrorPhase,
    message: string,
    options: CantonPrivyErrorOptions = {},
  ) {
    super(
      message,
      options.cause === undefined ? undefined : { cause: options.cause },
    );
    this.name = "CantonPrivyError";
    this.code = code;
    this.phase = phase;
    this.retryable = options.retryable ?? false;
    this.safeContext = Object.freeze({ ...(options.safeContext ?? {}) });
    this.outcome = options.outcome ?? defaultOutcome(code);
    this.category = options.category ?? DEFAULT_CATEGORY[code];
    const optional = {
      rpcCode: options.rpcCode,
      cantonErrorId: options.cantonErrorId,
      reason: options.reason,
      retryAfterMs: options.retryAfterMs,
    };
    for (const [key, value] of Object.entries(optional)) {
      if (value === undefined) continue;
      Object.defineProperty(this, key, {
        configurable: true,
        enumerable: true,
        value,
      });
    }
    if (options.cause !== undefined) {
      Object.defineProperty(this, "cause", {
        configurable: true,
        enumerable: false,
        value: options.cause,
      });
    }
  }
}

/** Whether `value` is a {@link CantonPrivyError}. */
export function isCantonPrivyError(value: unknown): value is CantonPrivyError {
  return value instanceof CantonPrivyError;
}

/** What {@link toSafeCantonPrivyError} returns: an error's fields that are safe to log or show. */
export interface CantonPrivySafeError {
  /** As {@link CantonPrivyError.code}. */
  readonly code: CantonPrivyErrorCode;
  /** As {@link CantonPrivyError.phase}. */
  readonly phase: CantonPrivyErrorPhase;
  /** As {@link CantonPrivyError.retryable}. */
  readonly retryable: boolean;
  /** The error's message: it never carries a secret, a token, a signature or a key. */
  readonly message: string;
  /** As {@link CantonPrivyError.safeContext}. */
  readonly safeContext: CantonPrivySafeContext;
  /** As {@link CantonPrivyError.outcome}. */
  readonly outcome: CantonPrivyErrorOutcome;
  /** As {@link CantonPrivyError.category}. */
  readonly category: CantonPrivyErrorCategory;
  /** As {@link CantonPrivyError.rpcCode}. */
  readonly rpcCode?: number;
  /** As {@link CantonPrivyError.cantonErrorId}. */
  readonly cantonErrorId?: string;
  /** As {@link CantonPrivyError.reason}. */
  readonly reason?: string;
  /** As {@link CantonPrivyError.retryAfterMs}. */
  readonly retryAfterMs?: number;
}

/**
 * An error's safe fields. Anything but a {@link CantonPrivyError} becomes a generic `PRIVY_UNAVAILABLE` whose outcome
 * is `unknown`: the SDK cannot say whether an operation it did not report on reached the ledger.
 */
export function toSafeCantonPrivyError(error: unknown): CantonPrivySafeError {
  if (isCantonPrivyError(error)) {
    return {
      code: error.code,
      phase: error.phase,
      retryable: error.retryable,
      message: error.message,
      safeContext: error.safeContext,
      outcome: error.outcome,
      category: error.category,
      ...(error.rpcCode !== undefined ? { rpcCode: error.rpcCode } : {}),
      ...(error.cantonErrorId !== undefined
        ? { cantonErrorId: error.cantonErrorId }
        : {}),
      ...(error.reason !== undefined ? { reason: error.reason } : {}),
      ...(error.retryAfterMs !== undefined
        ? { retryAfterMs: error.retryAfterMs }
        : {}),
    };
  }
  return {
    code: "PRIVY_UNAVAILABLE",
    phase: "transport",
    retryable: true,
    message: "The Privy-backed Canton operation failed.",
    safeContext: {},
    outcome: "unknown",
    category: "unknown",
  };
}
