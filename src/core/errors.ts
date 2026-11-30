/** The SDK's own error: `CantonPrivyError`, its codes and phases. */

export type CantonPrivyErrorPhase =
  | "input"
  | "identity"
  | "browser-sign"
  | "state"
  | "authorization-key"
  | "wallet"
  | "policy"
  | "raw-sign"
  | "verify"
  | "transport";

export type CantonPrivyErrorCode =
  | "INVALID_SIGNING_REQUEST"
  | "SIGNING_REQUEST_EXPIRED"
  | "SIGNER_PARTY_MISMATCH"
  | "PRIVY_IDENTITY_REQUIRED"
  | "PRIVY_LINKED_WALLET_REQUIRED"
  | "USER_REJECTED"
  | "SIGNING_ABORTED"
  | "SIGNING_TIMEOUT"
  | "PRIVY_SIGNING_FAILED"
  | "PRIVY_SIGNATURE_INVALID"
  | "MANAGED_POLICY_DENIED"
  | "MANAGED_POLICY_INVALID"
  | "MANAGED_WALLET_REQUIRES_RECOVERY"
  | "AUTHORIZATION_KEY_UNAVAILABLE"
  | "WALLET_OWNERSHIP_MISMATCH"
  | "WALLET_POLICY_MISMATCH"
  | "WALLET_PUBLIC_KEY_MISMATCH"
  | "STATE_CONFLICT"
  | "PRIVY_UNAVAILABLE"
  | "PRIVY_INVALID_RESPONSE"
  | "TRANSPORT_FAILED"
  | "TRANSPORT_INVALID_RESPONSE"
  | "WALLET_KIND_UNSUPPORTED"
  | "QUORUM_APPROVALS_INSUFFICIENT";

export type CantonPrivySafeContext = Readonly<
  Record<string, string | number | boolean>
>;

export class CantonPrivyError extends Error {
  readonly code: CantonPrivyErrorCode;
  readonly phase: CantonPrivyErrorPhase;
  readonly retryable: boolean;
  readonly safeContext: CantonPrivySafeContext;
  declare readonly cause?: unknown;

  constructor(
    code: CantonPrivyErrorCode,
    phase: CantonPrivyErrorPhase,
    message: string,
    options: {
      readonly retryable?: boolean;
      readonly safeContext?: CantonPrivySafeContext;
      readonly cause?: unknown;
    } = {},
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
    if (options.cause !== undefined) {
      Object.defineProperty(this, "cause", {
        configurable: true,
        enumerable: false,
        value: options.cause,
      });
    }
  }
}

export function isCantonPrivyError(value: unknown): value is CantonPrivyError {
  return value instanceof CantonPrivyError;
}

export function toSafeCantonPrivyError(error: unknown): {
  readonly code: CantonPrivyErrorCode;
  readonly phase: CantonPrivyErrorPhase;
  readonly retryable: boolean;
  readonly message: string;
  readonly safeContext: CantonPrivySafeContext;
} {
  if (isCantonPrivyError(error)) {
    return {
      code: error.code,
      phase: error.phase,
      retryable: error.retryable,
      message: error.message,
      safeContext: error.safeContext,
    };
  }
  return {
    code: "PRIVY_UNAVAILABLE",
    phase: "transport",
    retryable: true,
    message: "The Privy-backed Canton operation failed.",
    safeContext: {},
  };
}
