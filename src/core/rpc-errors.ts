/** CIP-0103 provider errors: the numeric codes, their categories and `CantonPrivyCip103Error`. */

import { readCip103Reason } from "../internal/reason.js";
import { CantonPrivyError } from "./errors.js";

/** CIP-0103 error codes (EIP-1193 and EIP-1474), as `ProviderRpcError.code`. */
export const CANTON_PRIVY_CIP103_ERROR_CODES = {
  userRejected: 4001,
  unauthorized: 4100,
  unsupportedMethod: 4200,
  disconnected: 4900,
  chainDisconnected: 4901,
  parseError: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  internalError: -32603,
  invalidInput: -32000,
  resourceNotFound: -32001,
  resourceUnavailable: -32002,
  transactionRejected: -32003,
  methodNotSupported: -32004,
  limitExceeded: -32005,
} as const;

const CIP103_CODES: ReadonlySet<number> = new Set(
  Object.values(CANTON_PRIVY_CIP103_ERROR_CODES),
);

/** Whether `value` is one of the CIP-0103 error codes. */
export function isCantonPrivyCip103ErrorCode(value: unknown): value is number {
  return typeof value === "number" && CIP103_CODES.has(value);
}

/**
 * Why the backend failed, in `error.data.category` (a bounded, safe value; the real error reaches only the backend's
 * `onError` hook):
 *
 * - `not-allowed`: the command policy refused the command or its arguments.
 * - `invalid-command`: the ledger found the command malformed (Canton `INVALID_ARGUMENT`).
 * - `ledger-rejected`: the ledger refused it (a contract not found, a Daml error, an unvetted package, permissions).
 * - `duplicate`: the ledger already has this command (`DUPLICATE_COMMAND`): it was submitted before.
 * - `rate-limited`, `timeout`, `unavailable`: the participant throttled, did not answer in time, or was unreachable.
 * - `schema`: the ledger client refused the request or the answer it got (`@fairmint/canton-node-sdk`'s
 *   `ValidationError`): usually a version mismatch between the client and the participant.
 * - `unknown`: anything else.
 */
export type CantonPrivyCip103ErrorCategory =
  | "not-allowed"
  | "invalid-command"
  | "ledger-rejected"
  | "duplicate"
  | "rate-limited"
  | "timeout"
  | "unavailable"
  | "schema"
  | "unknown";

/**
 * A CIP-0103 provider error (`ProviderRpcError`): what every rejected `request` and every backend error carries.
 *
 * `reason` is the app's own reason for a refusal, when the backend sent one in `data.reason` (for example the server's
 * `CantonPrivyPartyRefusedError` with a `reason`): a non-empty single-line string of at most
 * {@link CANTON_PRIVY_CIP103_MAX_REASON_LENGTH} characters, else left out. It is the app's value (a code or a
 * sentence), shown or mapped by the app; the SDK never writes one.
 */
export class CantonPrivyCip103Error extends Error {
  readonly code: number;
  declare readonly data?: Readonly<Record<string, unknown>>;
  declare readonly reason?: string;

  constructor(
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
  ) {
    super(message);
    this.name = "CantonPrivyCip103Error";
    this.code = code;
    if (data !== undefined) {
      Object.defineProperty(this, "data", {
        configurable: true,
        enumerable: true,
        value: Object.freeze({ ...data }),
      });
      const reason = readCip103Reason(data["reason"]);
      if (reason !== undefined) {
        Object.defineProperty(this, "reason", {
          configurable: true,
          enumerable: true,
          value: reason,
        });
      }
    }
  }
}

/**
 * Whether `error` is the user declining a signature, a normal outcome rather than a failure: a
 * {@link CantonPrivyCip103Error} (or any error object) with code 4001 (the provider's decline: the app's `appConfirm`
 * resolving false, or the user cancelling Privy's MFA step), or a {@link CantonPrivyError} `USER_REJECTED` (onboarding's decline). A managed
 * policy denial (4001 with `data.backendCode: "MANAGED_POLICY_DENIED"`) is not the user, so it is false; so is any
 * other code, a string code `"4001"`, or a message that only reads like a decline.
 */
export function isCantonPrivyUserRejection(error: unknown): boolean {
  if (error instanceof CantonPrivyError) return error.code === "USER_REJECTED";
  if (typeof error !== "object" || error === null) return false;
  if (
    Reflect.get(error, "code") !== CANTON_PRIVY_CIP103_ERROR_CODES.userRejected
  ) {
    return false;
  }
  const data: unknown = Reflect.get(error, "data");
  return !(
    typeof data === "object" &&
    data !== null &&
    Reflect.get(data, "backendCode") === "MANAGED_POLICY_DENIED"
  );
}
