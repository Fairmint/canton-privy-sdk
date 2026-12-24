/**
 * The error a ledger port or transport reports, and how any client's failure is read into it. Pure and browser-safe: the
 * server's ports and the external signers' `submit` share it. Not a package entry point.
 */
import { CantonPrivyError } from "../core/errors.js";
import { isRecord } from "./cip103.js";

/**
 * What a ledger port or transport throws: the participant's HTTP status, Canton's error (its ID and the fields that
 * decide whether the command may have run), and whether a mutation's outcome is unknown. Adapters map their own errors
 * into this; it never carries a token, a request or response body, or a message from the participant.
 */
export interface CantonLedgerPortError {
  /** The participant's HTTP status, when it answered. */
  readonly status?: number;
  /** The fields of the participant's error body, when it sent one. */
  readonly cantonError?: {
    /** The Canton error ID, for example `CONTRACT_NOT_FOUND`. */
    code: string;
    /** Canton's error category number. */
    errorCategory?: number;
    /** The gRPC status code number. */
    grpcCodeValue?: number;
    /** False when the submission may still execute. */
    definiteAnswer?: boolean;
    /** Canton's hint for when to retry. */
    retryInfo?: string;
  };
  /** Set when a write may have reached the participant: the backend answers -32002. */
  readonly outcomeUnknown?: true;
}

/** Whether `value` is a {@link CantonLedgerPortError}: every field it has is of the right type, and it has one at least. */
export function isCantonLedgerPortError(
  value: unknown,
): value is CantonLedgerPortError {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  const { status, cantonError, outcomeUnknown } = record;
  if (
    status !== undefined &&
    (typeof status !== "number" || !Number.isInteger(status))
  ) {
    return false;
  }
  if (cantonError !== undefined && readCantonError(cantonError) === null) {
    return false;
  }
  if (outcomeUnknown !== undefined && outcomeUnknown !== true) return false;
  return (
    value instanceof LedgerPortFailure ||
    status !== undefined ||
    cantonError !== undefined ||
    outcomeUnknown !== undefined
  );
}

/** The built-in ports' {@link CantonLedgerPortError}: an `Error` with a fixed message and the original failure as `cause`. */
export class LedgerPortFailure extends Error implements CantonLedgerPortError {
  // Declared, not initialised: an absent field stays absent (not an own `undefined`).
  declare readonly status?: number;
  declare readonly cantonError?: NonNullable<
    CantonLedgerPortError["cantonError"]
  >;
  declare readonly outcomeUnknown?: true;

  constructor(fields: CantonLedgerPortError, message: string, cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "CantonLedgerPortError";
    const own = this as {
      status?: number;
      cantonError?: CantonLedgerPortError["cantonError"];
      outcomeUnknown?: true;
    };
    if (fields.status !== undefined) own.status = fields.status;
    if (fields.cantonError !== undefined) own.cantonError = fields.cantonError;
    if (fields.outcomeUnknown === true) own.outcomeUnknown = true;
  }
}

/** The fields of a Canton error body the core reads, copied (never its `cause` text or `context`, which name values). */
export function readCantonError(
  value: unknown,
): NonNullable<CantonLedgerPortError["cantonError"]> | null {
  if (!isRecord(value)) return null;
  const code = value["code"];
  if (typeof code !== "string" || code.length === 0 || code.length > 128) {
    return null;
  }
  const errorCategory = value["errorCategory"];
  const grpcCodeValue = value["grpcCodeValue"];
  const definiteAnswer = value["definiteAnswer"];
  const retryInfo = value["retryInfo"];
  return {
    code,
    ...(typeof errorCategory === "number" && Number.isInteger(errorCategory)
      ? { errorCategory }
      : {}),
    ...(typeof grpcCodeValue === "number" && Number.isInteger(grpcCodeValue)
      ? { grpcCodeValue }
      : {}),
    ...(typeof definiteAnswer === "boolean" ? { definiteAnswer } : {}),
    ...(typeof retryInfo === "string" && retryInfo.length <= 128
      ? { retryInfo }
      : {}),
  };
}

const MAX_CAUSE_DEPTH = 3;

/**
 * Any failure a transport threw, as a {@link CantonLedgerPortError} (internal: the built-in ports call it on every
 * transport failure; the classifier builds on it). This SDK's own `CantonPrivyError` passes through as it is. Otherwise
 * it reads, on the error and its `cause` chain: a port error's fields; a numeric `status` (or `statusCode`); a Canton
 * error body (`cantonError`, node-style `context` or `response`, or a bare `JsCantonError`, what DA's client rejects
 * with). A mutation whose failure says nothing the participant answered (no status, no Canton error) is
 * `outcomeUnknown`: it may have reached the participant.
 */
export function toCantonLedgerPortError(
  error: unknown,
  semantics: "read" | "mutation",
): unknown {
  if (error instanceof CantonPrivyError) return error;
  if (error instanceof LedgerPortFailure) return error;
  let status: number | undefined;
  let cantonError: CantonLedgerPortError["cantonError"];
  let outcomeUnknown = false;
  const seen: unknown[] = [];
  for (
    let next: unknown = error;
    seen.length <= MAX_CAUSE_DEPTH && isRecord(next) && !seen.includes(next);
    next = next["cause"]
  ) {
    seen.push(next);
    const record = next;
    const candidate = record["status"] ?? record["statusCode"];
    if (
      status === undefined &&
      typeof candidate === "number" &&
      Number.isInteger(candidate)
    ) {
      status = candidate;
    }
    if (record["outcomeUnknown"] === true) outcomeUnknown = true;
    if (cantonError === undefined) {
      cantonError =
        readCantonError(record["cantonError"]) ??
        readCantonError(record["context"]) ??
        readCantonError(record["response"]) ??
        // A bare Canton error body (not an Error, whose own `code` is a library's, never Canton's).
        (next instanceof Error ? null : readCantonError(record)) ??
        undefined;
    }
  }
  if (
    semantics === "mutation" &&
    status === undefined &&
    cantonError === undefined
  ) {
    outcomeUnknown = true;
  }
  return new LedgerPortFailure(
    {
      ...(status !== undefined ? { status } : {}),
      ...(cantonError !== undefined ? { cantonError } : {}),
      ...(outcomeUnknown ? { outcomeUnknown: true } : {}),
    },
    portErrorMessage(status, cantonError, outcomeUnknown),
    error,
  );
}

function portErrorMessage(
  status: number | undefined,
  cantonError: CantonLedgerPortError["cantonError"],
  outcomeUnknown: boolean,
): string {
  const parts = [
    ...(status !== undefined ? [`HTTP ${String(status)}`] : []),
    ...(cantonError !== undefined &&
    /^[A-Z][A-Z0-9_]{2,79}$/u.test(cantonError.code)
      ? [cantonError.code]
      : []),
  ];
  const detail = parts.length > 0 ? ` (${parts.join(", ")})` : "";
  return outcomeUnknown
    ? `The ledger request failed${detail}; its outcome is unknown.`
    : `The ledger request failed${detail}.`;
}
