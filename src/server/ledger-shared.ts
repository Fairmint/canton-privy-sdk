/**
 * Server-only constants and checks the backend (`../server.ts`) and the node-sdk ledger port
 * (`../node-sdk/cip103-ledger.ts`) share.
 */
import { CantonPrivyError } from "../core/errors.js";

/** The prepared-transaction hashing schemes the backend accepts. */
export const HASHING_SCHEMES: readonly string[] = [
  "HASHING_SCHEME_VERSION_V2",
  "HASHING_SCHEME_VERSION_V3",
];
/** A POST that only reads or prepares: node-sdk may retry it and keeps a 5xx's status. */
export const READ_REQUEST = Object.freeze({
  requestSemantics: "read" as const,
});
/** Not found, method not allowed, not implemented: the participant does not serve the read. */
export const UNSERVED_HTTP_STATUSES: ReadonlySet<number> = new Set([
  404, 405, 501,
]);

export function validateRequiredString(value: unknown, label: string): string {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized || normalized.length > 512 || /[\r\n]/u.test(normalized)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} is invalid.`,
    );
  }
  return normalized;
}
