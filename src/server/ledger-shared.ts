/** Server-only constants and checks the backend and the built-in ledger ports (`./ledger/`) share. */
import { HASHING_SCHEMES as PROTOCOL_HASHING_SCHEMES } from "@fairmint/canton-protocol/transaction";

import { CantonPrivyError } from "../core/errors.js";

/**
 * The prepared-transaction hashing schemes the backend accepts: V2 and V3, each one canton-protocol hashes. V4, which
 * canton-protocol 0.3 also hashes (Canton 3.6, external calls), stays refused until it is verified on a network.
 */
export const HASHING_SCHEMES: readonly string[] = Object.freeze(
  (["HASHING_SCHEME_VERSION_V2", "HASHING_SCHEME_VERSION_V3"] as const).filter(
    (scheme) => PROTOCOL_HASHING_SCHEMES.includes(scheme),
  ),
);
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
