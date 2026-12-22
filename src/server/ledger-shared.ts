import { CantonPrivyError } from "../core/errors.js";
import { PRIVY_HASHING_SCHEMES } from "../internal/hashing-schemes.js";

export const HASHING_SCHEMES: readonly string[] = PRIVY_HASHING_SCHEMES;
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
