/**
 * Privy's raw-sign answer as signature bytes. Not a package entry point. Browser-safe: nothing here may import server
 * code.
 */
import { CantonPrivyError } from "../core/errors.js";
import { isRecord } from "./cip103.js";

/**
 * The 64 signature bytes of Privy's raw-sign answer: `{ signature: "0x<128 hex>" }` (`useSignRawHash` and
 * the server SDK's raw signing), its `data`, or the hex string itself. Anything else is `PRIVY_INVALID_RESPONSE`. The
 * caller still verifies the signature against the party's key.
 */
export function privyRawSignatureToBytes(value: unknown): Uint8Array {
  let candidate: unknown = value;
  for (let depth = 0; depth < 3 && isRecord(candidate); depth += 1) {
    candidate =
      "signature" in candidate ? candidate["signature"] : candidate["data"];
  }
  const hex =
    typeof candidate === "string" ? candidate.trim().replace(/^0x/iu, "") : "";
  if (!/^[0-9a-f]{128}$/iu.test(hex)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "verify",
      "Privy raw signing must return a 64-byte hexadecimal signature.",
    );
  }
  return Uint8Array.from({ length: 64 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16),
  );
}
