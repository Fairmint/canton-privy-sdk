import { toSafeCantonPrivyError } from "@fairmint/canton-privy-sdk";

const GENERIC_MESSAGE = "The Privy-backed Canton operation failed.";

/**
 * One line for any error the page shows. A raw `provider.request` error keeps its CIP-0103 code; a declined request
 * (4001) shows "declined (4001)".
 */
export function describeError(error: unknown): string {
  const code =
    isRecord(error) && typeof error["code"] === "number"
      ? error["code"]
      : undefined;
  const safe = toSafeCantonPrivyError(error).message;
  const message =
    safe !== GENERIC_MESSAGE
      ? safe
      : error instanceof Error && error.message
        ? error.message
        : "The operation failed.";
  if (code === 4001) return `declined (4001): ${message}`;
  return code === undefined ? message : `CIP-0103 ${String(code)}: ${message}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
