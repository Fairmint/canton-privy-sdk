import { toSafeCantonPrivyError } from "@fairmint/canton-privy-sdk";
import { describeWalletError } from "@fairmint/canton-node-sdk/build/src/wallets/index.js";

/**
 * One line for any error the page shows, through node-sdk's `describeWalletError` (the user-facing sentence and its
 * kind). A raw `provider.request` error keeps its CIP-0103 code; a declined request shows "declined (4001)".
 */
export function describeError(error: unknown): string {
  const description = describeWalletError(error);
  const code =
    description.code ??
    (isRecord(error) && typeof error["code"] === "number"
      ? error["code"]
      : undefined);
  if (description.kind === "declined" || code === 4001) {
    return `declined (4001): ${description.message}`;
  }
  if (description.kind === "other") {
    const message =
      error instanceof Error &&
      toSafeCantonPrivyError(error).message !==
        "The Privy-backed Canton operation failed."
        ? toSafeCantonPrivyError(error).message
        : description.message;
    return code === undefined
      ? message
      : `CIP-0103 ${String(code)}: ${message}`;
  }
  return `${description.kind}${code === undefined ? "" : ` (${String(code)})`}: ${description.message}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
