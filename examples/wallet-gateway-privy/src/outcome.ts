/**
 * The error codes after which nothing runs: the user rejected, the ledger refused, or the Gateway did not take the
 * request.
 */
const FINAL_CODES: ReadonlySet<unknown> = new Set([
  4001, // the user rejected
  4100, // not authorized
  4200, // unsupported method
  -32003, // transaction rejected
  -32600, // invalid request
  -32601, // method not found
  -32602, // invalid params
]);

const OUTCOME_UNKNOWN =
  "unknown. The Gateway may still execute this transaction. Look at its Activities page before you send again.";

/** What an error of wallet-sdk or dapp-sdk says. Both also throw plain objects. */
export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : JSON.stringify(error);
}

/**
 * The log line for a submission that may still run after this error, or null when the error is final. Anything not
 * known to be final may still run: the Gateway keeps a transaction that nobody answered or the ledger did not confirm,
 * and an answer lost or cut short says nothing about it. Sending again could then pay twice.
 */
export function outcomeUnknown(error: unknown): string | null {
  const code =
    typeof error === "object" && error !== null && "code" in error
      ? error.code
      : undefined;
  return FINAL_CODES.has(code)
    ? null
    : `${OUTCOME_UNKNOWN} (${messageOf(error)})`;
}
