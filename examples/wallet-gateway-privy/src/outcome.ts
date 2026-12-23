/** CIP-0103's "resource unavailable". dapp-sdk throws it when the Gateway reports no result within five minutes. */
const RESOURCE_UNAVAILABLE = -32002;

export const OUTCOME_UNKNOWN =
  "unknown. The Gateway can still execute this transaction. Look at its Activities page before you send again.";

/**
 * Whether a submission may still run after this error. The Gateway keeps a transaction that nobody answered, so the user
 * can approve it later. It also reports nothing when the ledger did not confirm. Sending again could then pay twice.
 */
export function isOutcomeUnknown(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === RESOURCE_UNAVAILABLE
  );
}
