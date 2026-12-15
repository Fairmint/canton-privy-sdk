/** Prepared-operation binding: the replay store that rejects replays. */

/**
 * Records operations that were already submitted. `claim` must atomically return true the first time an operation ID
 * is claimed and false every time after that. The CIP-0103 backend claims transactions (`execute`) only: it lets a
 * repeated `allocateParty` reach the ledger, whose allocation of the same party is idempotent (`already-existed`).
 *
 * A claim must not lapse when the submitted token expires. The signature covers only the payload, and `issue` gives the
 * same payload (for the same audience, purpose and party) the same operation ID whatever its request ID, so a token
 * issued later for that payload would accept the old signature again. Keep claims permanently, or at least as long as the payload could still be accepted by the ledger.
 * Use a shared store (a database row with a unique key, Redis `SET NX` without expiry) when the backend runs on more
 * than one instance.
 */
export interface CantonPrivyReplayStore {
  readonly claim: (input: { readonly operationId: string }) => Promise<boolean>;
  /**
   * Optional, read-only: whether the operation was already claimed, without claiming it. When present, the
   * organization functions ask it before reporting a proposal `pending` and before recording an approval, so an
   * operation another intent's close or an execute already claimed is -32002 at once instead of `pending`. It must
   * never claim. Without it, those answers can stay `pending` until the operation's own close or execute, which stay
   * authoritative either way. Signature approvals of an organization's transaction or party need it: the SDK holds the
   * operation under keys of its own (`<claim key>:attribution:...`) before relaying one, and `execute` and
   * `allocateParty` read those holds; without `isClaimed` such approvals are refused before relay.
   */
  readonly isClaimed?: (input: {
    readonly operationId: string;
  }) => Promise<boolean>;
}

/**
 * A replay store for one process. It keeps every claim for the life of the process. It does not protect a backend
 * that runs on several instances (serverless functions, several containers) or across restarts; pair it with a
 * ledger-side guard such as a command ID derived from the operation ID.
 */
export function createInMemoryCantonPrivyReplayStore(): CantonPrivyReplayStore {
  const claimed = new Set<string>();
  const store: CantonPrivyReplayStore = {
    async claim({ operationId }) {
      if (claimed.has(operationId)) return false;
      claimed.add(operationId);
      return true;
    },
    async isClaimed({ operationId }) {
      return claimed.has(operationId);
    },
  };
  processLocalStores.add(store);
  return store;
}

const processLocalStores = new WeakSet<CantonPrivyReplayStore>();

/**
 * Whether `store` is one {@link createInMemoryCantonPrivyReplayStore} made: its claims cover this process only, so a
 * first claim there does not show that no other instance (or an earlier process) submitted the operation.
 */
export function isProcessLocalReplayStore(
  store: CantonPrivyReplayStore,
): boolean {
  return processLocalStores.has(store);
}
