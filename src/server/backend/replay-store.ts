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
  /** Claims `operationId`: true exactly once, false every time after. Reject when the store cannot answer. */
  readonly claim: (input: { readonly operationId: string }) => Promise<boolean>;
  /**
   * Optional, read-only: whether the operation was already claimed, without claiming it. When present, the
   * organization functions ask it before reporting a proposal `pending` and before recording an approval, so an
   * operation another intent's close or an execute already claimed is -32002 at once instead of `pending`. It must
   * never claim. Without it, those answers can stay `pending` until the operation's own close or execute, which stay
   * authoritative either way. Signature approvals of an organization's transaction or party need it: the SDK holds the
   * operation under keys of its own (`<claim key>:attribution:...`) before relaying one, and `execute` and
   * `allocateParty` read those holds; without `isClaimed` such approvals are refused before relay. `execute` also asks
   * it before it refuses an operation the server's settings no longer fit (another hashing scheme, an external call no
   * longer allowed), or an organization's operation for any reason: one already claimed is -32002, not `submitted: false`.
   */
  readonly isClaimed?: (input: {
    readonly operationId: string;
  }) => Promise<boolean>;
  /**
   * Set `true` only for a store every instance shares and that keeps its claims across restarts (a database row, Redis
   * without expiry). Then a first claim shows the operation was never accepted, and a command policy's refusal at
   * `execute`, or an execute the built-in ledger port never sent (no access token), is `submitted: false`. Without it
   * (the in-memory store, or any store that does not say so), either is -32002 (outcome unknown): another instance or
   * an earlier process may have executed the operation. So is the
   * refusal of an operation the server's settings no longer fit, an organization's excepted.
   * It must also hold every claim for tokens still valid: when you move to it from another store (the in-memory
   * default included), copy every old claim the ledger could still accept the payload of, or leave `shared` unset: an
   * operation executed against the old store reads as never accepted here, and waiting does not help, since the same
   * payload can be prepared again with a fresh expiry under the same operation ID. The operation ID includes the
   * backend's `audience`, so changing `audience` hides every operation executed under the old one in the same way:
   * leave `shared` unset across that change for as long as the ledger could accept a payload signed under it.
   */
  readonly shared?: true;
}

/**
 * A replay store for one process. It keeps every claim for the life of the process. It does not protect a backend
 * that runs on several instances (serverless functions, several containers) or across restarts; pair it with a
 * ledger-side guard such as a command ID derived from the operation ID.
 */
export function createInMemoryCantonPrivyReplayStore(): CantonPrivyReplayStore {
  const claimed = new Set<string>();
  return {
    async claim({ operationId }) {
      if (claimed.has(operationId)) return false;
      claimed.add(operationId);
      return true;
    },
    async isClaimed({ operationId }) {
      return claimed.has(operationId);
    },
  };
}
