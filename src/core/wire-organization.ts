/**
 * The `organizationAction` op of the browser→server wire protocol ({@link CantonPrivyRpcOps}), kept apart from
 * `wire.ts` so the organization's op can grow without touching the other ops.
 */

import type {
  CantonPrivyRpcOps,
  CantonPrivyPreparedOperation,
} from "./wire.js";

/** `organizationAction`'s params and result: what `CantonPrivyRpcOps.organizationAction` documents. */
export interface OrganizationActionWire {
  readonly params: {
    /**
     * `close`: the operation's Privy intent ended unsigned, so the backend claims the operation in its replay store.
     * Before it claims an operation that has not expired by its clock, it asks `policy.organization.actor` for
     * `close` (the backend cannot see Privy's end, only the caller's word); an expired operation closes without
     * asking. Answered only when that claim was the first; -32002 when the operation was already claimed.
     * `inspect`: returns the authenticated operation, expired or not (no hook asked, nothing decided), for a resume.
     */
    readonly action: "approve" | "reject" | "inspect" | "close";
    /**
     * The proposal's kind, as its ticket names it: `transaction` (the default when absent) or `party` (a prepared
     * topology). A signers change never reaches the backend: Privy alone holds it.
     */
    readonly kind?: "transaction" | "party";
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
    /** For `close` only: the hash Privy's intent was over, which must be the operation's payload. */
    readonly payloadHex?: string;
    /**
     * For `close` only: the intent's status. A `pending` or `processing` one closes the operation only once the
     * authenticated operation expired by the backend's clock. An `executed` one is a signed intent the SDK refused to
     * submit (the wallet's current signers did not approve it): it closes without asking `policy.organization.actor` once the
     * organization's signers (`organization.keyQuorum`) changed since the operation was prepared, and otherwise as
     * any live close.
     */
    readonly intentStatus?:
      | "pending"
      | "processing"
      | "rejected"
      | "expired"
      | "failed"
      | "dismissed"
      | "executed";
  };
  readonly result: {
    readonly operationId: string;
    readonly action: "approve" | "reject" | "inspect" | "close";
    /** The prepared operation the binding token authenticates (its payload is what Privy's intent must sign). */
    readonly operation: CantonPrivyPreparedOperation;
    /**
     * For `approve`, `reject` and `inspect`: true when the replay store's read-only `isClaimed` reports the operation already
     * claimed (closed or submitted). Absent otherwise, including when the store cannot tell.
     */
    readonly claimed?: true;
  };
}
