/**
 * The `organizationAction` op of the browser→server wire protocol ({@link CantonPrivyRpcOps}), kept apart from
 * `wire.ts` so the organization's op can grow without touching the other ops.
 */

import type {
  CantonPrivyRpcOps,
  CantonPrivyPreparedOperation,
} from "./wire.js";

/** `organizationAction`'s params and result: what `CantonPrivyRpcOps.organizationAction` documents. */
export interface CantonPrivyOrganizationActionOp {
  readonly params: {
    /**
     * `close`: the operation's Privy intent ended unsigned, so the backend claims the operation in its replay store.
     * Before it claims an operation that has not expired by its clock, it asks `policy.organization.actor` for
     * `close` (the backend cannot see Privy's end, only the caller's word); an expired operation closes without
     * asking. Answered only when that claim was the first; -32002 when the operation was already claimed.
     * `inspect`: returns the authenticated operation, expired or not (no hook asked, nothing decided), for a resume.
     * `hold`: before the SDK relays a member's signature approval (`approver` with `credential: "signature"`), it holds
     * the operation in the replay store (a one-shot claim per member and `attempt`, which the result returns):
     * `execute` and `allocateParty` refuse the operation (`submitted: false`, `attribution: "pending"`) while any hold
     * is undecided. Refused without the store's `isClaimed`, while the member's earlier attempt is undecided, or once a
     * mismatch was recorded. `release`: Privy counted exactly the named member (or nobody), so the hold is decided.
     * Only the organization facade sends these; the handler never relays `organizationAction`.
     */
    readonly action:
      "approve" | "reject" | "inspect" | "close" | "hold" | "release";
    /**
     * The proposal's kind, as its ticket names it: `transaction` (the default when absent) or `party` (a prepared
     * topology). A signers change never reaches the backend: Privy alone holds it.
     */
    readonly kind?: "transaction" | "party";
    /**
     * For `approve`: whose approval it is, which `policy.organization.actor` receives as `approver`. The app's own
     * key (`authorization-key`), or a member (`user`, the Privy user ID without `did:privy:`; the app checks the member
     * is the caller) by `credential`: `token` (the SDK verified the access token names this member before sending
     * this) or `signature` (the member's signature of `approvalRequest`: nothing can tell whose it is before Privy
     * counts it, so the SDK holds the operation first (`hold`), checks afterwards that Privy newly counted exactly this
     * member, and then `release`s the hold or closes the operation with `reason: "attribution-mismatch"`). Absent: the
     * hook is not told. For `hold`, `release` and an attribution-mismatch `close`: the member whose signature approval
     * is held (`credential: "signature"`).
     */
    readonly approver?:
      | { readonly kind: "authorization-key" }
      | {
          readonly kind: "user";
          readonly userId: string;
          readonly credential: "token" | "signature";
        };
    /**
     * For `close` only: `attribution-mismatch` when Privy counted the held signature approval (`approver`, `attempt`)
     * as another member's than the one named. The hold must exist; the mismatch is recorded in the replay store (the
     * operation never executes or is allocated from then on, `attribution: "mismatch"`), and the operation is claimed
     * whatever the intent's status, without asking `policy.organization.actor`.
     */
    readonly reason?: "attribution-mismatch";
    /** For `release` and an attribution-mismatch `close`: the attempt `hold` returned. */
    readonly attempt?: number;
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
    /** For `close` only: the hash Privy's intent was over, which must be the operation's payload. */
    readonly payloadHex?: string;
    /**
     * For `close` only: the intent's status. A `pending` or `processing` one closes the operation once the
     * authenticated operation expired by the backend's clock, or once the organization's signers
     * (`organization.keyQuorum`) changed since it was prepared (opened under the old signers, it can never execute:
     * the sweep closes it), without asking `policy.organization.actor` either way. An `executed` one is a signed intent the SDK refused to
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
    readonly action:
      "approve" | "reject" | "inspect" | "close" | "hold" | "release";
    /** For `hold`: the attempt held, which `release` or an attribution-mismatch `close` names. */
    readonly attempt?: number;
    /** The prepared operation the binding token authenticates (its payload is what Privy's intent must sign). */
    readonly operation: CantonPrivyPreparedOperation;
    /**
     * For `approve`, `reject` and `inspect`: true when the replay store's read-only `isClaimed` reports the operation already
     * claimed (closed or submitted). Absent otherwise, including when the store cannot tell.
     */
    readonly claimed?: true;
  };
}

/** A JSON value, as Privy's request bodies are. */
export type PrivyAuthorizationJson =
  | string
  | number
  | boolean
  | null
  | readonly PrivyAuthorizationJson[]
  | { readonly [key: string]: PrivyAuthorizationJson };

/**
 * What a member signs to approve an organization proposal's Privy intent away from the server (in their browser, with
 * Privy's `useAuthorizationSignature().generateAuthorizationSignature`): `server.organization(spec).approvalRequest()`
 * builds it from the intent Privy holds, and `signCantonPrivyOrganizationApproval` (`/browser`) signs it after checking
 * it is the intent of the ticket `verifyCantonPrivyOrganizationTicket` verified. The member's user ID, the signature
 * and `input.timestamp` go back to `approve(ticket, { userId, signature, timestamp })`. It holds no secret.
 */
export interface PrivyAuthorizationRequest {
  /** The Privy intent it approves. */
  readonly intentId: string;
  /**
   * Privy's authorization signature input (`WalletApiRequestSignatureInput`): the intent's `request_details`, its ID,
   * the app ID and, when the intent has a custom expiry, its `privy-request-expiry`, at `timestamp`.
   */
  readonly input: {
    readonly version: 1;
    readonly method: "POST" | "PUT" | "PATCH" | "DELETE";
    readonly url: string;
    readonly body: PrivyAuthorizationJson;
    /** When the signature is made, in Unix milliseconds. */
    readonly timestamp: number;
    readonly intent_id: string;
    readonly headers: {
      readonly "privy-app-id": string;
      readonly "privy-request-expiry"?: string;
    };
  };
  /** `formatRequestForAuthorizationSignature(input)`, base64: the exact bytes the member's P-256 key signs. */
  readonly payloadBase64: string;
  /** Privy refuses a signature whose timestamp is more than 5 minutes from its clock: sign and relay before this. */
  readonly signBeforeMs: number;
}
