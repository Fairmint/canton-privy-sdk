/** One member's approval of an organization proposal, checked before anything is asked. */

import { CantonPrivyError } from "../../core/errors.js";
import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import { PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS } from "../../core/privy-limits.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type { CantonPrivyOrganizationApprover } from "../../core/organization-types.js";
import type {
  CantonPrivyServerWalletAdapter,
  PrivyIntentRecord,
} from "../managed/types.js";
import type { PrivyKeyQuorumOwner } from "../managed/types.js";
import { validateRequiredString } from "../ledger-shared.js";

/**
 * One member's approval of a proposal, by `server.organization(spec).approve()`:
 *
 * - `{ authorizationKey: true }`: the app's own key, only when it is a member of the quorum.
 * - `{ userId, jwt, mfaToken? }`: a member's Privy access token, which Privy exchanges for the member's signing key
 *   (`mfaToken` from the member's completed MFA, when their account requires it). Before anything is asked, the SDK
 *   verifies the token locally (the adapter's `verifyUserJwt`) and requires it to name `userId` (with or without
 *   `did:privy:`); otherwise the approval is refused (`INVALID_SIGNING_REQUEST`, outcome `not-submitted`) and the token
 *   is never relayed. Privy counts whoever the token belongs to, so this binds the actor hook's `userId` to the member
 *   Privy counts.
 * - `{ signature, timestamp }`: a member's own signature of `approvalRequest(ticket)`, made in their browser
 *   (`signCantonPrivyOrganizationApproval`), so no token leaves the member's device. `timestamp` is the request's
 *   `input.timestamp`, and Privy refuses it more than 5 minutes from its clock. It names no member: the signature is by
 *   a key Privy holds for the member and never exposes, so neither the SDK nor the app can tell whose it is before
 *   Privy counts it. The actor hook is told `{ kind: "signature" }` and judges whether the caller may relay a member's
 *   signed approval; Privy counts it only when it is a quorum member's signature over this intent's request.
 *
 * Tokens and signatures go to Privy only, never into an error or the actor hook.
 */
export type CantonPrivyOrganizationApproval =
  | { readonly authorizationKey: true }
  | {
      readonly userId: string;
      readonly jwt: string;
      readonly mfaToken?: string;
    }
  | {
      readonly signature: string;
      readonly timestamp: number;
    };

/** An approval as the adapter's `authorizeIntent` takes it (exactly one way to approve). */
export type AdapterApproval =
  | { readonly authorizationKeyRef: string }
  | { readonly userJwt: string; readonly mfaToken?: string }
  | {
      readonly signature: {
        readonly signature: string;
        readonly timestamp: number;
      };
    };

/** A checked approval: what the adapter sends, and whose it is (for the actor hook, never the token). */
export interface CheckedApproval {
  readonly adapter: AdapterApproval;
  readonly approver: CantonPrivyOrganizationApprover;
}

const MFA_TOKEN = /^[A-Za-z0-9_\-.=+/]{1,4096}$/u;
const SIGNATURE = /^[A-Za-z0-9+/]{1,1024}={0,2}$/u;

/**
 * Checks an approval against `quorum` (the members who must approve now) before anything is asked: the app's key must
 * be a member (`appKey` when it is), a user a member with a well-formed token, or a signature made within Privy's
 * 5-minute window of `nowMs`. `INVALID_SIGNING_REQUEST` otherwise, never quoting a token or signature. A token is bound
 * to its member by {@link bindApprovalCredential}, which every approval runs before the actor hook is asked.
 */
export function readOrganizationApproval(
  quorum: PrivyKeyQuorumOwner,
  value: unknown,
  appKey: { readonly isMember: boolean; readonly keyRef: string },
  nowMs: number,
): CheckedApproval {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(value)) {
    throw invalid(
      "approval is { authorizationKey: true }, { userId, jwt, mfaToken? } or { signature, timestamp }.",
    );
  }
  if (hasOnlyKeys(value, ["authorizationKey"])) {
    if (value["authorizationKey"] !== true) {
      throw invalid("approval.authorizationKey must be true.");
    }
    if (!appKey.isMember) {
      throw invalid(
        "The app's authorization key is not a member of the wallet's key quorum.",
      );
    }
    return Object.freeze({
      adapter: Object.freeze({ authorizationKeyRef: appKey.keyRef }),
      approver: Object.freeze({ kind: "authorization-key" }),
    });
  }
  if ("signature" in value || "timestamp" in value) {
    if ("userId" in value) {
      throw invalid(
        "A signature approval names no member ({ signature, timestamp }): the SDK cannot tell whose signature it is, so it never attributes one to a userId.",
      );
    }
    if (!hasOnlyKeys(value, ["signature", "timestamp"])) {
      throw invalid("A signature approval is { signature, timestamp }.");
    }
    const { signature, timestamp } = value;
    if (typeof signature !== "string" || !SIGNATURE.test(signature)) {
      // Never quote the value.
      throw invalid("approval.signature must be a base64 signature.");
    }
    if (
      typeof timestamp !== "number" ||
      !Number.isSafeInteger(timestamp) ||
      Math.abs(nowMs - timestamp) > PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS
    ) {
      throw invalid(
        "approval.timestamp must be the signed request's timestamp, within 5 minutes of now (sign a fresh approvalRequest).",
      );
    }
    return Object.freeze({
      adapter: Object.freeze({
        signature: Object.freeze({ signature, timestamp }),
      }),
      approver: Object.freeze({ kind: "signature" }),
    });
  }
  if (!hasOnlyKeys(value, ["userId", "jwt", "mfaToken"])) {
    throw invalid(
      "approval is { authorizationKey: true }, { userId, jwt, mfaToken? } or { signature, timestamp }.",
    );
  }
  const { mfaToken } = value;
  if (
    mfaToken !== undefined &&
    (typeof mfaToken !== "string" || !MFA_TOKEN.test(mfaToken))
  ) {
    // Never quote the value: it is a credential.
    throw invalid("approval.mfaToken must be the member's MFA token.");
  }
  const { jwt } = value;
  if (typeof jwt !== "string" || !JWT.test(jwt)) {
    // Never quote the value: it is an access token.
    throw invalid("approval.jwt must be the member's Privy access token.");
  }
  return Object.freeze({
    adapter: Object.freeze({
      userJwt: jwt,
      ...(mfaToken !== undefined ? { mfaToken } : {}),
    }),
    approver: Object.freeze({
      kind: "user",
      userId: memberOf(quorum, value["userId"]),
    }),
  });
}

/** A Privy access token's characters and bound (never quoted in an error). */
const JWT = /^[A-Za-z0-9_\-.=+/]{1,16384}$/u;

/**
 * A member of `quorum`, matched and returned in {@link canonicalPrivyUserId}'s form (without `did:privy:`, whichever
 * form the app declares or the approval names), the form `policy.organization.actor` sees every user ID in.
 * `INVALID_SIGNING_REQUEST` for anyone else.
 */
function memberOf(quorum: PrivyKeyQuorumOwner, value: unknown): string {
  const member = canonicalPrivyUserId(
    validateRequiredString(value, "approval.userId"),
  );
  if (!quorum.userIds.some((id) => canonicalPrivyUserId(id) === member)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "approval.userId must be a member of the wallet's key quorum.",
    );
  }
  return member;
}

/**
 * After Privy counted an approval: a user's approval must show that member's own `signed_at` in Privy's answer. The
 * token was already bound to the member before Privy was asked ({@link bindApprovalCredential}); this is a second check
 * of Privy's answer. `SIGNER_PARTY_MISMATCH` otherwise (never quoting an ID). The app's own key and a signature (which
 * names no member) need no check.
 */
export function assertApproverSigned(
  record: PrivyIntentRecord,
  approver: CantonPrivyOrganizationApprover,
  phase: "raw-sign" | "wallet",
): void {
  if (approver.kind !== "user") {
    return;
  }
  if (!memberSigned(record, approver.userId)) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      phase,
      "Privy counted an approval that is not the named member's: the token or signature belongs to another member.",
      { safeContext: { intentId: record.intentId } },
    );
  }
}

/** Whether Privy's record shows `userId`'s own `signed_at` (canonical comparison; an intent of another type shows none). */
function memberSigned(record: PrivyIntentRecord, userId: string): boolean {
  const claimed = canonicalPrivyUserId(userId);
  const approvals = "approvals" in record ? record.approvals : [];
  return approvals.some((entry) =>
    entry.signedUserIds.some((id) => canonicalPrivyUserId(id) === claimed),
  );
}

/**
 * Before Privy is asked to count an approval: the named member must not have signed the intent already (a member
 * approves once; `STATE_CONFLICT`, nothing asked, nothing submitted, otherwise). This is not what binds a token to its
 * member: two concurrent approvals can both pass it, which is why {@link bindApprovalCredential} verifies the token
 * itself first. The app's own key and a signature need no check.
 */
export function assertApproverUnsigned(
  record: PrivyIntentRecord,
  approver: CantonPrivyOrganizationApprover,
): void {
  if (approver.kind !== "user" || !memberSigned(record, approver.userId)) {
    return;
  }
  throw new CantonPrivyError(
    "STATE_CONFLICT",
    "state",
    "The named member already approved this intent: a member approves once.",
    { safeContext: { intentId: record.intentId }, outcome: "not-submitted" },
  );
}

/**
 * Binds a `{ userId, jwt }` approval's token to its member before anything is asked: the adapter verifies the token
 * locally (`verifyUserJwt`) and the user it names must be the approval's `userId`, compared canonically (with or
 * without `did:privy:`). Privy counts whoever the token belongs to and is never told `userId`, and the actor hook judges
 * `userId`; a check of Privy's answer afterwards cannot undo a counted approval, and two concurrent approvals naming
 * one member can both pass {@link assertApproverUnsigned}. So a token that is not the named member's is never relayed.
 *
 * `INVALID_SIGNING_REQUEST` (outcome `not-submitted`) for an adapter without `verifyUserJwt`, a token it does not
 * accept, or one naming another user; never quoting the token, the verifier's error or either ID. The app's key and a
 * signature (which names no member) need nothing here.
 */
export async function bindApprovalCredential(
  adapter: Pick<CantonPrivyServerWalletAdapter, "verifyUserJwt">,
  thisArg: unknown,
  approval: {
    readonly adapter: AdapterApproval;
    readonly approver: CantonPrivyOrganizationApprover;
  },
  signal: AbortSignal | undefined,
): Promise<void> {
  if (!("userJwt" in approval.adapter)) return;
  const refuse = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message, {
      outcome: "not-submitted",
    });
  if (approval.approver.kind !== "user") {
    throw refuse("An approval with an access token names its member.");
  }
  if (typeof adapter.verifyUserJwt !== "function") {
    throw refuse(
      "Approvals with an access token need an adapter that verifies it (verifyUserJwt; privyServerWallets has it).",
    );
  }
  signal?.throwIfAborted();
  let named: unknown;
  try {
    const answer: unknown = await adapter.verifyUserJwt.call(thisArg, {
      jwt: approval.adapter.userJwt,
      ...(signal ? { signal } : {}),
    });
    named = isRecord(answer) ? answer["userId"] : undefined;
  } catch {
    // Never the verifier's error: it may quote the token or a claim.
    signal?.throwIfAborted();
    throw refuse(
      "The member's access token could not be verified: it is not a valid Privy access token for this app.",
    );
  }
  signal?.throwIfAborted();
  if (
    typeof named !== "string" ||
    !canonicalPrivyUserId(named) ||
    canonicalPrivyUserId(named) !==
      canonicalPrivyUserId(approval.approver.userId)
  ) {
    throw refuse(
      "The access token is not the named member's: an approval relays only that member's own token.",
    );
  }
}
