/** One member's approval of an organization proposal, checked before anything is asked. */

import { CantonPrivyError } from "../../core/errors.js";
import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import { PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS } from "../../core/privy-limits.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type { CantonPrivyOrganizationApprover } from "../backend/organization-op.js";
import type { PrivyIntentRecord } from "../managed/types.js";
import { validateQuorumApprovalUsers } from "../managed/seam.js";
import type { ManagedSpec, PrivyKeyQuorumOwner } from "../managed/types.js";

/**
 * One member's approval of a proposal, by `server.organization(spec).approve()`:
 *
 * - `{ authorizationKey: true }`: the app's own key, only when it is a member of the quorum.
 * - `{ userId, jwt, mfaToken? }`: a member's Privy access token, which Privy exchanges for the member's signing key
 *   (`mfaToken` from the member's completed MFA, when their account requires it). The token is relayed to Privy.
 * - `{ userId, signature, timestamp }`: a member's own signature of `approvalRequest(ticket)`, made in their browser
 *   (`signCantonPrivyOrganizationApproval`); recommended, since no token leaves the member's device. `timestamp` is the
 *   request's `input.timestamp`, and Privy refuses it more than 5 minutes from its clock.
 *
 * `userId` is a member of the quorum (with or without `did:privy:`). Privy checks only that the token or signature is
 * some member's, and is never told `userId`; so once Privy counted the approval, the SDK requires that member's own
 * `signed_at` in Privy's answer, and fails with `SIGNER_PARTY_MISMATCH` (outcome `unknown`: Privy counted someone's
 * approval) when it is not. Tokens and signatures go to Privy only, never into an error or the actor hook.
 */
export type CantonPrivyOrganizationApproval =
  | { readonly authorizationKey: true }
  | {
      readonly userId: string;
      readonly jwt: string;
      readonly mfaToken?: string;
    }
  | {
      readonly userId: string;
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
 * be a member (`appKey` when it is), a user a member, with a well-formed token or a signature made within Privy's
 * 5-minute window of `nowMs`. `INVALID_SIGNING_REQUEST` otherwise, never quoting a token or signature.
 */
export function readOrganizationApproval(
  spec: ManagedSpec,
  quorum: PrivyKeyQuorumOwner,
  value: unknown,
  appKey: { readonly isMember: boolean; readonly keyRef: string },
  nowMs: number,
): CheckedApproval {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(value)) {
    throw invalid(
      "approval is { authorizationKey: true }, { userId, jwt, mfaToken? } or { userId, signature, timestamp }.",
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
    if (!hasOnlyKeys(value, ["userId", "signature", "timestamp"])) {
      throw invalid(
        "A signature approval is { userId, signature, timestamp }.",
      );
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
    const userId = memberOf(spec, quorum, value["userId"]);
    return Object.freeze({
      adapter: Object.freeze({
        signature: Object.freeze({ signature, timestamp }),
      }),
      approver: Object.freeze({ kind: "user", userId }),
    });
  }
  if (!hasOnlyKeys(value, ["userId", "jwt", "mfaToken"])) {
    throw invalid(
      "approval is { authorizationKey: true }, { userId, jwt, mfaToken? } or { userId, signature, timestamp }.",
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
  const users = validateQuorumApprovalUsers({ ...spec, keyQuorum: quorum }, [
    { userId: value["userId"], jwt: value["jwt"] },
  ]);
  return Object.freeze({
    adapter: Object.freeze({
      userJwt: users.userJwts[0] as string,
      ...(mfaToken !== undefined ? { mfaToken } : {}),
    }),
    approver: Object.freeze({
      kind: "user",
      userId: declaredMember(quorum, users.userIds[0] as string),
    }),
  });
}

/** The member as the quorum declares it (the app's own form, with or without `did:privy:`), matched canonically. */
function declaredMember(quorum: PrivyKeyQuorumOwner, userId: string): string {
  const canonical = canonicalPrivyUserId(userId);
  return (
    quorum.userIds.find((id) => canonicalPrivyUserId(id) === canonical) ??
    userId
  );
}

/** A member of `quorum`, as the quorum declares it. */
function memberOf(
  spec: ManagedSpec,
  quorum: PrivyKeyQuorumOwner,
  value: unknown,
): string {
  // The same member check a token approval gets, with a placeholder token that is never sent anywhere.
  const users = validateQuorumApprovalUsers({ ...spec, keyQuorum: quorum }, [
    { userId: value, jwt: "signature" },
  ]);
  return declaredMember(quorum, users.userIds[0] as string);
}

/**
 * After Privy counted an approval: a user's approval must show that member's own `signed_at` in Privy's answer, since
 * Privy is never told who the app says approves and checks only that the token or signature is some member's. Without
 * this, a member could relay another member's token or signature under their own `userId`, and the actor hook would
 * have authorized the wrong person. `SIGNER_PARTY_MISMATCH` otherwise (never quoting an ID). The app's own key needs no
 * check: the app chose it.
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
 * Before Privy is asked to count an approval: the named member must not have signed the intent already. Otherwise
 * {@link assertApproverSigned} would pass on that member's earlier `signed_at` while Privy counted whoever's token or
 * signature was relayed under their name. A member approves once; `STATE_CONFLICT` (nothing asked, nothing submitted)
 * otherwise. The app's own key needs no check: the app chose it.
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
