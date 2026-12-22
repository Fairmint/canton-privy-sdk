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
 * - `{ userId, signature, timestamp }`: a member's own signature of `approvalRequest(ticket)`, made in their browser
 *   (`signCantonPrivyOrganizationApproval`), so no token leaves the member's device. `timestamp` is the request's
 *   `input.timestamp`, and Privy refuses it more than 5 minutes from its clock. The signature is by a key Privy holds
 *   for the member and never exposes, so nothing can tell whose it is before Privy counts it: the actor hook judges
 *   the named `userId` (`{ kind: "user", userId, credential: "signature" }`), and after Privy counted the approval the
 *   SDK requires Privy's intent to show exactly that member newly signed. Otherwise the
 *   proposal is refused (`APPROVAL_ATTRIBUTION_MISMATCH`): a pending intent is rejected at Privy, and a transaction or
 *   party, held in the backend's replay store before the signature was relayed, is never executed through the SDK. A
 *   signers or wallet/policy change Privy applies itself once its threshold is met, so a signature approval of one
 *   that could meet it (counted from the intent read just before) is refused before relay (`INVALID_SIGNING_REQUEST`,
 *   outcome `not-submitted`): the final approval of such a change is a token or the app's key, bound to its member
 *   before relay. When Privy's answer is lost, the intent is read again and attributed the same way; a signers or
 *   wallet change it could not read again is attributed before the next approval of it through this process. When the
 *   caller aborts while the signature's request is still at Privy, the abort is thrown at once, and the approval is
 *   attributed once the request settled; until then no other approval of the intent through this process starts.
 *
 * Tokens and signatures go to Privy only, never into an error or the actor hook.
 */
export type CantonPrivyOrganizationApproval =
  | { readonly authorizationKey: true }
  | {
      /** The approving member's Privy user ID, from their verified session, never from the request body. */
      readonly userId: string;
      /** The member's Privy access token. */
      readonly jwt: string;
      /** The token of the member's completed MFA, when their account requires it. */
      readonly mfaToken?: string;
    }
  | {
      /** The approving member's Privy user ID, from their verified session, never from the request body. */
      readonly userId: string;
      /** The member's signature of `approvalRequest(ticket)`, from `signCantonPrivyOrganizationApproval`. */
      readonly signature: string;
      /** The signed request's `input.timestamp`, in Unix milliseconds, unchanged. */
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

/** The approval forms, for refusals (never quoting a value). */
const APPROVAL_FORMS =
  "approval is { authorizationKey: true }, { userId, jwt, mfaToken? } or { userId, signature, timestamp }.";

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
    throw invalid(APPROVAL_FORMS);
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
    return Object.freeze({
      adapter: Object.freeze({
        signature: Object.freeze({ signature, timestamp }),
      }),
      approver: Object.freeze({
        kind: "user",
        userId: memberOf(quorum, value["userId"]),
        credential: "signature",
      }),
    });
  }
  if (!hasOnlyKeys(value, ["userId", "jwt", "mfaToken"])) {
    throw invalid(APPROVAL_FORMS);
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
      credential: "token",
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
 * After Privy counted a token approval: Privy's answer must show the member's own `signed_at`. The token was already
 * bound to the member before Privy was asked ({@link bindApprovalCredential}); this is a second check of Privy's answer.
 * `SIGNER_PARTY_MISMATCH` otherwise (never quoting an ID). The app's own key needs no check, and a signature approval is
 * checked by {@link approvalAttribution} instead.
 */
export function assertApproverSigned(
  record: PrivyIntentRecord,
  approver: CantonPrivyOrganizationApprover,
  phase: "raw-sign" | "wallet",
): void {
  if (approver.kind !== "user" || approver.credential !== "token") {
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
  return signedUsers(record).has(canonicalPrivyUserId(userId));
}

/** Every user Privy's record shows a `signed_at` for, canonically (an intent of another type shows none). */
function signedUsers(record: PrivyIntentRecord): ReadonlySet<string> {
  const approvals = "approvals" in record ? record.approvals : [];
  return new Set(
    approvals.flatMap((entry) => entry.signedUserIds.map(canonicalPrivyUserId)),
  );
}

/**
 * After Privy counted a signature approval: whose approval it counted. A browser signature is made with a key Privy
 * holds for the member and never exposes, so it cannot be attributed before it is relayed; Privy's intent can, afterwards.
 * The users whose `signed_at` Privy shows in `after` but not in `before` (the intent as read just before this approval)
 * must be exactly the named member, compared canonically (with or without `did:privy:`): `mismatch` otherwise,
 * including when two approvals raced and more than one member is new (fail safe). The app's key and a token approval
 * (bound before relay) answer `ok`.
 */
export function approvalAttribution(
  before: PrivyIntentRecord,
  after: PrivyIntentRecord,
  approver: CantonPrivyOrganizationApprover,
): "ok" | "mismatch" {
  if (approver.kind !== "user" || approver.credential !== "signature") {
    return "ok";
  }
  const added = newlySigned(before, after);
  return added.length === 1 &&
    added[0] === canonicalPrivyUserId(approver.userId)
    ? "ok"
    : "mismatch";
}

/** The users Privy shows a `signed_at` for in `after` but not in `before`, canonically. */
export function newlySigned(
  before: PrivyIntentRecord,
  after: PrivyIntentRecord,
): readonly string[] {
  const earlier = signedUsers(before);
  return [...signedUsers(after)].filter((id) => !earlier.has(id));
}

/**
 * `APPROVAL_ATTRIBUTION_MISMATCH`: Privy counted a signature approval as someone else's than the member it named (or
 * as more than one member's). `safeContext` says what the SDK did about it, never a credential or a user ID.
 */
export function approvalAttributionMismatch(
  phase: "raw-sign" | "wallet",
  message: string,
  safeContext: Readonly<Record<string, string | number | boolean>>,
  outcome: "not-submitted" | "unknown",
): CantonPrivyError {
  return new CantonPrivyError("APPROVAL_ATTRIBUTION_MISMATCH", phase, message, {
    safeContext,
    outcome,
  });
}

/** Approvals of one intent in flight in this process, chained so each reads the intent after the previous one. */
const approvalsInFlight = new Map<string, Promise<void>>();

/**
 * Keeps the intent's serialization barrier ({@link serializeApproval}) held after the approval's own answer, until
 * `work` settled or `boundMs` elapsed, whichever is first. An approval calls it (before it returns or throws) for work
 * it hands to the background: a signature approval's Privy request still in flight when the caller aborted, and the
 * attribution that has to run once it settled.
 */
export type RetainApproval = (work: Promise<unknown>, boundMs: number) => void;

/**
 * Runs one approval of `intentId` after any other approval of it in this process has finished, so the intent read
 * before it and Privy's answer after it differ only by this approval ({@link approvalAttribution}). Approvals through
 * other processes are not serialized (the backend's replay store claims an operation once and holds no lock): a race
 * among them shows more than one new member and is refused as a mismatch, which closes the proposal (documented).
 *
 * The caller gets `run`'s answer or failure at once, but the next approval of the intent starts only once `run`
 * settled and the work it retained (`retain`) settled too, each for at most its bound ({@link heldSignatureBoundMs}):
 * an aborted signature approval whose request is still at Privy keeps every later approval of the intent through this
 * process waiting until Privy answered and the approval was attributed, so they are never counted in between. The
 * barrier is always released: work that never settles holds it only for its bound.
 */
export async function serializeApproval<T>(
  intentId: string,
  run: (retain: RetainApproval) => Promise<T>,
): Promise<T> {
  const previous = approvalsInFlight.get(intentId) ?? Promise.resolve();
  const retained: Promise<void>[] = [];
  let open = true;
  const retain: RetainApproval = (work, boundMs) => {
    const bounded = settledWithin(work, boundMs);
    // Retained after the approval settled: too late to hold the barrier, so it runs on its own.
    if (open) retained.push(bounded);
  };
  const current = previous.then(() => run(retain));
  const barrier = current
    .then(
      () => undefined,
      () => undefined,
    )
    .then(async () => {
      open = false;
      await Promise.all(retained);
    });
  approvalsInFlight.set(intentId, barrier);
  void barrier.then(() => {
    if (approvalsInFlight.get(intentId) === barrier) {
      approvalsInFlight.delete(intentId);
    }
  });
  return current;
}

/**
 * Resolves once `work` settled (fulfilled or rejected) or `boundMs` elapsed, whichever is first; never rejects. The
 * timer does not keep the process alive.
 */
export function settledWithin(
  work: Promise<unknown>,
  boundMs: number,
): Promise<void> {
  return new Promise<void>((resolve) => {
    const timer: unknown = setTimeout(resolve, Math.max(0, boundMs));
    (timer as { unref?: () => void }).unref?.();
    const done = () => {
      clearTimeout(timer as ReturnType<typeof setTimeout>);
      resolve();
    };
    work.then(done, done);
  });
}

/** Clock skew allowed between this process and Privy when bounding a held signature approval. */
const SIGNATURE_CLOCK_MARGIN_MS = 60_000;

/**
 * How long, from `nowMs`, a signature approval made at `timestamp` can still be counted by Privy: Privy refuses a
 * signature whose request timestamp is more than 5 minutes from its clock
 * ({@link PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS}), so a request still in flight after `timestamp` plus that window
 * (and a minute of clock skew) can no longer count. This bounds how long an aborted signature approval's request is
 * waited for, and so how long it holds the intent's serialization barrier ({@link serializeApproval}).
 */
export function heldSignatureBoundMs(timestamp: number, nowMs: number): number {
  return Math.max(
    0,
    timestamp +
      PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS +
      SIGNATURE_CLOCK_MARGIN_MS -
      nowMs,
  );
}

/**
 * How long the attribution of an aborted signature approval (a read of the intent, then the backend's release or close,
 * or Privy's reject) may hold the intent's serialization barrier once the request settled or its bound elapsed.
 */
export const HELD_ATTRIBUTION_GRACE_MS = 60_000;

/**
 * Before Privy is asked to count an approval: the named member must not have signed the intent already (a member
 * approves once; `STATE_CONFLICT`, nothing asked, nothing submitted, otherwise). This is not what binds a token to its
 * member: two concurrent approvals can both pass it, which is why {@link bindApprovalCredential} verifies the token
 * itself first, and why a signature's attribution is checked after Privy counted it ({@link approvalAttribution}). The
 * app's own key needs no check.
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
 * accept, or one naming another user; never quoting the token, the verifier's error or either ID. The app's key needs
 * nothing here, and a signature cannot be checked before relay (see {@link approvalAttribution}).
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
  if (
    approval.approver.kind !== "user" ||
    approval.approver.credential !== "token"
  ) {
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
