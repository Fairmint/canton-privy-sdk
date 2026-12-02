/** The signers change's ticket, key-quorum update intent, status and read-back. */

import {
  type AdapterApproval,
  approvalAttribution,
  approvalAttributionMismatch,
  assertApproverSigned,
  type CheckedApproval,
  HELD_ATTRIBUTION_GRACE_MS,
  heldSignatureBoundMs,
  newlySigned,
  readOrganizationApproval,
  type RetainApproval,
  settledWithin,
} from "./approval.js";
import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyOrganizationApprover } from "../../core/organization-types.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import {
  bytesToHex,
  requireWalletKind,
  throwIfAborted,
} from "../../provider/seam.js";
import { validateRequiredString } from "../ledger-shared.js";
import {
  assertManagedWallet,
  sameStrings,
  sameUserIds,
} from "../managed/records.js";
import type {
  ManagedWalletConfig,
  ManagedSpec,
  PrivyIntentRecord,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumUpdateIntentRecord,
  CantonPrivyServerWalletAdapter,
  PrivyServerWalletRecord,
} from "../managed/types.js";
import {
  canonicalP256Spki,
  findManagedWallet,
  raceAbortSignal,
  validateKeyQuorumOwner,
  validateManagedSpec,
} from "../managed/wallet.js";
import { signedMembers, terminal } from "./status.js";
import {
  approvalCounts,
  authorizeAtPrivy,
  callIntentAdapter,
  type IntentAdapterMethod,
  listIntents,
} from "./intent.js";
import type {
  OrganizationSignersHookInput,
  CantonPrivyOrganizationSignersOptions,
  CantonPrivyOrganizationSignersStatus,
  CantonPrivyOrganizationSignersTicket,
} from "./signers.js";

interface SignersContext {
  readonly spec: ManagedSpec & { readonly keyQuorum: PrivyKeyQuorumOwner };
  readonly adapter: CantonPrivyServerWalletAdapter;
  readonly authorizeActor: CantonPrivyOrganizationSignersOptions["authorizeActor"];
  readonly now: () => number;
}

/** The wallet (it must have `keyQuorum`) and the adapter's methods, checked before Privy is asked anything. */
export function organizationSpec(
  wallet: ManagedWalletConfig,
  methods: readonly IntentAdapterMethod[],
): SignersContext["spec"] {
  const spec = validateManagedSpec(wallet);
  if (spec.keyQuorum === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "An organization operation needs a wallet with keyQuorum.",
    );
  }
  const missing = methods.filter(
    (method) => typeof spec.privy[method] !== "function",
  );
  if (missing.length > 0) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `wallet.privy must implement ${missing.join(", ")}.`,
    );
  }
  return spec as SignersContext["spec"];
}

export function openSigners(
  options: CantonPrivyOrganizationSignersOptions,
  methods: readonly IntentAdapterMethod[],
): SignersContext {
  requireWalletKind(options.wallet, "server");
  const spec = organizationSpec(options.wallet, methods);
  if (typeof options.authorizeActor !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "authorizeActor is required: the app's own decision who may change the organization's signers.",
    );
  }
  return {
    spec,
    adapter: spec.privy,
    authorizeActor: options.authorizeActor,
    now: options.now ?? Date.now,
  };
}

/** The app's `authorizeActor`: exactly true, or `MANAGED_POLICY_DENIED` (its own error is not carried). */
export async function authorizeSignersActor(
  ctx: SignersContext,
  input: OrganizationSignersHookInput,
  signal: AbortSignal | undefined,
): Promise<void> {
  const denied = () =>
    new CantonPrivyError(
      "MANAGED_POLICY_DENIED",
      "policy",
      "The caller may not change this organization's signers.",
      { safeContext: { action: input.action } },
    );
  throwIfAborted(signal, "policy");
  let allowed: unknown;
  try {
    allowed = await raceAbortSignal(
      () =>
        ctx.authorizeActor(
          Object.freeze({ ...input }),
          signal ? { signal } : {},
        ),
      signal,
      "policy",
    );
  } catch {
    throwIfAborted(signal, "policy");
    throw denied();
  }
  throwIfAborted(signal, "policy");
  if (allowed !== true) throw denied();
}

/**
 * A stored signers ticket, checked again: its shape, both quorums (valid, the declared quorum ID, and different), and,
 * when `declared` is true, that the app's declaration is `from` or `to` (`STATE_CONFLICT` otherwise).
 */
export function parseSignersTicket(
  value: unknown,
  ctx: SignersContext,
  declared: boolean,
): CantonPrivyOrganizationSignersTicket {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "version",
      "kind",
      "walletId",
      "intentId",
      "from",
      "to",
    ]) ||
    value["version"] !== 1 ||
    value["kind"] !== "signers"
  ) {
    throw invalid("The organization signers ticket is invalid.");
  }
  const walletId = validateRequiredString(value["walletId"], "ticket.walletId");
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  const from = validateKeyQuorumOwner(value["from"], "ticket.from");
  const to = validateKeyQuorumOwner(value["to"], "ticket.to");
  const declaration = ctx.spec.keyQuorum;
  if (
    from.keyQuorumId !== declaration.keyQuorumId ||
    to.keyQuorumId !== declaration.keyQuorumId
  ) {
    throw invalid("The organization signers ticket names another key quorum.");
  }
  if (sameQuorum(from, to)) {
    throw invalid("The organization signers ticket changes nothing.");
  }
  if (
    declared &&
    !sameQuorum(declaration, from) &&
    !sameQuorum(declaration, to)
  ) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "The wallet's declared signers are neither the ticket's from nor its to.",
      { safeContext: { intentId } },
    );
  }
  return Object.freeze({
    version: 1,
    kind: "signers",
    walletId,
    intentId,
    from,
    to,
  });
}

/**
 * One approval of a signers change: the app's key, a member of `from` with a JWT (and MFA token), or a member of `from`
 * with a signature made within Privy's window (never quoted). A JWT is bound to its member by `bindApprovalCredential`,
 * a signature checked against Privy's answer once counted (`approvalAttribution`).
 */
export function readSignersApproval(
  ctx: Pick<SignersContext, "spec" | "now">,
  from: PrivyKeyQuorumOwner,
  value: unknown,
): { readonly authorizationKey: true } | CheckedApproval {
  if (
    isRecord(value) &&
    hasOnlyKeys(value, ["authorizationKey"]) &&
    value["authorizationKey"] === true
  ) {
    return { authorizationKey: true };
  }
  // The app's key is checked against the wallet Privy holds, once it is read; here only users and signatures are.
  const checked = readOrganizationApproval(
    from,
    value,
    { isMember: false, keyRef: "" },
    ctx.now(),
  );
  if (checked.approver.kind === "authorization-key") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "approval.authorizationKey must be true.",
    );
  }
  return checked;
}

/**
 * Refuses a signers change or a wallet or policy change after Privy counted a signature approval as another member's
 * than the one it named (`approvalAttribution`). A still-pending intent is rejected at Privy (best effort: a failing
 * reject is tolerated, and the refusal stands). Privy applies these changes itself when the threshold is met; a
 * signature that could meet it is never relayed ({@link refuseFinalSignatureApproval}), so this answers a pending
 * intent. Only an approval counted meanwhile outside this process (another instance, or a member at Privy directly)
 * can make a relayed signature the final one: then the change was already applied, which the SDK cannot undo and says
 * (`intentStatus` `executed`, outcome `unknown`); review the signers, and resume the ticket to adopt what Privy holds. Throws `APPROVAL_ATTRIBUTION_MISMATCH`, outcome `not-submitted` only once Privy reports the intent rejected;
 * `safeContext` never carries a credential or a user ID. The reject runs detached from the caller's signal. While it
 * has not succeeded, the intent is remembered in this process: every later approval of it through this process is
 * refused the same way, after trying the reject again, so no correct approval is counted on top of the misattributed
 * one (`approve` requires the adapter's `rejectIntent`). Another process does not know: the error tells the app to
 * reject the intent itself.
 */
export async function refuseMisattributedWalletApproval(
  ctx: Pick<SignersContext, "spec" | "adapter">,
  intentId: string,
  record: PrivyIntentRecord,
  subject: "signers change" | "change",
): Promise<never> {
  let status = record.status;
  if (status === "pending" && typeof ctx.adapter.rejectIntent === "function") {
    try {
      const answer = await callIntentAdapter(
        () => ctx.adapter.rejectIntent!.call(ctx.spec.privy, { intentId }),
        undefined,
        "Privy could not reject the intent.",
        "wallet",
      );
      if (answer.intentId === intentId) status = answer.status;
    } catch {
      // Tolerated: the refusal stands either way, and the intent stays remembered below.
    }
  }
  if (status === "pending") {
    unrejectedMismatches.add(intentId);
  } else {
    unrejectedMismatches.delete(intentId);
  }
  const rejected = status === "rejected";
  throw approvalAttributionMismatch(
    "wallet",
    rejected
      ? `Privy counted this signature approval as another member's than the one it named, so the ${subject} was rejected at Privy and never applied.`
      : status === "pending"
        ? `Privy counted this signature approval as another member's than the one it named; the ${subject} could not be rejected at Privy and is still pending: reject it (further approvals of it through this process are refused).`
        : `Privy counted this signature approval as another member's than the one it named, and Privy ${status === "executed" ? "already applied" : "is applying"} the ${subject} itself: the SDK cannot undo it. Review the signers.`,
    { intentId, intentStatus: status, rejected },
    rejected ? "not-submitted" : "unknown",
  );
}

/** Intents whose misattributed signature approval this process could not reject at Privy yet. */
const unrejectedMismatches = new Set<string>();

/**
 * Signature approvals of signers and change intents this process relayed whose answer was lost and whose intent could
 * not be read again ({@link attributeLostWalletApproval}), or whose caller aborted while the request was still at Privy
 * and that are not attributed yet ({@link authorizeWalletApproval}): per intent, the intent as read just before the
 * approval and the member it named. The next approval of the intent through this process attributes it first
 * ({@link refuseUncheckedApproval}).
 */
const unattributedApprovals = new Map<
  string,
  {
    readonly before: PrivyIntentRecord;
    readonly approver: CantonPrivyOrganizationApprover;
  }
>();

/**
 * Asks Privy to count one approval of a pending signers or change intent (`before`, the intent as read just before,
 * inside the approval's serialization), and attributes a signature approval once Privy counted it: the member Privy
 * newly shows as signed must be exactly the one it named ({@link approvalAttribution}); anyone else refuses the change
 * ({@link refuseMisattributedWalletApproval}). A token approval's member must show as signed (`SIGNER_PARTY_MISMATCH`).
 *
 * A signature approval's request is not given the caller's signal, so its call settles only once the adapter's request
 * did. When Privy's answer is lost, the approval is attributed from a fresh read ({@link attributeLostWalletApproval}).
 * When the caller aborts while the request is still in flight, the abort is thrown at once (outcome `unknown`), and
 * the approval is attributed in the background only once the request settled, never before (a read that shows nobody
 * new while Privy may still count the signature proves nothing). Meanwhile it is remembered as unattributed (so the
 * next approval of the intent through this process attributes it first, {@link refuseUncheckedApproval}), and the
 * background work is retained on the intent's serialization barrier (`retain`): no other approval of the intent
 * through this process starts until the request settled and the approval was attributed, so another member's approval
 * is never counted in between. A request that never settles is waited for only until Privy can no longer count its
 * signature ({@link heldSignatureBoundMs}), and the attribution holds the barrier for at most
 * {@link HELD_ATTRIBUTION_GRACE_MS} more.
 */
export async function authorizeWalletApproval(
  ctx: Pick<SignersContext, "spec" | "adapter" | "now">,
  request: {
    readonly intentId: string;
    readonly before: PrivyIntentRecord;
    readonly approval: { readonly authorizationKey: true } | CheckedApproval;
    readonly adapter: AdapterApproval;
    readonly reread: () => Promise<PrivyIntentRecord>;
    readonly subject: "signers change" | "change";
    readonly signal: AbortSignal | undefined;
    readonly retain: RetainApproval;
  },
): Promise<PrivyIntentRecord> {
  const { intentId, before, approval, reread, subject, signal } = request;
  const approver =
    "authorizationKey" in approval ? undefined : approval.approver;
  const attributed =
    approver?.kind === "user" && approver.credential === "signature";
  let inflight: Promise<void> | undefined;
  let settled = false;
  let record: PrivyIntentRecord;
  try {
    record = await authorizeAtPrivy(signal, "wallet", async () => {
      const answer = await callIntentAdapter(
        () => {
          const call = ctx.adapter.authorizeIntent!.call(ctx.spec.privy, {
            intentId,
            ...request.adapter,
            ...(signal && !attributed ? { signal } : {}),
          });
          inflight = Promise.resolve(call).then(
            () => {
              settled = true;
            },
            () => {
              settled = true;
            },
          );
          return call;
        },
        signal,
        "Privy could not record the approval.",
        "wallet",
      );
      if (approver !== undefined) {
        assertApproverSigned(answer, approver, "wallet");
      }
      return answer;
    });
  } catch (error) {
    // The answer is lost: Privy may have counted the approval all the same. Attributed from a fresh read.
    if (approver === undefined) throw error;
    if (attributed && inflight !== undefined && !settled) {
      const bound =
        "signature" in request.adapter
          ? heldSignatureBoundMs(request.adapter.signature.timestamp, ctx.now())
          : 0;
      const entry = Object.freeze({ before, approver });
      unattributedApprovals.set(intentId, entry);
      const pending = inflight;
      request.retain(
        (async () => {
          await settledWithin(pending, bound);
          try {
            const result = await attributeRelayed(
              ctx,
              intentId,
              before,
              approver,
              reread,
              subject,
            );
            // Unread: stays remembered, attributed before the next approval of the intent through this process.
            if (result === "unread") return;
          } catch {
            // Misattributed: refused (rejected at Privy, or remembered as unrejected).
          }
          if (unattributedApprovals.get(intentId) === entry) {
            unattributedApprovals.delete(intentId);
          }
        })(),
        bound + HELD_ATTRIBUTION_GRACE_MS,
      );
      throw error;
    }
    return attributeLostWalletApproval(
      ctx,
      intentId,
      before,
      approver,
      reread,
      error,
      subject,
    );
  }
  if (
    approver !== undefined &&
    approvalAttribution(before, record, approver) === "mismatch"
  ) {
    return refuseMisattributedWalletApproval(ctx, intentId, record, subject);
  }
  return record;
}

/**
 * Reads the intent again (`reread`, detached from the caller's signal) and attributes a relayed signature approval
 * against `before`: `attributed` when Privy newly shows nobody or exactly the named member, `unread` when the intent
 * could not be read; anyone else refuses the change ({@link refuseMisattributedWalletApproval}, which throws).
 */
async function attributeRelayed(
  ctx: Pick<SignersContext, "spec" | "adapter">,
  intentId: string,
  before: PrivyIntentRecord,
  approver: CantonPrivyOrganizationApprover,
  reread: () => Promise<PrivyIntentRecord>,
  subject: "signers change" | "change",
): Promise<"attributed" | "unread"> {
  let after: PrivyIntentRecord;
  try {
    after = await reread();
  } catch {
    return "unread";
  }
  if (
    newlySigned(before, after).length === 0 ||
    approvalAttribution(before, after, approver) === "ok"
  ) {
    return "attributed";
  }
  return refuseMisattributedWalletApproval(ctx, intentId, after, subject);
}

/**
 * When Privy's answer to a signature approval of a signers or change intent is lost once its request settled (a
 * failure, or an answer that does not parse), Privy may have counted it all the same: the intent is read again with
 * `reread`, detached from the caller's signal, and the members Privy newly shows as signed against `before` (the intent
 * as read just before the approval) are attributed as when Privy answers ({@link approvalAttribution}). Nobody new, or
 * exactly the named member, throws `error` (outcome `unknown`, as every lost approval answer). Anyone else refuses the
 * change ({@link refuseMisattributedWalletApproval}: the intent is rejected while pending,
 * `APPROVAL_ATTRIBUTION_MISMATCH`). When the intent cannot be read again either, `error` is thrown (outcome `unknown`)
 * and the approval is remembered in this process as unattributed: the next approval of the intent through this process
 * attributes it first ({@link refuseUncheckedApproval}). The app's key and a token approval, bound to their member
 * before relay, throw `error` unchanged. A caller's abort while the request is still in flight is attributed in the
 * background instead ({@link authorizeWalletApproval}).
 */
export async function attributeLostWalletApproval(
  ctx: Pick<SignersContext, "spec" | "adapter">,
  intentId: string,
  before: PrivyIntentRecord,
  approver: CantonPrivyOrganizationApprover,
  reread: () => Promise<PrivyIntentRecord>,
  error: unknown,
  subject: "signers change" | "change",
): Promise<never> {
  if (approver.kind !== "user" || approver.credential !== "signature") {
    throw error;
  }
  const result = await attributeRelayed(
    ctx,
    intentId,
    before,
    approver,
    reread,
    subject,
  );
  if (result === "unread") {
    // Undecided: refused with an unknown outcome, and attributed before anything else is relayed through this process.
    unattributedApprovals.set(intentId, Object.freeze({ before, approver }));
  }
  throw error;
}

/**
 * Before an approval of a pending signers or change intent is relayed (`record`, the intent as read just now), so
 * nothing is counted on top of a misattributed approval this process knows of:
 *
 * - an approval whose answer was lost and whose intent could not be read again
 *   ({@link attributeLostWalletApproval}) is attributed now, against `record`: the members newly signed since must be
 *   nobody or exactly the member it named. Anyone else (including another member's approval counted meanwhile, which
 *   cannot be told apart: fail safe) refuses the change ({@link refuseMisattributedWalletApproval});
 * - a misattributed approval this process could not reject: the reject is tried again and the approval refused.
 *
 * In-process only: this SDK keeps no durable record of who approved a signers or change intent, and members may
 * approve at Privy directly, so a member Privy shows as signed is not otherwise required to be one this process
 * relayed. Another process does not know of these approvals; the lost approval's error (outcome `unknown`) tells the
 * app to read the change again, and reject it when in doubt.
 */
export async function refuseUncheckedApproval(
  ctx: Pick<SignersContext, "spec" | "adapter">,
  record: PrivyIntentRecord,
  subject: "signers change" | "change",
): Promise<void> {
  const unattributed = unattributedApprovals.get(record.intentId);
  if (unattributed !== undefined) {
    unattributedApprovals.delete(record.intentId);
    if (
      newlySigned(unattributed.before, record).length > 0 &&
      approvalAttribution(
        unattributed.before,
        record,
        unattributed.approver,
      ) === "mismatch"
    ) {
      await refuseMisattributedWalletApproval(
        ctx,
        record.intentId,
        record,
        subject,
      );
    }
  }
  if (!unrejectedMismatches.has(record.intentId)) return;
  await refuseMisattributedWalletApproval(
    ctx,
    record.intentId,
    record,
    subject,
  );
}

/**
 * Before a signature approval of a pending signers or change intent is relayed (`record`, the intent as read just now
 * inside the approval's serialization, `quorum` the current signers it is counted against): refuses it when it may be
 * the approval that makes the intent meet its threshold. Privy applies a signers change or a wallet or policy change
 * itself once the threshold is met, and a signature cannot be attributed to its member before Privy counts it
 * (`approvalAttribution`), so a misattributed final signature would be applied before the SDK could refuse it. A
 * token or the app's key is bound to its member before relay, so the final approval must be one of those.
 *
 * Final when the current members' approvals, counted canonically as the status counts them (every entry Privy lists,
 * nested quorums included; each member once; non-members never), plus this one reach `quorum`'s threshold; when one
 * more approval would meet any threshold Privy itself reports; or when the count cannot be determined (no approvals
 * listed, or counts that are not whole numbers). `INVALID_SIGNING_REQUEST`, outcome `not-submitted`, nothing asked of
 * Privy. Token approvals and the app's key pass unchanged.
 */
export function refuseFinalSignatureApproval(
  record: PrivyIntentRecord,
  quorum: PrivyKeyQuorumOwner,
  approval: { readonly authorizationKey: true } | CheckedApproval,
): void {
  if (
    "authorizationKey" in approval ||
    approval.approver.kind !== "user" ||
    approval.approver.credential !== "signature"
  ) {
    return;
  }
  if (!mayMeetThreshold(record, quorum)) return;
  throw new CantonPrivyError(
    "INVALID_SIGNING_REQUEST",
    "input",
    "The final approval of a signers or wallet/policy change must be a token or authorization-key approval, which the SDK binds to its member before relay: this signature approval could meet the threshold, and Privy would apply the change before the SDK could attribute it.",
    { safeContext: { intentId: record.intentId }, outcome: "not-submitted" },
  );
}

/**
 * Whether one more approval may make `record` meet its threshold (see {@link refuseFinalSignatureApproval}); true when
 * it cannot be told.
 */
export function mayMeetThreshold(
  record: PrivyIntentRecord,
  quorum: PrivyKeyQuorumOwner,
): boolean {
  const approvals = "approvals" in record ? record.approvals : [];
  if (
    approvals.length === 0 ||
    !Number.isSafeInteger(quorum.threshold) ||
    quorum.threshold < 1 ||
    approvals.some(
      ({ threshold, approved }) =>
        !Number.isSafeInteger(threshold) ||
        !Number.isSafeInteger(approved) ||
        threshold < 0 ||
        approved < 0,
    )
  ) {
    return true;
  }
  if (signedMembers(quorum, approvals) + 1 >= quorum.threshold) return true;
  // Privy's own count: an intent may execute once any quorum it lists (the owner or an additional signer) is met.
  return approvals.some(({ threshold, approved }) => approved + 1 >= threshold);
}

/** What a signers or change actor hook is told about an approval (never the token or signature). */
export function hookApprover(
  approval: { readonly authorizationKey: true } | CheckedApproval,
): CantonPrivyOrganizationApprover {
  return "authorizationKey" in approval
    ? Object.freeze({ kind: "authorization-key" as const })
    : approval.approver;
}

export async function readSignersIntent(
  ctx: SignersContext,
  ticket: CantonPrivyOrganizationSignersTicket,
  signal: AbortSignal | undefined,
): Promise<PrivyKeyQuorumUpdateIntentRecord> {
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.getIntent!.call(ctx.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent could not be read.",
    "wallet",
  );
  assertSignersIntentMatches(record, ticket);
  return record;
}

/**
 * The intent must be the ticket's change: the same ID, a key-quorum update of the ticket's quorum whose body sets
 * exactly `to` (threshold, users, keys, no nested quorums, no display name). `SIGNER_PARTY_MISMATCH` otherwise, before
 * anything is approved, rejected or adopted.
 */
export function assertSignersIntentMatches(
  record: PrivyIntentRecord,
  ticket: CantonPrivyOrganizationSignersTicket,
): asserts record is PrivyKeyQuorumUpdateIntentRecord {
  const target =
    record.intentType === "KEY_QUORUM" ? updateTarget(record) : undefined;
  if (
    record.intentType !== "KEY_QUORUM" ||
    record.intentId !== ticket.intentId ||
    target === undefined ||
    !sameQuorum(target, ticket.to)
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "wallet",
      "The Privy intent is not this key quorum's update to the ticket's signers.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
}

/**
 * The key quorum a whole-state update intent moves to (threshold, users and keys all set, no nested quorums, no display
 * name), checked as a configured quorum; undefined for any other update.
 */
export function updateTarget(
  record: PrivyKeyQuorumUpdateIntentRecord,
): PrivyKeyQuorumOwner | undefined {
  const { update } = record;
  if (
    update.threshold === undefined ||
    update.userIds === undefined ||
    update.authorizationPublicKeysDer === undefined ||
    (update.nestedKeyQuorumIds ?? []).length > 0 ||
    update.displayName !== undefined
  ) {
    return undefined;
  }
  try {
    return validateKeyQuorumOwner({
      keyQuorumId: record.keyQuorumId,
      threshold: update.threshold,
      userIds: update.userIds,
      authorizationPublicKeysDer: update.authorizationPublicKeysDer,
    });
  } catch {
    return undefined;
  }
}

/**
 * A key quorum's digest (SHA-256 hex over its ID, threshold and members, keys canonical and members sorted): what an
 * organization operation's binding token keeps of the signers it was prepared under. User IDs go in exactly as
 * declared: both digests an operation compares come from the app's own declaration (`organization.keyQuorum`), never
 * from a Privy read, and a declaration naming one user in both forms is refused, so the raw IDs are unambiguous. Keeping
 * them raw keeps the digest of every operation prepared before the `did:privy:` fix (an operation's state records it).
 */
export async function keyQuorumDigest(
  quorum: PrivyKeyQuorumOwner,
): Promise<string> {
  const canonical = JSON.stringify([
    quorum.keyQuorumId,
    quorum.threshold,
    [...quorum.userIds].sort(),
    quorum.authorizationPublicKeysDer
      .map((key) => canonicalP256Spki(key) ?? key)
      .sort(),
  ]);
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Two quorums with the same ID, threshold and members (user IDs with or without `did:privy:`, keys as canonical SPKI),
 * neither nesting quorums.
 */
export function sameQuorum(
  left: PrivyKeyQuorumOwner & {
    readonly nestedKeyQuorumIds?: readonly string[];
  },
  right: PrivyKeyQuorumOwner & {
    readonly nestedKeyQuorumIds?: readonly string[];
  },
): boolean {
  const keys = (quorum: PrivyKeyQuorumOwner) =>
    quorum.authorizationPublicKeysDer.map(
      (key) => canonicalP256Spki(key) ?? key,
    );
  return (
    left.keyQuorumId === right.keyQuorumId &&
    left.threshold === right.threshold &&
    (left.nestedKeyQuorumIds ?? []).length === 0 &&
    (right.nestedKeyQuorumIds ?? []).length === 0 &&
    sameUserIds(left.userIds, right.userIds) &&
    sameStrings(keys(left), keys(right))
  );
}

export function requireFoundWallet(
  wallet: PrivyServerWalletRecord | null,
): PrivyServerWalletRecord {
  if (wallet === null) {
    throw new CantonPrivyError(
      "MANAGED_WALLET_REQUIRES_RECOVERY",
      "wallet",
      "The organization wallet does not exist; create it first with server.organization(spec).createWallet().",
    );
  }
  return wallet;
}

export function assertSignersWallet(
  wallet: PrivyServerWalletRecord,
  ticket: CantonPrivyOrganizationSignersTicket,
): void {
  if (wallet.walletId !== ticket.walletId) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The organization signers ticket names another wallet.",
    );
  }
}

/** The status a signers change's intent stands at: pending, or executed (adopting it now), or the refusal. */
export async function signersStatus(
  ctx: SignersContext,
  ticket: CantonPrivyOrganizationSignersTicket,
  record: PrivyIntentRecord,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyOrganizationSignersStatus> {
  assertSignersIntentMatches(record, ticket);
  switch (record.status) {
    case "pending":
    case "processing":
      if (!sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "The signers change is still pending at Privy, but the wallet's declared signers are its to.",
          { safeContext: { intentId: ticket.intentId } },
        );
      }
      return Object.freeze({
        status: "pending",
        ticket,
        intentStatus: record.status,
        expiresAtMs: record.expiresAtMs,
        approvals: approvalCounts(record.approvals),
        signed: signedMembers(ticket.from, record.approvals),
        required: ticket.from.threshold,
      });
    case "rejected":
      throw terminal(
        new CantonPrivyError(
          "USER_REJECTED",
          "wallet",
          "The signers change was rejected; the signers are unchanged.",
          { safeContext: { intentId: ticket.intentId } },
        ),
      );
    case "expired":
      throw terminal(
        new CantonPrivyError(
          "SIGNING_REQUEST_EXPIRED",
          "wallet",
          "The signers change was not approved in time; the signers are unchanged.",
          { safeContext: { intentId: ticket.intentId } },
        ),
      );
    case "failed":
    case "dismissed":
      throw terminal(
        new CantonPrivyError(
          "PRIVY_SIGNING_FAILED",
          "wallet",
          `Privy ${record.status === "failed" ? "failed to apply" : "dismissed"} the signers change; the signers are unchanged.`,
          { safeContext: { intentId: ticket.intentId } },
        ),
      );
    case "executed":
      break;
  }
  const code = record.actionStatusCode;
  if (code === undefined || code < 200 || code > 299) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy reported the signers change executed without a successful update.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  const wallet = await readBackSigners(ctx, ticket, signal);
  let supersededIntentIds: readonly string[] = Object.freeze([]);
  // Adopting from the old declaration: the app has not stored `to` yet, so this is the adoption.
  if (sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
    supersededIntentIds = await supersedeIntents(
      ctx.spec,
      [wallet.walletId, ticket.to.keyQuorumId, ...ctx.spec.policyIds],
      ticket.intentId,
      record.executedAtMs,
      signal,
    );
    // Nothing the superseding raced (another update, a wallet change) may have moved Privy off `to`.
    await readBackSigners(ctx, ticket, signal);
  }
  return Object.freeze({
    status: "executed",
    ticket,
    keyQuorum: ticket.to,
    supersededIntentIds,
  });
}

/**
 * The wallet read back from Privy after its signers change executed: owned by exactly `ticket.to`, and every other check
 * as on opening. Still `from` is Privy lagging (`PRIVY_INVALID_RESPONSE`, retryable); anything else is
 * `WALLET_OWNERSHIP_MISMATCH`, never adopted.
 */
async function readBackSigners(
  ctx: SignersContext,
  ticket: CantonPrivyOrganizationSignersTicket,
  signal: AbortSignal | undefined,
): Promise<PrivyServerWalletRecord> {
  const found = await findManagedWallet(ctx.spec, signal);
  const wallet = requireFoundWallet(found.wallet);
  const owner = wallet.ownerKeyQuorum;
  if (owner !== undefined && sameQuorum(owner, ticket.to)) {
    assertManagedWallet(wallet, {
      externalId: found.externalId,
      authorizationKey: found.authorizationKey,
      policyIds: ctx.spec.policyIds,
      keyQuorum: ticket.to,
      additionalSignerIds: ctx.spec.additionalSignerIds,
    });
    assertSignersWallet(wallet, ticket);
    return wallet;
  }
  if (owner !== undefined && sameQuorum(owner, ticket.from)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy reports the signers change executed but still holds the old signers; try again.",
      { retryable: true, safeContext: { intentId: ticket.intentId } },
    );
  }
  throw new CantonPrivyError(
    "WALLET_OWNERSHIP_MISMATCH",
    "wallet",
    "The organization wallet is owned by neither the ticket's from nor its to; it is not adopted.",
    { safeContext: { intentId: ticket.intentId } },
  );
}

/**
 * Rejects at Privy every pending intent opened under the old signers on `resources` (the wallet, its key quorum and its
 * policies), but the change's own (`keepIntentId`). An intent Privy created after the change executed (`executedAtMs`,
 * Privy's own clock) was opened under the new signers and is left alone, so a resume with a stale declaration never
 * rejects a proposal made since; without `executedAtMs`, every pending intent is superseded (the safe side: proposing
 * again). A rejection Privy refuses or loses is tolerated (cleanup, not the guarantee): the intent is left out of the
 * answer and stays pending at Privy until it expires, and the sweep closes its operation.
 */
export async function supersedeIntents(
  spec: ManagedSpec,
  resources: readonly string[],
  keepIntentId: string,
  executedAtMs: number | undefined,
  signal: AbortSignal | undefined,
): Promise<readonly string[]> {
  const superseded: string[] = [];
  for (const resourceId of new Set(resources)) {
    const records = await listIntents(
      spec,
      { resourceId, status: "pending" },
      signal,
    );
    for (const record of records) {
      if (
        record.intentId === keepIntentId ||
        record.status !== "pending" ||
        (executedAtMs !== undefined && record.createdAtMs > executedAtMs)
      ) {
        continue;
      }
      // Cleanup only: an intent opened under the old signers can never execute through this SDK (the backend closes
      // an operation prepared under other signers at execute, and the sweep closes it in the replay store; the signer
      // count at execution and Privy's own refusal of a removed member's approval stand too). A reject Privy refuses
      // or loses leaves the intent pending at Privy and the adoption goes ahead.
      let answer: PrivyIntentRecord | undefined;
      try {
        answer = await callIntentAdapter(
          () =>
            spec.privy.rejectIntent!.call(spec.privy, {
              intentId: record.intentId,
              ...(signal ? { signal } : {}),
            }),
          signal,
          "Privy could not reject an intent opened under the old signers.",
          "wallet",
        );
      } catch {
        throwIfAborted(signal, "wallet");
        answer = undefined;
      }
      if (answer === undefined || answer.intentId !== record.intentId) {
        continue;
      }
      if (answer.status === "rejected") superseded.push(record.intentId);
    }
  }
  return Object.freeze(superseded);
}
