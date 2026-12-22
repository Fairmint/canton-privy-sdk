/** Organization transactions: proposed, approved by the quorum's members over time through a Privy intent, executed. */

import {
  type Cip103Command,
  type Cip103DisclosedContract,
  MAX_COMMANDS_PER_SUBMISSION,
} from "../../core/cip103-types.js";
import { CantonPrivyError } from "../../core/errors.js";
import { deriveCantonPrivyStableId } from "../../core/privy-keys.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type { CantonPrivyPreparedOperation } from "../../core/wire.js";
import {
  isBoundedIdentifier,
  isCip103CommandId,
  parseCip103Commands,
  parseCip103DisclosedContracts,
  validatePreparedOperation,
} from "../../internal/cip103.js";
import { throwIfAborted } from "../../provider/seam.js";
import {
  ORGANIZATION_MAX_TTL_MS,
  type CantonPrivyBackend,
} from "../backend/options.js";
import type { CantonPrivyOrganizationOperationKind } from "../../core/policy-types.js";
import { authorizeManagedIntent } from "../managed/seam.js";
import {
  approvalAttribution,
  newlySigned,
  assertApproverSigned,
  assertApproverUnsigned,
  bindApprovalCredential,
  type CantonPrivyOrganizationApproval,
  type CheckedApproval,
  HELD_ATTRIBUTION_GRACE_MS,
  heldSignatureBoundMs,
  readOrganizationApproval,
  type RetainApproval,
  serializeApproval,
  settledWithin,
} from "./approval.js";

export type { CantonPrivyOrganizationApproval } from "./approval.js";
import type {
  CantonPrivyServerWalletAuth,
  ManagedWalletConfig,
  PrivyRawSignIntentRecord,
} from "../managed/types.js";
import {
  assertIntentMatches,
  findReusableRawSignIntent,
  authorizeAtPrivy,
  callIntentAdapter,
  readIntent,
} from "./intent.js";
import {
  type OrganizationTransactionStatus,
  closeOrganizationOperation,
  organizationStatus,
  holdSignatureApproval,
  refuseMisattributedApproval,
  releaseHeldApproval,
} from "./status.js";
import type { CantonPrivyOrganizationTokenAction } from "./token-actions.js";
import {
  authenticateOrganizationTicket,
  type CantonPrivyOrganizationTransactionTicket,
  closedOrSubmitted,
  parseOrganizationDraft,
  parseOrganizationTicket,
} from "./ticket.js";
import { openOrganization, type OrganizationContext } from "./wallet.js";

/** What every organization call takes: the wallet (with `keyQuorum`), the party and the backend, and the caller. */
export interface CantonPrivyOrganizationOptions<TAuth> {
  /** A `server` wallet with `keyQuorum`, and an adapter with the intent methods. */
  readonly wallet: ManagedWalletConfig;
  readonly audience: string;
  /** The organization's party: its namespace must be the wallet key's fingerprint. */
  readonly partyId: string;
  readonly backend: CantonPrivyBackend<TAuth>;
  /**
   * The caller acting now (the proposer, the approving member or delegate, or the job that resumes), as the backend's
   * `policy.account` and `policy.organization.actor` see it. Never derive it from request input.
   */
  readonly auth: CantonPrivyServerWalletAuth<TAuth>;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/** The shortest approval window a proposal may ask for. */
export const MIN_ORGANIZATION_TTL_MS = 60_000;

/**
 * A prepared organization transaction with no Privy intent yet: what {@link prepareCantonPrivyOrganizationTransaction}
 * returns, to persist (with the app's own proposal row and locks) before {@link openCantonPrivyOrganizationIntent}
 * creates the intent. It holds no secret: the prepared operation is the backend's signed binding token, checked again
 * when the intent is opened. A draft that is never opened can never execute.
 */
export interface CantonPrivyOrganizationDraft {
  readonly version: 1;
  readonly walletId: string;
  readonly prepared: CantonPrivyPreparedOperation;
}

/** What a transaction proposal (`server.organization(spec).propose({ kind: "transaction" })`) takes. */
export type CantonPrivyOrganizationTransactionOptions<TAuth> =
  CantonPrivyOrganizationOptions<TAuth> & {
    /** How long the members have to approve: the prepared operation's lifetime and the intent's expiry. */
    readonly ttlMs: number;
    /** 1 to 32 Ledger API commands, in order, acting as the organization's party. */
    readonly commands: readonly Cip103Command[];
    /** Defaults to a random ID. */
    readonly commandId?: string;
    readonly disclosedContracts?: readonly Cip103DisclosedContract[];
    readonly synchronizerId?: string;
    readonly packageIdSelectionPreference?: readonly string[];
  };

/**
 * Prepares a transaction for an organization wallet's party, with no Privy write (Privy is only read, to check the wallet): backend
 * `prepare` (as an organization operation, asking `policy.organization.actor` for `propose`, with the command policy
 * as always) with a lifetime of `ttlMs`, then the wallet's policy over the exact prepared operation. Server only.
 *
 * Returns the draft to persist before {@link openCantonPrivyOrganizationIntent}. `ttlMs` is required (from 1 minute to
 * the backend's `organization.maxTtlMs`, at most 24 hours; a token-wallet command's `executeBefore` shortens it), and
 * is also the intent's expiry.
 */
export async function prepareCantonPrivyOrganizationTransaction<TAuth>(
  options: CantonPrivyOrganizationTransactionOptions<TAuth>,
): Promise<CantonPrivyOrganizationDraft> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { ttlMs } = options;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_ORGANIZATION_TTL_MS ||
    ttlMs > ORGANIZATION_MAX_TTL_MS
  ) {
    throw invalid("ttlMs must be an integer from 1 minute to 24 hours.");
  }
  const commands = parseCip103Commands(options.commands);
  if (!commands) {
    throw invalid(
      `commands must hold 1 to ${String(MAX_COMMANDS_PER_SUBMISSION)} Ledger API commands.`,
    );
  }
  const disclosedContracts =
    options.disclosedContracts === undefined
      ? []
      : parseCip103DisclosedContracts(options.disclosedContracts);
  if (!disclosedContracts) throw invalid("disclosedContracts is invalid.");
  const commandId = options.commandId ?? globalThis.crypto.randomUUID();
  if (!isCip103CommandId(commandId)) throw invalid("commandId is invalid.");
  const { synchronizerId, packageIdSelectionPreference } = options;
  if (synchronizerId !== undefined && !isBoundedIdentifier(synchronizerId)) {
    throw invalid("synchronizerId is invalid.");
  }
  if (
    packageIdSelectionPreference !== undefined &&
    (!Array.isArray(packageIdSelectionPreference) ||
      packageIdSelectionPreference.length > 100 ||
      !packageIdSelectionPreference.every(isBoundedIdentifier))
  ) {
    throw invalid(
      "packageIdSelectionPreference must be a list of package IDs.",
    );
  }
  const preference =
    packageIdSelectionPreference === undefined
      ? undefined
      : Object.freeze([...packageIdSelectionPreference]);
  // The adapter must be able to open the intent later; checked now, so a draft is never stored for a wallet that cannot.
  const org = await openOrganization(options, [
    "createRawSignIntent",
    "getIntent",
  ]);
  const preparedRaw = await org.client.call(
    "prepare",
    org.account,
    {
      commandId,
      commands,
      ...(disclosedContracts.length > 0 ? { disclosedContracts } : {}),
      ...(synchronizerId !== undefined ? { synchronizerId } : {}),
      ...(preference !== undefined
        ? { packageIdSelectionPreference: preference }
        : {}),
      organization: { ttlMs },
    },
    options.signal ? { signal: options.signal } : {},
  );
  throwIfAborted(options.signal, "raw-sign");
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = validatePreparedOperation(preparedRaw, {
      audience: org.audience,
      publicKeyDer: org.account.publicKeyDer,
      maxTtlMs: ttlMs,
      now: org.now,
      purpose: "interactive-submission",
      requestId: commandId,
      partyId: org.account.partyId,
    });
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The backend returned a different operation; nothing was submitted.",
      { cause },
    );
  }
  const { bindingToken: _bindingToken, ...shown } = prepared;
  // The wallet's policy judges the exact prepared operation, as for a server wallet's signature.
  await authorizeManagedIntent(
    org.spec,
    Object.freeze({
      kind: "transaction",
      partyId: org.account.partyId,
      commandId,
      commands,
      disclosedContracts,
      ...(synchronizerId !== undefined ? { synchronizerId } : {}),
      ...(preference !== undefined
        ? { packageIdSelectionPreference: preference }
        : {}),
      prepared: Object.freeze(shown),
    } as const),
    options.signal,
  );
  return Object.freeze({
    version: 1,
    walletId: org.wallet.walletId,
    prepared,
  });
}

/** The options of {@link openCantonPrivyOrganizationIntent}. */
export type OpenCantonPrivyOrganizationIntentOptions<TAuth> =
  CantonPrivyOrganizationOptions<TAuth> & {
    readonly draft: CantonPrivyOrganizationDraft;
    /** The token action the draft was proposed as, written into the ticket (see its `action`). */
    readonly action?: CantonPrivyOrganizationTokenAction;
  };

/**
 * Opens the Privy raw-sign intent for a stored draft (from {@link prepareCantonPrivyOrganizationTransaction}), which
 * the quorum's members then approve in their own time (Privy's dashboard, or
 * `server.organization(spec).approve()`). Server only; any instance holding the backend's secret can open
 * any draft.
 *
 * The draft is checked first, as a ticket is: its wallet, party, key and audience, then the backend authenticates its
 * binding token and the draft must hold exactly that operation (`SIGNER_PARTY_MISMATCH` otherwise). An operation that
 * already expired is `SIGNING_REQUEST_EXPIRED`, and one already closed or submitted -32002, both before Privy is asked.
 * Returns `pending` with the ticket to store (or `executed`, should the intent come back signed).
 *
 * Privy offers no idempotency key for intents. Opening the same draft again answers with the intent already open for it
 * when the adapter can list intents (`listIntentPage`) and Privy lists one still pending, over exactly the prepared hash,
 * with the same expiry (within 30 seconds) and opened under the organization's current signers; otherwise a second
 * intent is opened. Both would sign the same operation, which executes at most once, but approvals may be split between
 * them, so open a draft once and store the ticket.
 */
export async function openCantonPrivyOrganizationIntent<TAuth>(
  options: OpenCantonPrivyOrganizationIntentOptions<TAuth>,
): Promise<OrganizationTransactionStatus> {
  const org = await openOrganization(options, [
    "createRawSignIntent",
    "getIntent",
  ]);
  const stored = parseOrganizationDraft(options.draft, org);
  // `inspect` asks no one (the proposal was authorized at prepare) and reports an operation already claimed (-32002).
  const {
    ticket: { prepared },
  } = await authenticateOrganizationTicket(
    org,
    stored,
    "inspect",
    options.signal,
  );
  if (org.now() >= Date.parse(prepared.expiresAt)) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "raw-sign",
      "The organization's draft expired before its intent was opened; nothing was submitted, and it can no longer be.",
    );
  }
  // A retry answers with the intent already open for this exact signature, under the current signers, when Privy
  // lists one (see findReusableRawSignIntent); otherwise a new intent, as before.
  const reused = await findReusableRawSignIntent(
    org.spec,
    {
      walletId: org.wallet.walletId,
      payloadHex: prepared.payloadHex,
      expiresAtMs: Date.parse(prepared.expiresAt),
      quorum: org.spec.keyQuorum,
      expiresAfterMs: org.now(),
    },
    options.signal,
  );
  const record =
    reused ??
    (await callIntentAdapter(
      () =>
        org.adapter.createRawSignIntent!.call(org.spec.privy, {
          walletId: org.wallet.walletId,
          payloadHex: prepared.payloadHex,
          expiresAtMs: Date.parse(prepared.expiresAt),
          idempotencyKey: deriveCantonPrivyStableId("privy_raw_sign_intent", [
            org.wallet.walletId,
            prepared.operationId,
            org.spec.policyId,
            prepared.payloadHex,
            prepared.expiresAt,
          ]),
          ...(options.signal ? { signal: options.signal } : {}),
        }),
      options.signal,
      "The Privy intent could not be created.",
    ));
  const ticket: CantonPrivyOrganizationTransactionTicket = Object.freeze({
    version: 1,
    kind: "transaction",
    walletId: org.wallet.walletId,
    intentId: record.intentId,
    ...(options.action !== undefined ? { action: options.action } : {}),
    prepared,
  });
  return organizationStatus(org, ticket, record, options.signal);
}

/** The options of {@link resumeCantonPrivyOrganizationTransaction} (`server.organization(spec).status()`). */
export type ResumeCantonPrivyOrganizationTransactionOptions<TAuth> =
  CantonPrivyOrganizationOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationTransactionTicket;
  };

/**
 * Reads the organization's transaction from Privy and, once the quorum approved it and Privy signed it, executes it:
 * the signature is verified against the party's key over the exact prepared hash, then backend `execute` (asking
 * `policy.organization.actor` for `execute`) submits the prepared transaction the binding token carries, once. The
 * execute names the operation an organization's, so a ticket built from a plain `prepare` is refused (-32602,
 * `submitted: false`) and never skips the hook; a ticket whose payload was swapped executes nothing, since the backend
 * verifies Privy's signature against the payload its binding token authenticates.
 * Server only; any instance holding the backend's secret can resume any ticket.
 *
 * Returns `pending` until then, or `executed`. Throws `USER_REJECTED` when the intent was rejected,
 * `SIGNING_REQUEST_EXPIRED` when it (or the prepared operation) expired unsigned, `PRIVY_POLICY_DENIED` when Privy's
 * policy for the wallet refused the signature (the intent `failed` with HTTP 400), and `PRIVY_SIGNING_FAILED` when Privy
 * otherwise failed or dismissed it: none of these submitted anything, so the organization may propose again. Once executed, a
 * second resume is the backend's -32002 (already submitted): look the command up by `ticket.prepared.requestId`.
 *
 * An intent signed with approvals the wallet's current signers do not meet (its signers changed since it was
 * proposed), or prepared under signers the backend's `organization.keyQuorum` no longer declares, is never submitted:
 * the backend closes its operation, and only that first claim answers `STATE_CONFLICT` (nothing submitted, propose it
 * again). An operation already claimed (it executed before the change, its answer lost) is -32002 instead.
 */
export async function resumeCantonPrivyOrganizationTransaction<TAuth>(
  options: ResumeCantonPrivyOrganizationTransactionOptions<TAuth>,
): Promise<OrganizationTransactionStatus> {
  const org = await openOrganization(options, ["getIntent"]);
  // The operation as the binding token authenticates it (expired or not): every later decision reads it, never the
  // ticket's own fields.
  const { ticket } = await authenticateOrganizationTicket(
    org,
    parseOrganizationTicket(options.ticket, org),
    "inspect",
    options.signal,
  );
  const record = await readIntent(org, ticket, options.signal);
  return organizationStatus(org, ticket, record, options.signal);
}

/** The options of {@link approveCantonPrivyOrganizationTransaction} (`server.organization(spec).approve()`). */
export type ApproveCantonPrivyOrganizationTransactionOptions<TAuth> =
  CantonPrivyOrganizationOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationTransactionTicket;
    readonly approval: CantonPrivyOrganizationApproval;
  };

/**
 * One member's approval of a proposed transaction, then {@link resumeCantonPrivyOrganizationTransaction}'s answer (so
 * the approval that meets the threshold also executes it). The backend's `policy.organization.actor` must allow
 * `approve` for `auth` first, and returns the operation the ticket's binding token authenticates: the ticket must hold
 * exactly that operation (`SIGNER_PARTY_MISMATCH` otherwise), and the intent is read and checked against it (wallet and
 * exact hash) before Privy is asked to count the approval. An intent that ended unsigned closes the operation, which
 * asks the hook for `close` while the operation has not expired. Server only.
 *
 * `approval` is the app's own key (`{ authorizationKey: true }`, only when it is a quorum member), a member's Privy
 * access token (`{ userId, jwt, mfaToken? }`, verified locally to name `userId` before the actor hook or Privy is asked:
 * `INVALID_SIGNING_REQUEST`, outcome `not-submitted`, otherwise) or a member's signature of `approvalRequest(ticket)`
 * (`{ userId, signature, timestamp }`). Privy checks the token or signature is a member's; for a token the SDK also
 * requires Privy's answer to show the named member signed (`SIGNER_PARTY_MISMATCH`, outcome `unknown`). A signature
 * cannot be attributed before it is relayed, so the backend holds the operation first (no execute anywhere until the
 * SDK decided), and after Privy counted it the SDK requires that exactly the named member newly signed; otherwise the
 * intent is rejected while pending, the mismatch recorded, the operation closed and `APPROVAL_ATTRIBUTION_MISMATCH`
 * thrown, and the transaction is never executed through the SDK, even when that approval met the threshold. The actor
 * hook is told whose approval it is (`approver`: `authorization-key`, or `user` with its `userId` and `credential`).
 * Tokens and signatures go to the adapter only.
 */
export async function approveCantonPrivyOrganizationTransaction<TAuth>(
  options: ApproveCantonPrivyOrganizationTransactionOptions<TAuth>,
): Promise<OrganizationTransactionStatus> {
  const org = await openOrganization(options, ["getIntent", "authorizeIntent"]);
  const stored = parseOrganizationTicket(options.ticket, org);
  const approver = readApprover(org, options.approval);
  await bindApprovalCredential(
    org.adapter,
    org.spec.privy,
    approver,
    options.signal,
  );
  const { ticket } = await authenticateOrganizationTicket(
    org,
    stored,
    "approve",
    options.signal,
    "transaction",
    approver.approver,
  );
  // Read first: the member approves exactly this wallet's intent for exactly the authenticated hash, never another.
  // One approval of the intent at a time in this process, so Privy's answer differs from this read by it alone.
  const record = await serializeApproval(ticket.intentId, async (retain) => {
    const current = await readIntent(org, ticket, options.signal);
    if (current.status !== "pending") return current;
    assertApproverUnsigned(current, approver.approver);
    return authorizeIntentFor(
      org,
      ticket,
      approver,
      current,
      "transaction",
      options.signal,
      retain,
    );
  });
  return organizationStatus(org, ticket, record, options.signal);
}

/** Checks an approval of the organization's proposal before anything is asked (see {@link readOrganizationApproval}). */
export function readApprover(
  org: OrganizationContext,
  value: unknown,
): CheckedApproval {
  return readOrganizationApproval(
    org.spec.keyQuorum,
    value,
    { isMember: org.appKeyIsQuorumMember, keyRef: org.authorizationKeyRef },
    org.now(),
  );
}

/**
 * Asks Privy to count one approval of the ticket's intent, and checks the intent it answers with: a token approval's
 * member must show as signed (`SIGNER_PARTY_MISMATCH`). A signature approval is held at the backend first
 * ({@link holdSignatureApproval}: the operation cannot execute or allocate anywhere meanwhile), and its member must be
 * exactly who Privy newly counted against `before`, the intent as read just before. Then the hold is released; else
 * the proposal is refused and closed ({@link refuseMisattributedApproval}, `APPROVAL_ATTRIBUTION_MISMATCH`), and the
 * operation never executes through the SDK. When Privy's answer is lost, the intent is read again, detached from the
 * caller's signal, and decided the same way (nobody new counted releases the hold too), but only once the adapter's
 * request settled: a held approval's request is not given the caller's signal, and when the caller aborts while it is
 * still in flight the abort is thrown at once and the hold is decided in the background after it settled (never
 * before, so an approval Privy counts late is still attributed). That background work is retained on the intent's
 * serialization barrier (`retain`, {@link serializeApproval}): no other approval of the intent through this process
 * starts until the request settled and the hold was decided, so two approvals are never counted in between and a
 * legitimate approval never closes the proposal as misattributed. A request that never settles is waited for only
 * until Privy can no longer count its signature ({@link heldSignatureBoundMs}: its timestamp plus Privy's 5-minute
 * window and a minute of skew), then the hold is decided from a fresh read; the decision holds the barrier for at most
 * {@link HELD_ATTRIBUTION_GRACE_MS} more. If the intent cannot be read, the hold stays and the operation cannot execute
 * until it expires.
 */
export async function authorizeIntentFor(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  approval: CheckedApproval,
  before: PrivyRawSignIntentRecord,
  kind: CantonPrivyOrganizationOperationKind,
  signal: AbortSignal | undefined,
  retain: RetainApproval,
): Promise<PrivyRawSignIntentRecord> {
  const { approver } = approval;
  const held =
    approver.kind === "user" && approver.credential === "signature"
      ? await holdSignatureApproval(org, ticket, approver.userId, kind, signal)
      : undefined;
  // A held signature approval's request is not given the caller's signal: its call settles only once the adapter's
  // request did, so the attribution below is read after Privy answered, never while it may still count the approval.
  let inflight: Promise<unknown> | undefined;
  let settled = false;
  let record: PrivyRawSignIntentRecord;
  try {
    record = await authorizeAtPrivy(signal, "raw-sign", async () => {
      const record = await callIntentAdapter(
        () => {
          const call = org.adapter.authorizeIntent!.call(org.spec.privy, {
            intentId: ticket.intentId,
            ...approval.adapter,
            ...(signal && held === undefined ? { signal } : {}),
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
      );
      assertIntentMatches(record, org, ticket);
      assertApproverSigned(record, approver, "raw-sign");
      return record;
    });
  } catch (error) {
    if (held === undefined) throw error;
    // Decides the hold from a fresh read once the request settled: released when Privy counted exactly the named
    // member or nobody, refused and closed when it counted someone else (that throws), undecided when unreadable.
    // A request that never settles is waited for only until Privy can no longer count the signature.
    const bound =
      "signature" in approval.adapter
        ? heldSignatureBoundMs(approval.adapter.signature.timestamp, org.now())
        : 0;
    const decide = async (): Promise<void> => {
      if (inflight !== undefined) await settledWithin(inflight, bound);
      let after: PrivyRawSignIntentRecord;
      try {
        after = await readIntent(org, ticket, undefined);
      } catch {
        // Undecided: the hold stays, so the operation cannot execute until it expires.
        return;
      }
      const added = newlySigned(before, after);
      if (
        added.length === 0 ||
        approvalAttribution(before, after, approver) === "ok"
      ) {
        await releaseHeldApproval(org, ticket, held, kind);
        return;
      }
      await refuseMisattributedApproval(org, ticket, after, held, kind);
    };
    if (inflight !== undefined && !settled) {
      // The caller gave up while the request may still be at Privy: the hold is decided only once it settled, in the
      // background, and the abort is thrown now. Until then nothing can execute or allocate the operation, and no other
      // approval of the intent through this process starts (the decision is retained on the serialization barrier).
      retain(
        decide().catch(() => undefined),
        bound + HELD_ATTRIBUTION_GRACE_MS,
      );
      throw error;
    }
    await decide();
    throw error;
  }
  if (held === undefined) return record;
  if (approvalAttribution(before, record, approver) === "mismatch") {
    return refuseMisattributedApproval(org, ticket, record, held, kind);
  }
  await releaseHeldApproval(org, ticket, held, kind);
  return record;
}

/** The options of `server.organization(spec).reject()`. */
export type RejectCantonPrivyOrganizationTransactionOptions<TAuth> =
  CantonPrivyOrganizationOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationTransactionTicket;
  };

/**
 * Rejects a proposed transaction at Privy, so it can never be signed, and closes the operation at the backend, so it can
 * never be executed either. -32002 (outcome unknown) when the intent was already signed, or the operation was already
 * closed or submitted; a dangling `pending` intent of such an operation is still rejected at Privy first. The backend's `policy.organization.actor` must
 * allow `reject` for `auth` first (and `close`, to close the operation once Privy rejected the intent), the ticket must hold exactly the operation its binding token authenticates, and the
 * intent must be that operation's (wallet and exact hash). Server only.
 */
export async function rejectCantonPrivyOrganizationTransaction<TAuth>(
  options: RejectCantonPrivyOrganizationTransactionOptions<TAuth>,
): Promise<void> {
  const org = await openOrganization(options, ["getIntent", "rejectIntent"]);
  const { ticket, claimed } = await authenticateOrganizationTicket(
    org,
    parseOrganizationTicket(options.ticket, org),
    "reject",
    options.signal,
  );
  await rejectAuthenticated(
    org,
    ticket,
    claimed,
    options.signal,
    "transaction",
  );
}

/**
 * Rejects an authenticated ticket's intent at Privy and closes its operation at the backend (see
 * `server.organization(spec).reject()`).
 */
export async function rejectAuthenticated(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  claimed: boolean,
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<void> {
  const { operationId } = ticket.prepared;
  const current = await readIntent(org, ticket, signal);
  // Signed: the transaction may have been submitted, whatever the store can tell. Never a plain conflict.
  if (current.status === "executed") throw signedAlready(operationId);
  if (current.status === "rejected") {
    if (claimed) throw closedOrSubmitted(operationId);
    await closeOrganizationOperation(org, ticket, current, signal, kind);
    return;
  }
  if (current.status !== "pending") {
    if (claimed) throw closedOrSubmitted(operationId);
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `The Privy intent is ${current.status} and can no longer be rejected.`,
    );
  }
  const record = await callIntentAdapter(
    () =>
      org.adapter.rejectIntent!.call(org.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy could not reject the intent.",
  );
  assertIntentMatches(record, org, ticket);
  if (record.status === "executed") throw signedAlready(operationId);
  if (record.status !== "rejected") {
    // Closed or submitted already: -32002 whatever Privy now reports, never a plain conflict.
    if (claimed) throw closedOrSubmitted(operationId);
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `The Privy intent is ${record.status} and was not rejected.`,
    );
  }
  // A dangling intent of an operation already closed or submitted is rejected all the same, and the answer is -32002.
  if (claimed) throw closedOrSubmitted(operationId);
  // Closed too, so no other signature of the same payload (a duplicate intent) can execute it.
  await closeOrganizationOperation(org, ticket, record, signal, kind);
}

/** -32002 for a rejection that found the intent already signed: the transaction may have been submitted. */
function signedAlready(operationId: string): CantonProviderError {
  return new CantonProviderError(
    CODES.resourceUnavailable,
    "The Privy intent was already signed, so the transaction may have been submitted; its outcome is unknown.",
    { operationId },
  );
}
