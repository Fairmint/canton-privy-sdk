/**
 * `server.organization(spec)`: an organization (a server wallet owned by a Privy key quorum) bound to the server that
 * created it. One `propose` for every kind of proposal (a transaction, the organization's party, a change of its
 * signers, a change of its wallet's owner, additional signers or policies, a message), one `status`, `approve` and
 * `reject` for every ticket, and the terminal states returned, not thrown. Every
 * method throws only `CantonPrivyError`.
 */

import {
  parsePartyId,
  readPartyNamespace,
} from "@fairmint/canton-protocol/party";
import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "../../core/cip103-types.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorCode,
} from "../../core/errors.js";
import type { CantonPrivyOrganizationSignerSet } from "../../core/organization-types.js";
import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import type { PrivyAuthorizationRequest } from "../../core/wire-organization.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES,
  toCantonPrivyError,
  withCantonPrivyErrors,
} from "../../core/rpc-errors.js";
import type {
  CantonTokenAction,
  CantonTokenActionRequest,
} from "../../core/token-actions.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { bindingTokenState } from "../../internal/organization-ticket.js";
import {
  parseCantonTokenCommand,
  targetsCantonToken,
} from "@fairmint/canton-protocol/token-standard";
import type { BackendContext } from "../backend/context.js";
import { bindServerWallet, inProcessBackend } from "../managed/facade.js";
import { findManagedWallet, resolveManagedAuth } from "../managed/wallet.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../../internal/keys.js";
import type {
  CantonPrivyOrganizationWalletSpec,
  CantonPrivyServerWalletAuth,
  PrivyKeyQuorumOwner,
} from "../managed/types.js";
import type { CantonPrivyOrganizationApproval } from "./approval.js";
import {
  approveCantonPrivyOrganizationChange,
  type CantonPrivyOrganizationChange,
  type OrganizationChangeHookInput,
  type CantonPrivyOrganizationChangeStatus,
  type CantonPrivyOrganizationChangeTicket,
  changeApprovalRequest,
  ORGANIZATION_CHANGE_MAX_TTL_MS,
  proposeCantonPrivyOrganizationChange,
  recoverCantonPrivyOrganizationChanges,
  rejectCantonPrivyOrganizationChange,
  resumeCantonPrivyOrganizationChange,
} from "./change.js";
import {
  approveOrganizationMessage,
  ORGANIZATION_MESSAGE_MAX_TTL_MS,
  type OrganizationMessageActor,
  type OrganizationMessageStatus,
  proposeOrganizationMessage,
  rejectOrganizationMessage,
  resumeOrganizationMessage,
} from "./message.js";
import {
  approveCantonPrivyOrganizationParty,
  type CantonPrivyOrganizationPartyStatus,
  type CantonPrivyOrganizationPartyTicket,
  openOrganizationParty,
  proposeCantonPrivyOrganizationParty,
  rejectCantonPrivyOrganizationParty,
  resumeCantonPrivyOrganizationParty,
} from "./party.js";
import {
  checkOrganizationSubmission,
  organizationDeadline,
} from "./proposal.js";
import {
  openSigners,
  organizationSpec,
  parseSignersTicket,
} from "./signers-intent.js";
import {
  type CantonPrivyOrganizationIntentPage,
  type CantonPrivyOrganizationListIntentsOptions,
  closeStaleProposal,
  listOrganizationIntents,
  operationApprovalRequest,
  preparedUnderOtherSigners,
  signersApprovalRequest,
} from "./sweep.js";
import {
  approveCantonPrivyOrganizationSigners,
  type OrganizationSignersHookInput,
  type CantonPrivyOrganizationSignersStatus,
  type CantonPrivyOrganizationSignersTicket,
  ORGANIZATION_SIGNERS_MAX_TTL_MS,
  proposeCantonPrivyOrganizationSigners,
  recoverCantonPrivyOrganizationSigners,
  rejectCantonPrivyOrganizationSigners,
  resumeCantonPrivyOrganizationSigners,
} from "./signers.js";
import {
  isTerminalError,
  type OrganizationTransactionStatus,
} from "./status.js";
import {
  isClaimedError,
  organizationTicketKind,
  parseOrganizationTicket,
  type CantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationTransactionTicket,
} from "./ticket.js";
import type { IntentAdapterMethod } from "./intent.js";
import {
  isOrganizationTokenAction,
  ORGANIZATION_TOKEN_ACTIONS,
  type CantonPrivyOrganizationTokenAction,
} from "./token-actions.js";
import {
  approveCantonPrivyOrganizationTransaction,
  assertOrganizationTransactionUnclaimed,
  openCantonPrivyOrganizationIntent,
  prepareCantonPrivyOrganizationTransaction,
  rejectCantonPrivyOrganizationTransaction,
  resumeCantonPrivyOrganizationTransaction,
} from "./transaction.js";
import {
  type CantonPrivyOrganizationWallet,
  createCantonPrivyOrganizationWallet,
  openOrganization,
} from "./wallet.js";

/**
 * What `server.organization` takes: the organization's wallet and, once it was allocated, its party; the token actions
 * it may take; and who is acting now. Every call is judged by the server's `policy.organization.actor` (signers and
 * change proposals included, with their `from` and `to`): the app's signer policy goes there.
 */
export interface CantonPrivyOrganizationSpec<TCaller = unknown> {
  /** The organization's wallet, with `keyQuorum`: its signers as the app declares them now. */
  readonly wallet: CantonPrivyOrganizationWalletSpec;
  /** The organization's party (its namespace is the wallet key's fingerprint). Transactions need it. */
  readonly partyId?: string;
  /**
   * The token actions the organization may propose (default {@link ORGANIZATION_TOKEN_ACTIONS}, every CNTN action and
   * `lock.release`). An action proposal outside the list is `POLICY_DENIED`, and a proposal whose action left the list
   * since is refused before it executes. An allocation (`allocation.allocate`, `allocation.withdraw`)
   * is allowed only when named here, and the wallet's and the server's policies must allow it too:
   * pass `cantonPrivyOrganizationTokenActions(...).actions`, whose policies ask the app's rule about each one.
   */
  readonly actions?: readonly CantonTokenAction[];
  /**
   * The caller acting now (the proposer, the approving member or delegate, or the job that resumes), as the server's
   * `policy.account` and `policy.organization.actor` see it, or a function of the account that returns it (which needs
   * `partyId` for a signers or change call). Never derive it from request input. Required by every call that asks the
   * actor hook (every one but `createWallet`, `deadline`, `listIntents`, the recover calls and `approvalRequest`), and
   * by a transaction or party `approvalRequest`, which reads the operation from the backend as the caller. A signers or
   * change `approvalRequest` needs none.
   */
  readonly auth?: CantonPrivyServerWalletAuth<TCaller>;
}

/** What every organization call may take besides its own input. */
export interface CantonPrivyOrganizationCallOptions {
  /** Aborts the call. What already reached Privy or the ledger is not undone: read `status` again. */
  readonly signal?: AbortSignal;
}

/** The signers an organization moves to: its whole end state (the key quorum's ID stays the same). */
export interface CantonPrivyOrganizationSignersTarget {
  /** Privy user IDs (with or without `did:privy:`). */
  readonly userIds: readonly string[];
  /** P-256 authorization keys, SPKI DER base64 (the app's own key, when it stays a member). */
  readonly publicKeysDer?: readonly string[];
  /** How many members must approve each signature, from 1 to the member count. */
  readonly threshold: number;
}

/**
 * What {@link CantonPrivyOrganization.propose} takes, by `kind`:
 *
 * - `transaction` with `action`: a token action (a {@link CantonTokenActionRequest}, no template IDs) and the one
 *   command the app's builder made for it (node-sdk, wallet-sdk, or any other). The command must be exactly that action
 *   for the organization's party (`SUBMISSION_MISMATCH` otherwise) and the action one of the declared ones
 *   (`POLICY_DENIED`); the approval window follows the action's deadline (see {@link CantonPrivyOrganization.deadline}).
 * - `transaction` without `action`: a raw submission of up to `MAX_COMMANDS_PER_SUBMISSION` commands (one transaction:
 *   all execute or none), judged by the server's command policy only, at prepare and again at execute; a CNTN token
 *   command among them is refused
 *   (`POLICY_DENIED` when undeclared, else `SUBMISSION_MISMATCH`): propose it as its action, on its own. A declared
 *   allocation has no `action`: it is proposed here, as the submission's only command.
 * - `party`: the organization's party (`partyHint` defaults to the spec's `partyId`'s).
 * - `signers`: a change of the signers to `to` (users, keys and threshold), approved by the current signers. The server's
 *   `policy.organization.actor` judges it (`kind: "signers"`, with `from` and `to`): the app's signer policy. A single
 *   signer is discouraged (a disaster-recovery risk: losing it loses the wallet, its party and everything it holds).
 * - `change`: a change of the wallet's owner, its additional signers, or one of its policies or their rules (see
 *   {@link CantonPrivyOrganizationChange}), approved by the current signers and judged by `policy.organization.actor`
 *   (`kind: "change"`). A change that would leave the organization unable to sign is refused before Privy is asked.
 * - `message`: text signed as the organization's party (Ed25519 over its UTF-8 bytes, as the provider's `signMessage`),
 *   once its signers approve. Needs the spec's `partyId`. Only well-formed text of 64 to 8,192 bytes without control
 *   characters but tab and newline (`INVALID_SIGNING_REQUEST`): the minimum keeps a message from being a transaction or
 *   topology hash. Judged by `policy.organization.actor` (`kind: "message"`, with the text) and by the wallet's policy
 *   (`intent.kind === "message"`; `cantonPrivyOrganizationTokenActions`' wallet policy allows any message for the
 *   organization's party). Members approve it with their access token or the app's key, never a relayed signature.
 *
 * `ttlMs` is how long the members have to approve (and the Privy intent's expiry): by default and at most the server's
 * `organization.maxTtlMs` (24 hours) for a transaction, `organization.maxPartyTtlMs` (72 hours) for a party, and 72
 * hours for signers, changes and messages; at least a minute.
 */
export type CantonPrivyOrganizationProposeOptions =
  CantonPrivyOrganizationCallOptions &
    (
      | {
          readonly kind: "transaction";
          /** The token action the command must be, exactly. */
          readonly action: CantonTokenActionRequest;
          /** The one command the app built for the action, and the contracts it discloses. */
          readonly submission: {
            readonly commands: readonly [Cip103Command];
            readonly disclosedContracts?: readonly Cip103DisclosedContract[];
          };
          /**
           * How long the members have to approve, in milliseconds. Defaults to, and at most, `organization.maxTtlMs`
           * (24 hours); at least a minute.
           */
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "transaction";
          /** Left out: a raw submission. */
          readonly action?: undefined;
          /** The commands to submit as one transaction, and the contracts they disclose. */
          readonly submission: {
            /** Up to `MAX_COMMANDS_PER_SUBMISSION` commands, in order: one transaction. More are `INVALID_SIGNING_REQUEST`. */
            readonly commands: readonly [Cip103Command, ...Cip103Command[]];
            readonly disclosedContracts?: readonly Cip103DisclosedContract[];
          };
          /**
           * How long the members have to approve, in milliseconds. Defaults to, and at most, `organization.maxTtlMs`
           * (24 hours); at least a minute.
           */
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "party";
          /**
           * The party ID's hint (the part before `::`): public and permanent on the ledger, so an app label, never
           * personal data. Defaults to the spec's `partyId`'s hint.
           */
          readonly partyHint?: string;
          /**
           * How long the members have to approve, in milliseconds. Defaults to, and at most,
           * `organization.maxPartyTtlMs` (72 hours); at least a minute.
           */
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "signers";
          /** The signers afterwards, whole. */
          readonly to: CantonPrivyOrganizationSignersTarget;
          /**
           * How long the members have to approve, in milliseconds. Defaults to, and at most, 72 hours; at least a
           * minute.
           */
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "change";
          /** The change, whole. */
          readonly change: CantonPrivyOrganizationChange;
          /**
           * How long the members have to approve, in milliseconds. Defaults to, and at most, 72 hours; at least a
           * minute.
           */
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "message";
          /** The exact text to sign: shown to the members as it is, and signed as its UTF-8 bytes. */
          readonly message: string;
          /**
           * How long the members have to approve, in milliseconds. Defaults to, and at most, 72 hours; at least a
           * minute.
           */
          readonly ttlMs?: number;
        }
    );

/** What {@link CantonPrivyOrganization.deadline} takes. */
export interface CantonPrivyOrganizationDeadlineOptions {
  /** The action the deadline is for. */
  readonly type: "transfer" | "burn.request";
  /** The deadline the app wants; defaults to the end of the approval window plus 24 hours (transfer) or 7 days (burn). */
  readonly executeBefore?: Date;
}

/** What {@link CantonPrivyOrganization.deadline} returns: the deadline to build with, and the approval window it leaves. */
export interface CantonPrivyOrganizationDeadline {
  /** The deadline to build the command with. */
  readonly executeBefore: Date;
  /** The approval window it leaves, in milliseconds: the proposal's `ttlMs`. */
  readonly ttlMs: number;
}

/**
 * Where a proposal stands. `pending` counts the current members who approved (`approvals`) against the threshold
 * (`required`). `executed` carries what the proposal did, by `kind`. `rejected`, `expired` and `failed` are final:
 * nothing was submitted, allocated or changed, and nothing can be any more (propose again); `code` says why
 * (`USER_REJECTED`, `SIGNING_REQUEST_EXPIRED`, or for `failed` `PRIVY_POLICY_DENIED` when Privy's policy refused to
 * sign, `PRIVY_SIGNING_FAILED`, `STATE_CONFLICT` when the signers changed since the proposal, `LEDGER_REJECTED`,
 * `BACKEND_REFUSED` when the server had no ledger access token to execute with). Every other failure is thrown.
 */
export type CantonPrivyOrganizationStatus =
  | {
      readonly state: "pending";
      /** How many of the current signers approved so far. */
      readonly approvals: number;
      /** How many must approve. */
      readonly required: number;
      /** When the proposal (and its Privy intent) expires, in Unix milliseconds. */
      readonly expiresAtMs: number;
    }
  | {
      readonly state: "executed";
      readonly kind: "transaction";
      /** The ledger's update ID. */
      readonly updateId: string;
      /** The submission's command ID. */
      readonly commandId: string;
      /** The completion's ledger offset. */
      readonly completionOffset: number;
    }
  | {
      readonly state: "executed";
      readonly kind: "party";
      /** The allocated party's ID: store it. */
      readonly partyId: string;
      /** `created` or `already-existed` when this call allocated it; `recovered` when it was found already allocated. */
      readonly outcome: "created" | "already-existed" | "recovered";
    }
  | {
      readonly state: "executed";
      readonly kind: "signers";
      /** The signers from now on: store it as the wallet's `keyQuorum` (only after this answer). */
      readonly keyQuorum: PrivyKeyQuorumOwner;
      /** The pending intents rejected at Privy because they were opened under the old signers: propose them again. */
      readonly supersededIntentIds: readonly string[];
    }
  | {
      readonly state: "executed";
      readonly kind: "change";
      /**
       * The change that applied: store what it changed (for `owner`, `keyQuorum` below as the wallet's `keyQuorum`;
       * for `additionalSigners`, its signers' `keyQuorumId`s as the wallet's `additionalSignerIds`), only after this answer.
       */
      readonly change: CantonPrivyOrganizationChange;
      /** For an `owner` change: the wallet's owner from now on, read back from Privy. */
      readonly keyQuorum?: PrivyKeyQuorumOwner;
      /** The pending intents an owner change rejected at Privy because they were opened under the old owner. */
      readonly supersededIntentIds: readonly string[];
    }
  | {
      readonly state: "executed";
      readonly kind: "message";
      /** The party whose key signed. */
      readonly partyId: string;
      /** The exact text signed. */
      readonly message: string;
      /**
       * Ed25519 over the message's UTF-8 bytes by the party's key, base64, verified against the wallet's key before it
       * is returned. Returned again by every later `status` (it is not a secret, and nothing executes twice).
       */
      readonly signature: string;
    }
  | {
      readonly state: "rejected" | "expired" | "failed";
      /** Why it is final. */
      readonly code: CantonPrivyErrorCode;
    };

/** What {@link CantonPrivyOrganization.resumeByIntent} takes. */
export interface CantonPrivyOrganizationResumeOptions extends CantonPrivyOrganizationCallOptions {
  /** Privy's intent ID, from a verified webhook delivery (`verifyPrivyWebhook`) or a sweep (`listIntents`). */
  readonly intentId: string;
  /**
   * The app's stored ticket for this intent (every ticket names its `intentId`), or null when it has none: not one of
   * this organization's proposals, or one this app never stored.
   */
  readonly loadTicket: (
    intentId: string,
  ) =>
    | CantonPrivyOrganizationTicket
    | null
    | undefined
    | Promise<CantonPrivyOrganizationTicket | null | undefined>;
}

/**
 * What {@link CantonPrivyOrganization.resumeByIntent} found: no ticket for the intent (`found: false`, nothing done), or
 * the proposal's status. `{ state: "claimed" }`: another call (a concurrent `status`, `approve`, webhook delivery or
 * sweep) already executed or closed the proposal, and its answer is the one to keep; look an executed transaction up by
 * `ticket.prepared.requestId` if that answer was lost.
 */
export type CantonPrivyOrganizationResumeResult =
  | { readonly found: false }
  | {
      readonly found: true;
      /** The app's stored ticket. */
      readonly ticket: CantonPrivyOrganizationTicket;
      /** Where the proposal stands now. */
      readonly status: CantonPrivyOrganizationResumedStatus;
    };

/** A resumed proposal's status: {@link CantonPrivyOrganizationStatus}, or claimed by another call. */
export type CantonPrivyOrganizationResumedStatus =
  CantonPrivyOrganizationStatus | { readonly state: "claimed" };

/**
 * An organization bound to its server, acting in process (the server's `writes` is not asked; its account,
 * organization actor and command policy are).
 */
export interface CantonPrivyOrganization<TCaller = unknown> {
  /** Finds or creates the organization's Privy wallet (owned by `wallet.keyQuorum`). No server call, no party. */
  createWallet(
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<CantonPrivyOrganizationWallet>;
  /**
   * Proposes a transaction, the party, a signers change, a change of the wallet's owner, additional signers or
   * policies, or a message, and returns the ticket to store. Nothing is signed or changed yet.
   */
  propose(
    options: CantonPrivyOrganizationProposeOptions,
  ): Promise<CantonPrivyOrganizationTicket>;
  /** The `executeBefore` to build a transfer or burn request with, and the approval window it leaves. No call. */
  deadline(
    options: CantonPrivyOrganizationDeadlineOptions,
  ): CantonPrivyOrganizationDeadline;
  /** Reads the proposal at Privy and, once the members approved it, executes it (once). */
  status(
    ticket: CantonPrivyOrganizationTicket,
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<CantonPrivyOrganizationStatus>;
  /** One member's approval, then {@link status}'s answer (the approval that meets the threshold also executes). */
  approve(
    ticket: CantonPrivyOrganizationTicket,
    approval: CantonPrivyOrganizationApproval,
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<CantonPrivyOrganizationStatus>;
  /**
   * The exact request a member signs to approve the proposal in their own browser (`signCantonPrivyOrganizationApproval`
   * in `/browser`, after `verifyCantonPrivyOrganizationTicket`), read from Privy's intent, which must be the ticket's
   * and pending (`STATE_CONFLICT` otherwise). Relay back only the signature and its timestamp, and pass them
   * to `approve(ticket, { userId, signature, timestamp })` within 5 minutes (`signBeforeMs`), with `userId` taken from
   * the member's verified session (e.g. `verifyPrivyRequest`'s `subject`), never from the request body: the actor hook
   * judges that user ID before Privy counts the signature. Recommended over
   * relaying a member's access token, which lets whoever holds it sign with all of that member's Privy wallets. The
   * final approval of a signers or wallet/policy change (one that could meet its threshold) is not taken as a signature,
   * since Privy applies the change itself: make it with a token or the app's key. Needs the adapter's `intentAuthorizationRequest` (`privyServerWallets(client, {
   * authorizationKey, appId })`). Asks no hook: approving is asked at `approve`.
   */
  approvalRequest(
    ticket: CantonPrivyOrganizationTicket,
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<PrivyAuthorizationRequest>;
  /**
   * Resumes the proposal behind a Privy intent, for a webhook route (`intent.*` deliveries from `verifyPrivyWebhook`)
   * or a sweep: loads the app's ticket, then answers as {@link status} does, re-reading the intent from Privy (a
   * delivery's payload is never trusted): an executed intent still needs the current signers' approvals, counted
   * canonically, before it executes, and a failed one with Privy's 400 is `PRIVY_POLICY_DENIED`. Idempotent with
   * concurrent `status`, `approve` and other deliveries through the backend's replay claim: the proposal executes or
   * closes once, and the other callers get `{ state: "claimed" }`. A signers change or a change is executed by Privy
   * itself, exactly once; resuming it only reads (and adopts) it, so it needs no claim and is never `claimed`. A pending transaction or party proposal prepared
   * under other signers than the organization's current ones is closed in the replay store (it can never execute) and
   * its intent rejected at Privy (cleanup that may fail), answering `failed` with `STATE_CONFLICT`.
   */
  resumeByIntent(
    options: CantonPrivyOrganizationResumeOptions,
  ): Promise<CantonPrivyOrganizationResumeResult>;
  /**
   * The organization's Privy intents, newest first, a page at a time (`next`): its transactions and party (`signature`),
   * its wallet and policy changes (`change`), then its signers changes (`signers`), each counted against the current
   * signers. Intents opened under other signers
   * are omitted unless `includeSuperseded`; intents that expired more than 72 hours ago are left out. A sweep (a cron:
   * Privy sends no webhook when an intent expires) walks every page with `includeSuperseded: true` and calls
   * {@link resumeByIntent} for each, which closes the expired and superseded ones. While Privy's signers, owner or
   * additional signers differ from the spec's (a change that executed and was not adopted yet), it is
   * `WALLET_OWNERSHIP_MISMATCH`: a sweep first calls {@link status} for each stored ticket of kind `signers` or
   * `change` still open, and builds the organization from what an executed one answers. Needs the adapter's
   * `listIntentPage`.
   */
  listIntents(
    options?: CantonPrivyOrganizationListIntentsOptions,
  ): Promise<CantonPrivyOrganizationIntentPage>;
  /** Rejects the proposal at Privy (and closes it at the server), so it can never execute. */
  reject(
    ticket: CantonPrivyOrganizationTicket,
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<CantonPrivyOrganizationStatus>;
  /** The signers changes the app holds no ticket for (an intent created but never stored, or applied unrecorded). */
  recoverSigners(
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<readonly CantonPrivyOrganizationSignersTicket[]>;
  /**
   * The pending changes (`propose({ kind: "change" })`) the app may hold no ticket for (a propose call that failed after
   * Privy created the intent, or a ticket never stored), opened under the current signers: resume, approve or reject
   * each. Each is marked `recovered: true`; a recovered `owner` or `policyOwner` change is approved only after the app
   * confirms the move itself and passes the ticket without `recovered`. Needs the adapter's `listIntents` and
   * `getKeyQuorum`.
   */
  recoverChanges(
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<readonly CantonPrivyOrganizationChangeTicket[]>;
}

const SPEC_KEYS = ["wallet", "partyId", "actions", "auth"] as const;

/** `server.organization(spec)`. */
export function createOrganizationFacade<TCaller>(
  context: BackendContext<TCaller>,
  spec: CantonPrivyOrganizationSpec<TCaller>,
): CantonPrivyOrganization<TCaller> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(spec as unknown) || !hasOnlyKeys(spec as never, SPEC_KEYS)) {
    throw invalid(
      `organization takes { ${SPEC_KEYS.join(", ")} } (all but wallet optional).`,
    );
  }
  const actions = readActions(spec.actions);
  const wallet = bindServerWallet(context, spec.wallet, "organization");
  const backend = inProcessBackend(context);
  const { audience } = context.options;
  const { partyId } = spec;
  const now = context.now;
  const caller = (): CantonPrivyServerWalletAuth<TCaller> => {
    if (spec.auth === undefined) {
      throw invalid(
        "This organization call needs the spec's auth: the caller acting now.",
      );
    }
    return spec.auth;
  };
  const party = (): string => {
    if (partyId === undefined) {
      throw invalid("This organization call needs the spec's partyId.");
    }
    return partyId;
  };
  const transactionOptions = () => ({
    wallet,
    audience,
    backend,
    partyId: party(),
    auth: caller(),
    now,
  });
  const partyOptions = () => ({
    wallet,
    audience,
    backend,
    auth: caller(),
    now,
  });
  /**
   * The server's `policy.organization.actor`, the caller and (when the spec names `partyId`) the organization's party,
   * for a signers or change call: read before the call, so a missing hook, `auth` or a Privy read fails as itself, never
   * as the hook's denial. Deny by default: no `organization` option, no hook.
   */
  const changeActor = async (signal: AbortSignal | undefined) => {
    const actor = context.organization?.actor;
    if (actor === undefined) {
      throw invalid(
        "Signers and change calls need the server's organization option and policy.organization.actor.",
      );
    }
    const auth = caller();
    if (partyId === undefined) {
      if (typeof auth === "function") {
        throw invalid(
          "A signers or change call with a function auth needs the spec's partyId.",
        );
      }
      return { actor, caller: auth, account: undefined };
    }
    // The party's key is the wallet's, as Privy reports it (read only: the signers and change calls check the wallet
    // against the declaration themselves, and a stale declaration must still reach their own refusal).
    const found = await findManagedWallet(organizationSpec(wallet, []), signal);
    if (found.wallet === null) {
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The organization's wallet was not found at Privy.",
      );
    }
    const publicKeyDer = canonicalCantonPublicKey(found.wallet.publicKeyDer);
    if (
      readPartyNamespace(partyId) !== cantonPublicKeyFingerprint(publicKeyDer)
    ) {
      throw new CantonPrivyError(
        "WALLET_PUBLIC_KEY_MISMATCH",
        "wallet",
        "partyId's namespace is not the organization wallet key's fingerprint.",
      );
    }
    const account = Object.freeze({ partyId, publicKeyDer });
    return { actor, caller: resolveManagedAuth(auth, account), account };
  };
  const signersOptions = async (signal: AbortSignal | undefined) => {
    const { actor, caller: acting, account } = await changeActor(signal);
    return {
      wallet,
      now,
      authorizeActor: (input: OrganizationSignersHookInput) =>
        actor(
          Object.freeze({
            kind: "signers" as const,
            caller: acting,
            ...(account !== undefined ? { account } : {}),
            action: input.action,
            walletId: input.walletId,
            from: signerSet(input.from),
            to: signerSet(input.to),
            ...(input.intentId !== undefined
              ? { intentId: input.intentId }
              : {}),
            ...(input.approver !== undefined
              ? { approver: input.approver }
              : {}),
          }),
        ),
    };
  };
  const changeOptions = async (signal: AbortSignal | undefined) => {
    const { actor, caller: acting, account } = await changeActor(signal);
    return {
      wallet,
      now,
      authorizeActor: (input: OrganizationChangeHookInput) =>
        actor(
          Object.freeze({
            kind: "change" as const,
            caller: acting,
            ...(account !== undefined ? { account } : {}),
            action: input.action,
            walletId: input.walletId,
            from: signerSet(input.from),
            change: input.change,
            ...(input.intentId !== undefined
              ? { intentId: input.intentId }
              : {}),
            ...(input.approver !== undefined
              ? { approver: input.approver }
              : {}),
            ...(input.recovered === true ? { recovered: true as const } : {}),
          }),
        ),
    };
  };
  /** A message call: the organization (its party required), and the actor hook bound to the caller. */
  const messageOptions = async (
    signal: AbortSignal | undefined,
    methods: readonly IntentAdapterMethod[],
  ) => {
    const actor = context.organization?.actor;
    if (actor === undefined) {
      throw invalid(
        "Message calls need the server's organization option and policy.organization.actor.",
      );
    }
    const org = await openOrganization(
      { ...transactionOptions(), ...(signal ? { signal } : {}) },
      methods,
    );
    const acting = resolveManagedAuth(caller(), org.account);
    const authorizeActor: OrganizationMessageActor = (input) =>
      actor(
        Object.freeze({
          kind: "message" as const,
          caller: acting,
          account: org.account,
          walletId: org.wallet.walletId,
          ...input,
        }),
      );
    return { org, authorizeActor, ...(signal ? { signal } : {}) };
  };
  /** Calls that ask no hook (`approvalRequest`): the signers and change modules' hook slot, never called. */
  const noActor = { wallet, now, authorizeActor: () => false };
  const call = (options: CantonPrivyOrganizationCallOptions | undefined) =>
    options?.signal !== undefined ? { signal: options.signal } : {};

  /**
   * Before a transaction proposal may execute, its commands, read from the binding token (the backend authenticates
   * the token's MAC before anything runs), decide: a CNTN token command must be the proposal's only command, still a
   * declared action and the one the ticket names, and a ticket that names an action must carry that action's command.
   * A command that targets a token template or choice in a form the SDK does not read is refused as well.
   * The ticket's own `action` field is not trusted on its own: stripping it does not skip the declared list.
   */
  const checkAction = (ticket: unknown): void => {
    const named = isRecord(ticket) ? ticket["action"] : undefined;
    const prepared = isRecord(ticket) ? ticket["prepared"] : undefined;
    const state = isRecord(prepared)
      ? bindingTokenState(
          prepared as unknown as CantonPrivyOrganizationTransactionTicket["prepared"],
        )
      : null;
    const commands = state === null ? null : state["commands"];
    const tokens = (Array.isArray(commands) ? commands : [])
      .map((command: unknown) => parseCantonTokenCommand(command))
      .filter((command) => command !== null);
    const notTheAction = () =>
      new CantonPrivyError(
        "SUBMISSION_MISMATCH",
        "input",
        "The proposal's command is not the action its ticket names.",
        { outcome: "unknown" },
      );
    // A token template or choice the SDK cannot read (a package ID, another argument shape) never passes as ordinary.
    if (
      Array.isArray(commands) &&
      commands.some(
        (command: unknown) =>
          parseCantonTokenCommand(command) === null &&
          targetsCantonToken(command),
      )
    ) {
      throw notTheAction();
    }
    const [token] = tokens;
    if (token === undefined) {
      if (named === undefined) return;
      throw notTheAction();
    }
    if (
      tokens.length !== 1 ||
      !Array.isArray(commands) ||
      commands.length !== 1
    ) {
      throw notTheAction();
    }
    if (!(actions as readonly string[]).includes(token.action)) {
      throw new CantonPrivyError(
        "POLICY_DENIED",
        "policy",
        "The proposal's action is no longer one of the organization's declared actions; it can only be rejected. Reject it before you propose it again.",
        { outcome: "unknown", safeContext: { action: token.action } },
      );
    }
    if (named !== token.action) throw notTheAction();
  };

  /**
   * {@link checkAction}, or -32002 when the proposal was already closed or submitted. The refusal is outcome unknown as
   * well: it leaves the proposal open, and an instance that still declares the action may execute it. Only a reject
   * proves that none will.
   */
  const recheckAction = async (
    ticket: unknown,
    signal: AbortSignal | undefined,
  ): Promise<void> => {
    try {
      checkAction(ticket);
    } catch (refusal) {
      await assertOrganizationTransactionUnclaimed({
        ...transactionOptions(),
        ...(signal ? { signal } : {}),
        ticket: ticket as CantonPrivyOrganizationTransactionTicket,
      });
      throw refusal;
    }
  };

  /** Runs a status-returning call; a proposal's final refusal is returned as its terminal state. */
  const settle = (
    run: () => Promise<CantonPrivyOrganizationStatus>,
  ): Promise<CantonPrivyOrganizationStatus> =>
    withCantonPrivyErrors(async () => {
      try {
        return await run();
      } catch (error) {
        const ended = terminalState(error);
        if (ended !== undefined) return ended;
        throw error;
      }
    });

  const facade: CantonPrivyOrganization<TCaller> = {
    createWallet: (options) =>
      withCantonPrivyErrors(() =>
        createCantonPrivyOrganizationWallet({ ...call(options), wallet }),
      ),

    deadline: (options) =>
      organizationDeadline(
        { now, maxTtlMs: context.organizationMaxTtlMs },
        options,
      ),

    propose: (options) =>
      withCantonPrivyErrors(async () => {
        if (!isRecord(options as unknown)) {
          throw invalid("propose takes { kind, ... }.");
        }
        const signal = call(options);
        switch (options.kind) {
          case "transaction": {
            if (
              !hasOnlyKeys(options as never, [
                "kind",
                "action",
                "submission",
                "ttlMs",
                "signal",
              ])
            ) {
              throw invalid(
                "A transaction proposal takes { kind, action?, submission, ttlMs?, signal? }.",
              );
            }
            const base = transactionOptions();
            // Every refusal of the submission comes here, before Privy or the backend is asked anything.
            const checked = await checkOrganizationSubmission(
              {
                partyId: base.partyId,
                actions,
                now,
                maxTtlMs: context.organizationMaxTtlMs,
                ledger: context.ledger,
              },
              {
                ...(options.action !== undefined
                  ? { action: options.action }
                  : {}),
                submission: options.submission,
                ...(options.ttlMs !== undefined
                  ? { ttlMs: options.ttlMs }
                  : {}),
              },
            );
            const draft = await prepareCantonPrivyOrganizationTransaction({
              ...base,
              ...signal,
              ttlMs: checked.ttlMs,
              commands: checked.commands,
              disclosedContracts: checked.disclosedContracts,
            });
            const opened = await openCantonPrivyOrganizationIntent({
              ...base,
              ...signal,
              draft,
              ...(checked.action !== undefined
                ? { action: checked.action }
                : {}),
            });
            return opened.ticket;
          }
          case "party": {
            if (
              !hasOnlyKeys(options as never, [
                "kind",
                "partyHint",
                "ttlMs",
                "signal",
              ])
            ) {
              throw invalid(
                "A party proposal takes { kind, partyHint?, ttlMs?, signal? }.",
              );
            }
            const known =
              partyId === undefined
                ? undefined
                : (parsePartyId(partyId) ?? undefined);
            if (partyId !== undefined && known === undefined) {
              throw invalid("The spec's partyId is not a party ID.");
            }
            const partyHint = options.partyHint ?? known?.partyHint;
            if (partyHint === undefined) {
              throw invalid(
                "A party proposal needs partyHint (or the spec's partyId).",
              );
            }
            if (known !== undefined && known.partyHint !== partyHint) {
              throw invalid("partyHint is not the spec's partyId's hint.");
            }
            const status = await proposeCantonPrivyOrganizationParty({
              ...partyOptions(),
              ...signal,
              partyHint,
              ttlMs: options.ttlMs ?? context.organizationPartyMaxTtlMs,
            });
            if (status.ticket === undefined) {
              throw new CantonPrivyError(
                "STATE_CONFLICT",
                "state",
                "The organization's party already exists on the participant; nothing was proposed. Store its party ID.",
                { safeContext: { partyId: status.partyId } },
              );
            }
            return status.ticket;
          }
          case "signers": {
            if (
              !hasOnlyKeys(options as never, ["kind", "to", "ttlMs", "signal"])
            ) {
              throw invalid(
                "A signers proposal takes { kind, to, ttlMs?, signal? }.",
              );
            }
            const to: unknown = options.to;
            if (
              !isRecord(to) ||
              !hasOnlyKeys(to, ["userIds", "publicKeysDer", "threshold"])
            ) {
              throw invalid(
                "to must be { userIds, publicKeysDer?, threshold }.",
              );
            }
            const status = await proposeCantonPrivyOrganizationSigners({
              ...(await signersOptions(options.signal)),
              ...signal,
              to: {
                threshold: to["threshold"] as number,
                userIds: to["userIds"] as readonly string[],
                authorizationPublicKeysDer:
                  (to["publicKeysDer"] as readonly string[] | undefined) ?? [],
              },
              ttlMs: options.ttlMs ?? ORGANIZATION_SIGNERS_MAX_TTL_MS,
            });
            return status.ticket;
          }
          case "change": {
            if (
              !hasOnlyKeys(options as never, [
                "kind",
                "change",
                "ttlMs",
                "signal",
              ])
            ) {
              throw invalid(
                "A change proposal takes { kind, change, ttlMs?, signal? }.",
              );
            }
            const status = await proposeCantonPrivyOrganizationChange({
              ...(await changeOptions(options.signal)),
              ...signal,
              change: options.change,
              ttlMs: options.ttlMs ?? ORGANIZATION_CHANGE_MAX_TTL_MS,
            });
            return status.ticket;
          }
          case "message": {
            if (
              !hasOnlyKeys(options as never, [
                "kind",
                "message",
                "ttlMs",
                "signal",
              ])
            ) {
              throw invalid(
                "A message proposal takes { kind, message, ttlMs?, signal? }.",
              );
            }
            return proposeOrganizationMessage({
              ...(await messageOptions(options.signal, [
                "createRawSignIntent",
                "getIntent",
              ])),
              message: options.message,
              ttlMs: options.ttlMs ?? ORGANIZATION_MESSAGE_MAX_TTL_MS,
            });
          }
          default:
            throw invalid(
              "propose's kind is transaction, party, signers, change or message.",
            );
        }
      }),

    status: (ticket, options) =>
      settle(async () => {
        switch (organizationTicketKind(ticket)) {
          case "transaction":
            await recheckAction(ticket, options?.signal);
            return transactionStatus(
              await resumeCantonPrivyOrganizationTransaction({
                ...transactionOptions(),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationTransactionTicket,
              }),
            );
          case "party":
            return partyStatus(
              await resumeCantonPrivyOrganizationParty({
                ...partyOptions(),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationPartyTicket,
              }),
            );
          case "signers":
            return signersStatus(
              await resumeCantonPrivyOrganizationSigners({
                ...(await signersOptions(options?.signal)),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationSignersTicket,
              }),
            );
          case "change":
            return changeStatus(
              await resumeCantonPrivyOrganizationChange({
                ...(await changeOptions(options?.signal)),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationChangeTicket,
              }),
            );
          case "message":
            return messageStatus(
              await resumeOrganizationMessage({
                ...(await messageOptions(options?.signal, [
                  "getIntent",
                  "rejectIntent",
                ])),
                ticket,
              }),
            );
        }
      }),

    approve: (ticket, approval, options) =>
      settle(async () => {
        switch (organizationTicketKind(ticket)) {
          case "transaction":
            await recheckAction(ticket, options?.signal);
            return transactionStatus(
              await approveCantonPrivyOrganizationTransaction({
                ...transactionOptions(),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationTransactionTicket,
                approval,
              }),
            );
          case "party":
            return partyStatus(
              await approveCantonPrivyOrganizationParty({
                ...partyOptions(),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationPartyTicket,
                approval,
              }),
            );
          case "signers":
            return signersStatus(
              await approveCantonPrivyOrganizationSigners({
                ...(await signersOptions(options?.signal)),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationSignersTicket,
                approval,
              }),
            );
          case "change":
            return changeStatus(
              await approveCantonPrivyOrganizationChange({
                ...(await changeOptions(options?.signal)),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationChangeTicket,
                approval,
              }),
            );
          case "message":
            return messageStatus(
              await approveOrganizationMessage({
                ...(await messageOptions(options?.signal, [
                  "getIntent",
                  "authorizeIntent",
                  "rejectIntent",
                ])),
                ticket,
                approval,
              }),
            );
        }
      }),

    reject: (ticket, options) =>
      withCantonPrivyErrors(async () => {
        switch (organizationTicketKind(ticket)) {
          case "transaction":
            await rejectCantonPrivyOrganizationTransaction({
              ...transactionOptions(),
              ...call(options),
              ticket: ticket as CantonPrivyOrganizationTransactionTicket,
            });
            break;
          case "party":
            await rejectCantonPrivyOrganizationParty({
              ...partyOptions(),
              ...call(options),
              ticket: ticket as CantonPrivyOrganizationPartyTicket,
            });
            break;
          case "signers":
            await rejectCantonPrivyOrganizationSigners({
              ...(await signersOptions(options?.signal)),
              ...call(options),
              ticket: ticket as CantonPrivyOrganizationSignersTicket,
            });
            break;
          case "change":
            await rejectCantonPrivyOrganizationChange({
              ...(await changeOptions(options?.signal)),
              ...call(options),
              ticket: ticket as CantonPrivyOrganizationChangeTicket,
            });
            break;
          case "message":
            await rejectOrganizationMessage({
              ...(await messageOptions(options?.signal, [
                "getIntent",
                "rejectIntent",
              ])),
              ticket,
            });
            break;
        }
        return Object.freeze({
          state: "rejected" as const,
          code: "USER_REJECTED" as const,
        });
      }),

    recoverSigners: (options) =>
      withCantonPrivyErrors(() =>
        recoverCantonPrivyOrganizationSigners({ ...call(options), wallet }),
      ),

    recoverChanges: (options) =>
      withCantonPrivyErrors(() =>
        recoverCantonPrivyOrganizationChanges({ ...call(options), wallet }),
      ),

    approvalRequest: (ticket, options) =>
      withCantonPrivyErrors(async () => {
        const { signal } = call(options);
        switch (organizationTicketKind(ticket)) {
          case "transaction": {
            const org = await openOrganization(
              { ...transactionOptions(), ...call(options) },
              ["getIntent", "intentAuthorizationRequest"],
            );
            return operationApprovalRequest(
              org,
              parseOrganizationTicket(ticket, org),
              "transaction",
              signal,
            );
          }
          case "party": {
            const { org, ticket: parsed } = await openOrganizationParty(
              {
                ...partyOptions(),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationPartyTicket,
              },
              ["getIntent", "intentAuthorizationRequest"],
            );
            return operationApprovalRequest(org, parsed, "party", signal);
          }
          case "signers": {
            const ctx = openSigners(noActor, [
              "getIntent",
              "intentAuthorizationRequest",
            ]);
            return signersApprovalRequest(
              ctx.spec,
              parseSignersTicket(ticket, ctx, true),
              ctx.now,
              signal,
            );
          }
          case "change":
            return changeApprovalRequest({
              ...noActor,
              ...call(options),
              ticket: ticket as CantonPrivyOrganizationChangeTicket,
            });
          case "message":
            // A relayed signature cannot be attributed before Privy counts it, and a message has no operation to hold.
            throw invalid(
              "A message is approved with a member's access token or the app's key, not a signed approval request.",
            );
        }
      }),

    listIntents: (options) =>
      withCantonPrivyErrors(() =>
        listOrganizationIntents(wallet, options ?? {}, now),
      ),

    resumeByIntent: (options) =>
      withCantonPrivyErrors(async () => {
        if (
          !isRecord(options as unknown) ||
          !hasOnlyKeys(options as never, [
            "intentId",
            "loadTicket",
            "signal",
          ]) ||
          typeof options.loadTicket !== "function"
        ) {
          throw invalid(
            "resumeByIntent takes { intentId, loadTicket, signal? }.",
          );
        }
        const { intentId } = options;
        // A delivery's intent ID is never quoted back.
        if (
          typeof intentId !== "string" ||
          intentId.length === 0 ||
          intentId.length > 512 ||
          /\s/u.test(intentId)
        ) {
          throw invalid("intentId must be a Privy intent ID.");
        }
        const ticket = await options.loadTicket(intentId);
        if (ticket === null || ticket === undefined) {
          return Object.freeze({ found: false as const });
        }
        const kind = organizationTicketKind(ticket);
        if (ticket.intentId !== intentId) {
          throw invalid("loadTicket returned another intent's ticket.");
        }
        const found = (
          status: CantonPrivyOrganizationResumedStatus,
        ): CantonPrivyOrganizationResumeResult =>
          Object.freeze({ found: true as const, ticket, status });
        let status: CantonPrivyOrganizationStatus;
        try {
          status = await facade.status(ticket, options);
        } catch (error) {
          if (
            (kind === "transaction" || kind === "party") &&
            !partyPending(error) &&
            (await claimedElsewhere(error, () =>
              facade.status(ticket, options),
            ))
          ) {
            return found(Object.freeze({ state: "claimed" as const }));
          }
          throw error;
        }
        if (
          status.state === "pending" &&
          (kind === "transaction" || kind === "party")
        ) {
          const prepared = (ticket as CantonPrivyOrganizationTransactionTicket)
            .prepared;
          if (
            wallet.keyQuorum !== undefined &&
            (await preparedUnderOtherSigners(prepared, wallet.keyQuorum))
          ) {
            const closed =
              kind === "transaction"
                ? await closeStaleTransaction(
                    ticket as CantonPrivyOrganizationTransactionTicket,
                    options.signal,
                  )
                : await closeStaleParty(
                    ticket as CantonPrivyOrganizationPartyTicket,
                    options.signal,
                  );
            if (closed) {
              return found(
                Object.freeze({
                  state: "failed" as const,
                  code: "STATE_CONFLICT" as const,
                }),
              );
            }
          }
        }
        return found(status);
      }),
  };

  const closeStaleTransaction = async (
    ticket: CantonPrivyOrganizationTransactionTicket,
    signal: AbortSignal | undefined,
  ): Promise<boolean> => {
    const org = await openOrganization(
      { ...transactionOptions(), ...(signal ? { signal } : {}) },
      ["getIntent", "rejectIntent"],
    );
    return closeStaleProposal(
      org,
      parseOrganizationTicket(ticket, org),
      "transaction",
      signal,
    );
  };
  const closeStaleParty = async (
    ticket: CantonPrivyOrganizationPartyTicket,
    signal: AbortSignal | undefined,
  ): Promise<boolean> => {
    const { org, ticket: parsed } = await openOrganizationParty(
      { ...partyOptions(), ...(signal ? { signal } : {}), ticket },
      ["getIntent", "rejectIntent"],
    );
    return closeStaleProposal(org, parsed, "party", signal);
  };
  return Object.freeze(facade);
}

/**
 * Did another call claim the proposal's operation (execute or close it) before this one? The replay store's claim,
 * as the backend reports it: `error` (or its cause) is the store's claimed refusal, or a -32002 after which `recheck`
 * (a fresh status) finds the claim. Without the store's read-only `isClaimed`, a -32002 stays as it is.
 */
async function claimedElsewhere(
  error: unknown,
  recheck: () => Promise<unknown>,
): Promise<boolean> {
  const claimed = (value: unknown) =>
    isClaimedError(value) ||
    (value instanceof CantonPrivyError && isClaimedError(value.cause));
  if (claimed(error)) return true;
  const original =
    error instanceof CantonPrivyError && error.cause !== undefined
      ? error.cause
      : error;
  if (
    !(original instanceof CantonProviderError) ||
    original.code !== CIP103_ERROR_CODES.resourceUnavailable
  ) {
    return false;
  }
  try {
    await recheck();
    return false;
  } catch (again) {
    return claimed(again);
  }
}

/** This call submitted the party, which now waits for its other hosts: the caller must hear that, not `claimed`. */
function partyPending(error: unknown): boolean {
  const original = error instanceof CantonPrivyError ? error.cause : error;
  return (
    original instanceof CantonProviderError &&
    (original.data as { partyPending?: unknown } | undefined)?.partyPending ===
      true
  );
}

/** The declared actions: organization actions, at least one, each once; default {@link ORGANIZATION_TOKEN_ACTIONS}. */
function readActions(
  value: unknown,
): readonly CantonPrivyOrganizationTokenAction[] {
  if (value === undefined) return ORGANIZATION_TOKEN_ACTIONS;
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    !value.every(isOrganizationTokenAction) ||
    new Set(value).size !== value.length
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "actions must be distinct organization token actions (CNTN actions, lock.release or allocations, at least one).",
    );
  }
  return Object.freeze([...value]);
}

/**
 * A key quorum as `policy.organization.actor` sees it: user IDs in {@link canonicalPrivyUserId}'s form (without
 * `did:privy:`, whichever form the app declares; the form an `approver`'s `userId` takes too), keys and threshold.
 */
function signerSet(
  quorum: PrivyKeyQuorumOwner,
): CantonPrivyOrganizationSignerSet {
  return Object.freeze({
    userIds: Object.freeze(quorum.userIds.map(canonicalPrivyUserId)),
    publicKeysDer: Object.freeze([...quorum.authorizationPublicKeysDer]),
    threshold: quorum.threshold,
  });
}

/** A proposal's final refusal as its terminal state, or undefined for any other error (which is thrown). */
function terminalState(
  error: unknown,
): CantonPrivyOrganizationStatus | undefined {
  if (!isTerminalError(error)) return undefined;
  const converted = toCantonPrivyError(error);
  if (!(converted instanceof CantonPrivyError)) return undefined;
  const { code } = converted;
  return Object.freeze({
    state:
      code === "USER_REJECTED"
        ? "rejected"
        : code === "SIGNING_REQUEST_EXPIRED"
          ? "expired"
          : "failed",
    code,
  });
}

function transactionStatus(
  status: OrganizationTransactionStatus,
): CantonPrivyOrganizationStatus {
  if (status.status === "pending") {
    return Object.freeze({
      state: "pending",
      approvals: status.signed,
      required: status.required,
      expiresAtMs: status.expiresAtMs,
    });
  }
  return Object.freeze({
    state: "executed",
    kind: "transaction",
    updateId: status.updateId,
    commandId: status.commandId,
    completionOffset: status.completionOffset,
  });
}

function partyStatus(
  status: CantonPrivyOrganizationPartyStatus,
): CantonPrivyOrganizationStatus {
  if (status.status === "pending") {
    return Object.freeze({
      state: "pending",
      approvals: status.signed,
      required: status.required,
      expiresAtMs: status.expiresAtMs,
    });
  }
  return Object.freeze({
    state: "executed",
    kind: "party",
    partyId: status.partyId,
    outcome: status.outcome,
  });
}

function signersStatus(
  status: CantonPrivyOrganizationSignersStatus,
): CantonPrivyOrganizationStatus {
  if (status.status === "pending") {
    return Object.freeze({
      state: "pending",
      approvals: status.signed,
      required: status.required,
      expiresAtMs: status.expiresAtMs,
    });
  }
  return Object.freeze({
    state: "executed",
    kind: "signers",
    keyQuorum: status.keyQuorum,
    supersededIntentIds: status.supersededIntentIds,
  });
}

function messageStatus(
  status: OrganizationMessageStatus,
): CantonPrivyOrganizationStatus {
  if (status.status === "pending") {
    return Object.freeze({
      state: "pending",
      approvals: status.signed,
      required: status.required,
      expiresAtMs: status.expiresAtMs,
    });
  }
  return Object.freeze({
    state: "executed",
    kind: "message",
    partyId: status.partyId,
    message: status.message,
    signature: status.signature,
  });
}

function changeStatus(
  status: CantonPrivyOrganizationChangeStatus,
): CantonPrivyOrganizationStatus {
  if (status.status === "pending") {
    return Object.freeze({
      state: "pending",
      approvals: status.signed,
      required: status.required,
      expiresAtMs: status.expiresAtMs,
    });
  }
  return Object.freeze({
    state: "executed",
    kind: "change",
    change: status.ticket.change,
    ...(status.keyQuorum !== undefined ? { keyQuorum: status.keyQuorum } : {}),
    supersededIntentIds: status.supersededIntentIds,
  });
}
