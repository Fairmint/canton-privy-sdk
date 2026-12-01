/**
 * `server.organization(spec)`: an organization (a server wallet owned by a Privy key quorum) bound to the server that
 * created it. One `propose` for every kind of proposal (a transaction, the organization's party, a change of its
 * signers), one `status`, `approve` and `reject` for every ticket, and the terminal states returned, not thrown. Every
 * method throws only `CantonPrivyError`.
 */

import { parsePartyId } from "@fairmint/canton-protocol/party";
import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "../../core/cip103-types.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorCode,
} from "../../core/errors.js";
import {
  toCantonPrivyError,
  withCantonPrivyErrors,
} from "../../core/rpc-errors.js";
import { CNTN_TOKEN_ACTIONS } from "../../core/token-actions.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { bindingTokenState } from "../../internal/organization-ticket.js";
import { parseCantonTokenCommand } from "../../internal/token-wallet.js";
import type { BackendContext } from "../backend/context.js";
import { bindServerWallet, inProcessBackend } from "../managed/facade.js";
import type {
  CantonPrivyServerWalletAuth,
  CantonPrivyServerWalletSpec,
  PrivyKeyQuorumOwner,
} from "../managed/types.js";
import {
  approveCantonPrivyOrganizationParty,
  type CantonPrivyOrganizationPartyStatus,
  type CantonPrivyOrganizationPartyTicket,
  proposeCantonPrivyOrganizationParty,
  rejectCantonPrivyOrganizationParty,
  resumeCantonPrivyOrganizationParty,
} from "./party.js";
import {
  checkOrganizationSubmission,
  organizationDeadline,
} from "./proposal.js";
import {
  approveCantonPrivyOrganizationSigners,
  type CantonPrivyOrganizationSignersActorInput,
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
  organizationTicketKind,
  type CantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationTransactionTicket,
} from "./ticket.js";
import type {
  CantonPrivyOrganizationTokenAction,
  CantonTokenActionRequest,
} from "./token-actions.js";
import {
  approveCantonPrivyOrganizationTransaction,
  type CantonPrivyOrganizationApproval,
  openCantonPrivyOrganizationIntent,
  prepareCantonPrivyOrganizationTransaction,
  rejectCantonPrivyOrganizationTransaction,
  resumeCantonPrivyOrganizationTransaction,
} from "./transaction.js";
import {
  type CantonPrivyOrganizationWallet,
  createCantonPrivyOrganizationWallet,
} from "./wallet.js";

/**
 * What `server.organization` takes: the organization's wallet and, once it was allocated, its party; the token actions
 * it may take; who is acting now; and the app's signer policy.
 */
export interface CantonPrivyOrganizationSpec<TCaller = unknown> {
  /** A `server` wallet with `keyQuorum`: the organization's signers as the app declares them now. */
  readonly wallet: CantonPrivyServerWalletSpec;
  /** The organization's party (its namespace is the wallet key's fingerprint). Transactions need it. */
  readonly partyId?: string;
  /**
   * The token actions the organization may propose (default {@link CNTN_TOKEN_ACTIONS}, every CNTN action). An
   * action proposal outside the list is `POLICY_DENIED`, and a proposal whose action left the list since is refused
   * before it executes.
   */
  readonly actions?: readonly CantonPrivyOrganizationTokenAction[];
  /**
   * The caller acting now (the proposer, the approving member or delegate, or the job that resumes), as the server's
   * `policy.account` and `policy.organization.actor` see it, or a function of the account that returns it. Never derive
   * it from request input. Required by every transaction and party call.
   */
  readonly auth?: CantonPrivyServerWalletAuth<TCaller>;
  /**
   * Deny by default: may the caller acting now take `action` on a change of the organization's signers? The app's own
   * signer policy goes here (who may propose, approve or reject; a minimum threshold; a backup signer; whether a member
   * may veto their own removal). The SDK enforces none of it; a single signer is discouraged (losing it loses the
   * wallet, its party and everything it holds). Only exactly true allows; false or a throw is
   * `MANAGED_POLICY_DENIED`. Required by every signers call.
   */
  readonly authorizeSigners?: (
    input: CantonPrivyOrganizationSignersActorInput,
    options: { readonly signal?: AbortSignal },
  ) => boolean | Promise<boolean>;
}

/** What every organization call may take besides its own input. */
export interface CantonPrivyOrganizationCallOptions {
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
 * - `transaction` without `action`: a raw submission of 1 to 8 commands, judged by the server's command policy only; a CNTN token
 *   command is refused there (`POLICY_DENIED` when undeclared, else `SUBMISSION_MISMATCH`): propose it as its action.
 * - `party`: the organization's party (`partyHint` defaults to the spec's `partyId`'s).
 * - `signers`: a change of the signers to `to` (users, keys and threshold), approved by the current signers.
 *
 * `ttlMs` is how long the members have to approve (and the Privy intent's expiry): by default and at most the server's
 * `organization.maxTtlMs` (24 hours) for a transaction, `organization.maxPartyTtlMs` (72 hours) for a party, and 72
 * hours for signers; at least a minute.
 */
export type CantonPrivyOrganizationProposeOptions =
  CantonPrivyOrganizationCallOptions &
    (
      | {
          readonly kind: "transaction";
          readonly action: CantonTokenActionRequest;
          readonly submission: {
            readonly commands: readonly [Cip103Command];
            readonly disclosedContracts?: readonly Cip103DisclosedContract[];
          };
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "transaction";
          readonly action?: undefined;
          readonly submission: {
            /** 1 to 8 commands. */
            readonly commands: readonly Cip103Command[];
            readonly disclosedContracts?: readonly Cip103DisclosedContract[];
          };
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "party";
          /**
           * The party ID's hint (the part before `::`): public and permanent on the ledger, so an app label, never
           * personal data. Defaults to the spec's `partyId`'s hint.
           */
          readonly partyHint?: string;
          readonly ttlMs?: number;
        }
      | {
          readonly kind: "signers";
          readonly to: CantonPrivyOrganizationSignersTarget;
          readonly ttlMs?: number;
        }
    );

/** What {@link CantonPrivyOrganization.deadline} takes. */
export interface CantonPrivyOrganizationDeadlineOptions {
  readonly type: "transfer" | "burn.request";
  /** The deadline the app wants; defaults to the end of the approval window plus 24 hours (transfer) or 7 days (burn). */
  readonly executeBefore?: Date;
}

/** What {@link CantonPrivyOrganization.deadline} returns: the deadline to build with, and the approval window it leaves. */
export interface CantonPrivyOrganizationDeadline {
  readonly executeBefore: Date;
  readonly ttlMs: number;
}

/**
 * Where a proposal stands. `pending` counts the current members who approved (`approvals`) against the threshold
 * (`required`). `executed` carries what the proposal did, by `kind`. `rejected`, `expired` and `failed` are final:
 * nothing was submitted, allocated or changed, and nothing can be any more (propose again); `code` says why
 * (`USER_REJECTED`, `SIGNING_REQUEST_EXPIRED`, or for `failed` `PRIVY_POLICY_DENIED` when Privy's policy refused to
 * sign, `PRIVY_SIGNING_FAILED`, `STATE_CONFLICT` when the signers changed since the proposal, `LEDGER_REJECTED`). Every
 * other failure is thrown.
 */
export type CantonPrivyOrganizationStatus =
  | {
      readonly state: "pending";
      readonly approvals: number;
      readonly required: number;
      /** When the proposal (and its Privy intent) expires, in Unix milliseconds. */
      readonly expiresAtMs: number;
    }
  | {
      readonly state: "executed";
      readonly kind: "transaction";
      readonly updateId: string;
      readonly commandId: string;
      readonly completionOffset: number;
    }
  | {
      readonly state: "executed";
      readonly kind: "party";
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
      readonly state: "rejected" | "expired" | "failed";
      readonly code: CantonPrivyErrorCode;
    };

/**
 * An organization bound to its server, acting in process (the server's `writes` is not asked; its account,
 * organization actor and command policy are).
 */
export interface CantonPrivyOrganization<TCaller = unknown> {
  /** Finds or creates the organization's Privy wallet (owned by `wallet.keyQuorum`). No server call, no party. */
  createWallet(
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<CantonPrivyOrganizationWallet>;
  /** Proposes a transaction, the party or a signers change, and returns the ticket to store. Nothing is signed yet. */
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
  /** Rejects the proposal at Privy (and closes it at the server), so it can never execute. */
  reject(
    ticket: CantonPrivyOrganizationTicket,
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<CantonPrivyOrganizationStatus>;
  /** The signers changes the app holds no ticket for (an intent created but never stored, or applied unrecorded). */
  recoverSigners(
    options?: CantonPrivyOrganizationCallOptions,
  ): Promise<readonly CantonPrivyOrganizationSignersTicket[]>;
}

const SPEC_KEYS = [
  "wallet",
  "partyId",
  "actions",
  "auth",
  "authorizeSigners",
] as const;

/** `server.organization(spec)`. */
export function createOrganizationFacade<TCaller>(
  context: BackendContext<TCaller>,
  // TODO(H1): `CantonPrivyServer.organization(spec: CantonPrivyOrganizationSpec<TCaller>)` in options.ts, so `auth` is
  // typed as the server's caller; until then the spec's `auth` is the caller the app's policy reads.
  spec: CantonPrivyOrganizationSpec<TCaller> | CantonPrivyOrganizationSpec,
): CantonPrivyOrganization<TCaller> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(spec as unknown) || !hasOnlyKeys(spec as never, SPEC_KEYS)) {
    throw invalid(
      `organization takes { ${SPEC_KEYS.join(", ")} } (all but wallet optional).`,
    );
  }
  const actions = readActions(spec.actions);
  if (
    spec.authorizeSigners !== undefined &&
    typeof spec.authorizeSigners !== "function"
  ) {
    throw invalid("authorizeSigners must be a function.");
  }
  const wallet = bindServerWallet(context, spec.wallet, "organization");
  const backend = inProcessBackend(context);
  const { audience } = context.options;
  const { partyId, authorizeSigners } = spec;
  const now = context.now;
  const caller = (): CantonPrivyServerWalletAuth<TCaller> => {
    if (spec.auth === undefined) {
      throw invalid(
        "This organization call needs the spec's auth: the caller acting now.",
      );
    }
    return spec.auth as CantonPrivyServerWalletAuth<TCaller>;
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
  const signersOptions = () => {
    if (authorizeSigners === undefined) {
      throw invalid(
        "Signers calls need the spec's authorizeSigners: the app's own decision who may change the organization's signers.",
      );
    }
    return { wallet, authorizeActor: authorizeSigners, now };
  };
  const call = (options: CantonPrivyOrganizationCallOptions | undefined) =>
    options?.signal !== undefined ? { signal: options.signal } : {};

  /**
   * Before a transaction proposal may execute, its command, read from the binding token (the backend authenticates
   * the token's MAC before anything runs), decides: a CNTN token command must still be a declared action and the one
   * the ticket names, and a ticket that names an action must carry that action's command. The ticket's own `action`
   * field is not trusted on its own: stripping it does not skip the declared list.
   */
  const recheckAction = (ticket: unknown): void => {
    const named = isRecord(ticket) ? ticket["action"] : undefined;
    const prepared = isRecord(ticket) ? ticket["prepared"] : undefined;
    const state = isRecord(prepared)
      ? bindingTokenState(
          prepared as unknown as CantonPrivyOrganizationTransactionTicket["prepared"],
        )
      : null;
    const command =
      state === null ? null : parseCantonTokenCommand(state["command"]);
    if (command === null) {
      if (named === undefined) return;
      throw new CantonPrivyError(
        "SUBMISSION_MISMATCH",
        "input",
        "The proposal's command is not the action its ticket names.",
      );
    }
    if (!(actions as readonly string[]).includes(command.action)) {
      throw new CantonPrivyError(
        "POLICY_DENIED",
        "policy",
        "The proposal's action is no longer one of the organization's declared actions; it can only be rejected.",
        { safeContext: { action: command.action } },
      );
    }
    if (named !== command.action) {
      throw new CantonPrivyError(
        "SUBMISSION_MISMATCH",
        "input",
        "The proposal's command is not the action its ticket names.",
      );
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
              command: checked.command,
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
              ...signersOptions(),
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
          default:
            throw invalid("propose's kind is transaction, party or signers.");
        }
      }),

    status: (ticket, options) =>
      settle(async () => {
        switch (organizationTicketKind(ticket)) {
          case "transaction":
            recheckAction(ticket);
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
                ...signersOptions(),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationSignersTicket,
              }),
            );
        }
      }),

    approve: (ticket, approval, options) =>
      settle(async () => {
        switch (organizationTicketKind(ticket)) {
          case "transaction":
            recheckAction(ticket);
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
                ...signersOptions(),
                ...call(options),
                ticket: ticket as CantonPrivyOrganizationSignersTicket,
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
              ...signersOptions(),
              ...call(options),
              ticket: ticket as CantonPrivyOrganizationSignersTicket,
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
  };
  return Object.freeze(facade);
}

/** The declared actions: CNTN actions, at least one, each once; default every CNTN action. */
function readActions(
  value: unknown,
): readonly CantonPrivyOrganizationTokenAction[] {
  if (value === undefined) return CNTN_TOKEN_ACTIONS;
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    !value.every(
      (action: unknown) =>
        typeof action === "string" &&
        (CNTN_TOKEN_ACTIONS as readonly string[]).includes(action),
    ) ||
    new Set(value).size !== value.length
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "actions must be distinct CNTN token actions (at least one).",
    );
  }
  return Object.freeze([...(value as CantonPrivyOrganizationTokenAction[])]);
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
