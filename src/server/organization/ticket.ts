/** Organization tickets: the app's record of a proposal, parsed back and authenticated against the backend. */

import { CantonPrivyError } from "../../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type { CantonPrivyPreparedOperation } from "../../core/wire.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { sameKey } from "../../internal/issuer.js";
import { parseCantonPrivyPreparedOperation } from "../../internal/operation.js";
import { ORGANIZATION_MAX_TTL_MS } from "../backend/options.js";
import type { CantonPrivyOrganizationOperationKind } from "../../core/policy-types.js";
import type { CantonPrivyOrganizationApprover } from "../backend/organization-op.js";
import { validateRequiredString } from "../ledger-shared.js";
import { CNTN_TOKEN_ACTIONS } from "../../core/token-actions.js";
import type { CantonPrivyOrganizationChangeTicket } from "./change.js";
import type { CantonPrivyOrganizationPartyTicket } from "./party.js";
import type { CantonPrivyOrganizationSignersTicket } from "./signers.js";
import type { CantonPrivyOrganizationTokenAction } from "./token-actions.js";
import type { CantonPrivyOrganizationDraft } from "./transaction.js";
import type { OrganizationContext } from "./wallet.js";

/**
 * A transaction proposal's ticket: what the app stores (in its own database, next to the proposal) and passes back to
 * `server.organization(spec).status()`, `approve()` or `reject()` from any instance. It holds no secret: the prepared
 * operation is the backend's signed binding token (which carries the prepared transaction), and every field is
 * checked again on every call, against the backend's secret, the wallet and Privy's intent.
 */
export interface CantonPrivyOrganizationTransactionTicket {
  readonly version: 1;
  readonly kind: "transaction";
  readonly walletId: string;
  /** Privy's raw-sign intent for the prepared hash. */
  readonly intentId: string;
  /**
   * The token action it was proposed as (absent for a raw submission). Before it executes, the action must still be
   * one of the organization's declared actions, and the command the binding token carries must still read as it.
   */
  readonly action?: CantonPrivyOrganizationTokenAction;
  readonly prepared: CantonPrivyPreparedOperation;
}

/**
 * What `server.organization(spec).propose()` returns, to store next to the proposal: one `kind` per proposal (a
 * transaction, the organization's party, a change of its signers, or a change of its wallet's owner, additional
 * signers or policies), `version: 1`. Plain JSON: store it as
 * `JSON.stringify(ticket)` and pass `JSON.parse` of it back. It holds no secret.
 */
export type CantonPrivyOrganizationTicket =
  | CantonPrivyOrganizationTransactionTicket
  | CantonPrivyOrganizationPartyTicket
  | CantonPrivyOrganizationSignersTicket
  | CantonPrivyOrganizationChangeTicket;

/** The fields of each ticket kind, in the order the SDK writes them. */
export const ORGANIZATION_TICKET_FIELDS = Object.freeze({
  transaction: Object.freeze([
    "version",
    "kind",
    "walletId",
    "intentId",
    "action",
    "prepared",
  ]),
  party: Object.freeze(["version", "kind", "walletId", "intentId", "prepared"]),
  signers: Object.freeze([
    "version",
    "kind",
    "walletId",
    "intentId",
    "from",
    "to",
  ]),
  change: Object.freeze([
    "version",
    "kind",
    "walletId",
    "intentId",
    "from",
    "change",
  ]),
} as const);

/**
 * A stored ticket's kind, read before anything else (`INVALID_SIGNING_REQUEST` for anything but a version 1 ticket of
 * a known kind). Each kind's own parser checks the rest against the wallet.
 */
export function organizationTicketKind(
  value: unknown,
): CantonPrivyOrganizationTicket["kind"] {
  const kind = isRecord(value) ? value["kind"] : undefined;
  if (
    !isRecord(value) ||
    value["version"] !== 1 ||
    (kind !== "transaction" &&
      kind !== "party" &&
      kind !== "signers" &&
      kind !== "change")
  ) {
    throw invalidOrganizationRecord(
      "The organization ticket is invalid: it must be a version 1 ticket of kind transaction, party, signers or change.",
    );
  }
  return kind;
}

/** The ticket's action, when it names one: a CNTN action, or `INVALID_SIGNING_REQUEST`. */
function readTicketAction(
  value: unknown,
): CantonPrivyOrganizationTokenAction | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    !(CNTN_TOKEN_ACTIONS as readonly string[]).includes(value)
  ) {
    throw invalidOrganizationRecord(
      "The organization ticket's action is invalid.",
    );
  }
  return value as CantonPrivyOrganizationTokenAction;
}

/**
 * A stored ticket, checked again: its shape, the wallet, and that the prepared operation is this audience's, this
 * party's and key's transaction within the longest organization lifetime. Its expiry is judged with the intent's status,
 * and its binding token by the backend.
 */
export function parseOrganizationTicket(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationTransactionTicket {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ORGANIZATION_TICKET_FIELDS.transaction) ||
    value["version"] !== 1 ||
    value["kind"] !== "transaction"
  ) {
    throw invalidOrganizationRecord("The organization ticket is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalidOrganizationRecord(
      "The organization ticket names another wallet.",
    );
  }
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  const action = readTicketAction(value["action"]);
  return Object.freeze({
    version: 1,
    kind: "transaction",
    walletId: org.wallet.walletId,
    intentId,
    ...(action !== undefined ? { action } : {}),
    prepared: parseOrganizationPrepared(value["prepared"], org, "ticket"),
  });
}

/** A stored draft, checked as a ticket is (see {@link parseOrganizationTicket}), before its intent is opened. */
export function parseOrganizationDraft(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationDraft {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["version", "walletId", "prepared"]) ||
    value["version"] !== 1
  ) {
    throw invalidOrganizationRecord("The organization draft is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalidOrganizationRecord(
      "The organization draft names another wallet.",
    );
  }
  return Object.freeze({
    version: 1,
    walletId: org.wallet.walletId,
    prepared: parseOrganizationPrepared(value["prepared"], org, "draft"),
  });
}

function invalidOrganizationRecord(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}

/** A stored prepared operation: this audience's, this party's and key's transaction, within the longest lifetime. */
function parseOrganizationPrepared(
  value: unknown,
  org: OrganizationContext,
  label: "ticket" | "draft",
): CantonPrivyPreparedOperation {
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = parseCantonPrivyPreparedOperation(value);
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `The organization ${label}'s prepared operation is invalid.`,
      { cause },
    );
  }
  const lifetime =
    Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt);
  if (
    prepared.audience !== org.audience ||
    prepared.purpose !== "interactive-submission" ||
    prepared.partyId !== org.account.partyId ||
    !sameKey(prepared.publicKeyDer, org.account.publicKeyDer) ||
    !Number.isFinite(lifetime) ||
    lifetime <= 0 ||
    lifetime > ORGANIZATION_MAX_TTL_MS
  ) {
    throw invalidOrganizationRecord(
      `The organization ${label}'s prepared operation is not this party's.`,
    );
  }
  return prepared;
}

/**
 * Asks the backend (`organizationAction`) whether the caller may `action` the ticket's operation (`inspect`, for a
 * resume, asks no one and accepts an expired operation), and returns the ticket with the operation the binding token
 * authenticates. Every field of the stored ticket's operation must be that
 * operation's: a ticket that kept a valid binding token but swapped its payload (and its intent) for another proposal's
 * is `SIGNER_PARTY_MISMATCH`, before Privy is asked anything, so an approval or a rejection only ever reaches the intent
 * over the authenticated hash.
 */
export async function authenticateOrganizationTicket<
  TTicket extends { readonly prepared: CantonPrivyPreparedOperation },
>(
  org: OrganizationContext,
  ticket: TTicket,
  action: "approve" | "reject" | "inspect",
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind = "transaction",
  /** For `approve`: whose approval it is, for `policy.organization.actor`. */
  approver?: CantonPrivyOrganizationApprover,
): Promise<{
  readonly ticket: TTicket;
  /** The store's read-only check reported the operation already claimed (only a rejection gets this far with it). */
  readonly claimed: boolean;
}> {
  const result = await org.client.call(
    "organizationAction",
    org.account,
    {
      action,
      kind,
      ...(approver !== undefined && action === "approve" ? { approver } : {}),
      operationId: ticket.prepared.operationId,
      requestId: ticket.prepared.requestId,
      bindingToken: ticket.prepared.bindingToken,
    },
    signal ? { signal } : {},
  );
  let authenticated: CantonPrivyPreparedOperation | undefined;
  try {
    authenticated = isRecord(result)
      ? parseCantonPrivyPreparedOperation(result["operation"])
      : undefined;
  } catch {
    authenticated = undefined;
  }
  if (authenticated === undefined) {
    throw new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend did not return the authenticated operation.",
    );
  }
  if (!sameJson(authenticated, ticket.prepared)) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "raw-sign",
      "The organization ticket is not the operation its binding token authenticates.",
      { safeContext: { operationId: authenticated.operationId } },
    );
  }
  // Already closed (another intent's unsigned end) or submitted, as the store's read-only check reports: never
  // `pending`, and no further approval is recorded. A rejection still goes ahead (it ends a dangling intent).
  const claimed = isRecord(result) && result["claimed"] === true;
  if (claimed && action !== "reject") {
    throw closedOrSubmitted(authenticated.operationId);
  }
  return {
    ticket: Object.freeze({ ...ticket, prepared: authenticated }),
    claimed,
  };
}

/** The -32002 errors {@link closedOrSubmitted} made: the replay store reported the operation claimed. */
const CLAIMED = new WeakSet<object>();

/** -32002 for an operation already closed or submitted: the replay store cannot tell which. */
export function closedOrSubmitted(operationId: string): CantonProviderError {
  const error = new CantonProviderError(
    CODES.resourceUnavailable,
    "This operation was already closed or submitted; its outcome is unknown.",
    { operationId },
  );
  CLAIMED.add(error);
  return error;
}

/** Whether the error says the replay store holds the operation's claim (closed or submitted by an earlier call). */
export function isClaimedError(error: unknown): boolean {
  return typeof error === "object" && error !== null && CLAIMED.has(error);
}

/** Deep equality of two JSON values, whatever their object key order (a stored ticket may come back reordered). */
function sameJson(left: unknown, right: unknown): boolean {
  if (Array.isArray(left) || Array.isArray(right)) {
    return (
      Array.isArray(left) &&
      Array.isArray(right) &&
      left.length === right.length &&
      left.every((item, index) => sameJson(item, right[index]))
    );
  }
  if (isRecord(left) || isRecord(right)) {
    if (!isRecord(left) || !isRecord(right)) return false;
    const keys = Object.keys(left);
    return (
      keys.length === Object.keys(right).length &&
      keys.every(
        (key) => Object.hasOwn(right, key) && sameJson(left[key], right[key]),
      )
    );
  }
  return Object.is(left, right);
}
