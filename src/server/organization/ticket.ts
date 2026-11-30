/** Organization tickets: the app's record of a proposal, parsed back and authenticated against the backend. */

import { CantonPrivyError } from "../../core/errors.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type { CantonPrivyPreparedOperation } from "../../core/wire.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { sameKey } from "../../internal/issuer.js";
import { parseCantonPrivyPreparedOperation } from "../../internal/operation.js";
import {
  CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS,
  type CantonPrivyOrganizationOperationKind,
} from "../backend/options.js";
import { validateRequiredString } from "../ledger-shared.js";
import type { CantonPrivyOrganizationDraft } from "./transaction.js";
import type { OrganizationContext } from "./wallet.js";

/**
 * What a proposal leaves with the app, to store (in its own database, next to the proposal) and pass back to
 * {@link resumeCantonPrivyOrganizationTransaction} from any instance. It holds no secret: the prepared operation is the
 * backend's signed binding token (which carries the prepared transaction), and every field is checked again on resume,
 * against the backend's secret, the wallet and Privy's intent.
 */
export interface CantonPrivyOrganizationTicket {
  readonly version: 1;
  readonly walletId: string;
  /** Privy's raw-sign intent for the prepared hash. */
  readonly intentId: string;
  readonly prepared: CantonPrivyPreparedOperation;
}

/**
 * A stored ticket, checked again: its shape, the wallet, and that the prepared operation is this audience's, this
 * party's and key's transaction within the longest organization lifetime. Its expiry is judged with the intent's status,
 * and its binding token by the backend.
 */
export function parseOrganizationTicket(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationTicket {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["version", "walletId", "intentId", "prepared"]) ||
    value["version"] !== 1
  ) {
    throw invalidOrganizationRecord("The organization ticket is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalidOrganizationRecord(
      "The organization ticket names another wallet.",
    );
  }
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  return Object.freeze({
    version: 1,
    walletId: org.wallet.walletId,
    intentId,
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
    !sameKey(prepared.publicKeyBase64, org.account.publicKeyBase64) ||
    !Number.isFinite(lifetime) ||
    lifetime <= 0 ||
    lifetime > CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS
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
      ...(kind === "party" ? { kind } : {}),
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

/** -32002 for an operation already closed or submitted: the replay store cannot tell which. */
export function closedOrSubmitted(operationId: string): CantonPrivyCip103Error {
  return new CantonPrivyCip103Error(
    CODES.resourceUnavailable,
    "This operation was already closed or submitted; its outcome is unknown.",
    { operationId },
  );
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
