/** Privy intents of an organization wallet: read, list and check against the proposal. */

import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyPreparedOperation } from "../../core/wire.js";
import type { PrivyAuthorizationRequest } from "../../core/wire-organization.js";
import { readPrivyAuthorizationRequest } from "../../internal/organization-ticket.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { throwIfAborted } from "../../provider/seam.js";
import type {
  ManagedSpec,
  PrivyIntentApproval,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyRawSignIntentRecord,
} from "../managed/types.js";
import {
  MAX_QUORUM_MEMBERS,
  raceAbortSignal,
  wrapManagedError,
} from "../managed/wallet.js";
import type { OrganizationContext } from "./wallet.js";

/** The adapter's listing of one resource's intents, checked: each on that resource, at most 1,000. */
export async function listIntents(
  spec: ManagedSpec,
  query: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: "RAW_SIGN" | "KEY_QUORUM";
  },
  signal: AbortSignal | undefined,
): Promise<readonly PrivyIntentRecord[]> {
  const raw = await callIntentAdapterRaw(
    () =>
      spec.privy.listIntents!.call(spec.privy, {
        ...query,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intents could not be listed.",
    "wallet",
  );
  if (!Array.isArray(raw) || raw.length > MAX_LISTED_INTENTS) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid intent listing.",
    );
  }
  const records = raw.map((entry: unknown) =>
    parseIntentRecord(entry, "wallet"),
  );
  if (
    records.some(
      (record) =>
        intentResourceId(record) !== query.resourceId ||
        (query.status !== undefined && record.status !== query.status),
    )
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy's intent listing names another resource or status.",
    );
  }
  return records;
}

/**
 * One page of the adapter's listing of one resource's intents (`listIntentPage`), checked: each on that resource and
 * of that status, at most {@link MAX_LISTED_INTENTS}, and a cursor that is one bounded line.
 */
export async function listIntentPage(
  spec: ManagedSpec,
  query: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: "RAW_SIGN" | "KEY_QUORUM";
    readonly cursor?: string;
  },
  signal: AbortSignal | undefined,
): Promise<{
  readonly intents: readonly PrivyIntentRecord[];
  readonly next?: string;
}> {
  const raw = await callIntentAdapterRaw(
    () =>
      spec.privy.listIntentPage!.call(spec.privy, {
        ...query,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intents could not be listed.",
    "wallet",
  );
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid intent listing.",
    );
  if (!isRecord(raw) || !hasOnlyKeys(raw, ["intents", "next"])) {
    throw invalid();
  }
  const listed = raw["intents"];
  const next = raw["next"];
  if (
    !Array.isArray(listed) ||
    listed.length > MAX_LISTED_INTENTS ||
    (next !== undefined &&
      (typeof next !== "string" ||
        next.length === 0 ||
        next.length > 1_024 ||
        /[\r\n]/u.test(next)))
  ) {
    throw invalid();
  }
  const intents = listed.map((entry: unknown) =>
    parseIntentRecord(entry, "wallet"),
  );
  if (
    intents.some(
      (record) =>
        intentResourceId(record) !== query.resourceId ||
        (query.status !== undefined && record.status !== query.status) ||
        (query.intentType !== undefined &&
          record.intentType !== query.intentType),
    )
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy's intent listing names another resource, status or type.",
    );
  }
  return Object.freeze({
    intents: Object.freeze(intents),
    ...(typeof next === "string" ? { next } : {}),
  });
}

/**
 * The request a member signs to approve `intentId` (the adapter's `intentAuthorizationRequest`), with the intent it was
 * built from, both checked: the request's shape (`readPrivyAuthorizationRequest`), its intent and timestamp the ones
 * asked for, and the intent's own ID. The caller checks the intent against the proposal.
 */
export async function requestIntentAuthorization(
  spec: ManagedSpec,
  intentId: string,
  timestamp: number,
  signal: AbortSignal | undefined,
): Promise<{
  readonly intent: PrivyIntentRecord;
  readonly request: PrivyAuthorizationRequest;
}> {
  const raw = await callIntentAdapterRaw(
    () =>
      spec.privy.intentAuthorizationRequest!.call(spec.privy, {
        intentId,
        timestamp,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent's approval request could not be built.",
    "raw-sign",
  );
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "The adapter returned an invalid approval request.",
    );
  if (!isRecord(raw) || !hasOnlyKeys(raw, ["intent", "request"])) {
    throw invalid();
  }
  const intent = parseIntentRecord(raw["intent"]);
  let request: PrivyAuthorizationRequest;
  try {
    request = readPrivyAuthorizationRequest(raw["request"]);
  } catch {
    throw invalid();
  }
  if (
    intent.intentId !== intentId ||
    request.intentId !== intentId ||
    request.input.timestamp !== timestamp
  ) {
    throw invalid();
  }
  return { intent, request };
}

export type IntentAdapterMethod =
  | "createRawSignIntent"
  | "createKeyQuorumUpdateIntent"
  | "getIntent"
  | "authorizeIntent"
  | "rejectIntent"
  | "listIntents"
  | "listIntentPage"
  | "intentAuthorizationRequest";

export async function readIntent(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  signal: AbortSignal | undefined,
): Promise<PrivyRawSignIntentRecord> {
  const record = await callIntentAdapter(
    () =>
      org.adapter.getIntent!.call(org.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent could not be read.",
  );
  assertIntentMatches(record, org, ticket);
  return record;
}

/** Calls one intent method of the adapter: its answer parsed, or `PRIVY_UNAVAILABLE` with the cause. */
export async function callIntentAdapter(
  call: () => Promise<PrivyIntentRecord>,
  signal: AbortSignal | undefined,
  message: string,
  phase: "raw-sign" | "wallet" = "raw-sign",
): Promise<PrivyIntentRecord> {
  return parseIntentRecord(
    await callIntentAdapterRaw(call, signal, message, phase),
    phase,
  );
}

/**
 * Asks Privy to count one approval (`authorizeIntent`). Once the request may have left (the signal had not aborted
 * before it), the approval can have met the threshold and Privy can have signed, so no failure of it is `not-submitted`:
 * a lost answer, a cancellation mid-call or an answer that fails its checks is `unknown` (read the intent again with a
 * resume before proposing anything again).
 */
export async function authorizeAtPrivy<T>(
  signal: AbortSignal | undefined,
  phase: "raw-sign" | "wallet",
  call: () => Promise<T>,
): Promise<T> {
  throwIfAborted(signal, phase);
  try {
    return await call();
  } catch (error) {
    throw approvalOutcomeUnknown(error);
  }
}

/** `error` with outcome `unknown` when it said `not-submitted`; anything else unchanged. */
function approvalOutcomeUnknown(error: unknown): unknown {
  if (
    !(error instanceof CantonPrivyError) ||
    error.outcome !== "not-submitted"
  ) {
    return error;
  }
  return new CantonPrivyError(error.code, error.phase, error.message, {
    retryable: error.retryable,
    safeContext: error.safeContext,
    category: error.category,
    outcome: "unknown",
    ...(error.rpcCode !== undefined ? { rpcCode: error.rpcCode } : {}),
    ...(error.cantonErrorId !== undefined
      ? { cantonErrorId: error.cantonErrorId }
      : {}),
    ...(error.reason !== undefined ? { reason: error.reason } : {}),
    ...(error.retryAfterMs !== undefined
      ? { retryAfterMs: error.retryAfterMs }
      : {}),
    cause: error,
  });
}

/** Calls one intent method of the adapter: its raw answer, or `PRIVY_UNAVAILABLE` with the cause. */
async function callIntentAdapterRaw(
  call: () => Promise<unknown>,
  signal: AbortSignal | undefined,
  message: string,
  phase: "raw-sign" | "wallet",
): Promise<unknown> {
  throwIfAborted(signal, phase);
  let raw: unknown;
  try {
    raw = await raceAbortSignal(call, signal, phase);
  } catch (cause) {
    throwIfAborted(signal, phase);
    throw wrapManagedError(cause, "PRIVY_UNAVAILABLE", phase, message, true);
  }
  throwIfAborted(signal, phase);
  return raw;
}

const INTENT_STATUSES: ReadonlySet<string> = new Set<PrivyIntentStatus>([
  "pending",
  "processing",
  "executed",
  "failed",
  "expired",
  "rejected",
  "dismissed",
]);

/** The most intents one listing may hold: more is refused rather than read in part. */
const MAX_LISTED_INTENTS = 1_000;

/**
 * An adapter's intent answer, checked: the fields every intent has, then the type's own (`RAW_SIGN`, `KEY_QUORUM` or
 * `OTHER`). `PRIVY_INVALID_RESPONSE` for anything else.
 */
export function parseIntentRecord(
  value: unknown,
  phase: "raw-sign" | "wallet" = "raw-sign",
): PrivyIntentRecord {
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      phase,
      "Privy returned an invalid intent.",
    );
  if (!isRecord(value)) throw invalid();
  const text = (field: unknown): string => {
    if (
      typeof field !== "string" ||
      !field.trim() ||
      field.length > 512 ||
      /[\r\n]/u.test(field)
    ) {
      throw invalid();
    }
    return field.trim();
  };
  const ids = (field: unknown): readonly string[] => {
    if (!Array.isArray(field) || field.length > 1_000) throw invalid();
    return Object.freeze(field.map(text));
  };
  const time = (field: unknown): number => {
    if (typeof field !== "number" || !Number.isFinite(field)) throw invalid();
    return field;
  };
  const status = value["status"];
  if (typeof status !== "string" || !INTENT_STATUSES.has(status)) {
    throw invalid();
  }
  const common = {
    intentId: text(value["intentId"]),
    status: status as PrivyIntentStatus,
    expiresAtMs: time(value["expiresAtMs"]),
    createdAtMs: time(value["createdAtMs"]),
  };
  // Who approved, per quorum: required for a raw-sign or key-quorum intent (the core counts it against the current
  // signers before it executes a signed intent), so an adapter that leaves it out is refused here, never read as
  // "nobody approved".
  const readApprovals = (): readonly PrivyIntentApproval[] => {
    const approvalsValue = value["approvals"];
    if (
      !Array.isArray(approvalsValue) ||
      approvalsValue.length > MAX_QUORUM_MEMBERS
    ) {
      throw invalid();
    }
    return Object.freeze(
      approvalsValue.map((entry: unknown): PrivyIntentApproval => {
        if (
          !isRecord(entry) ||
          !Number.isSafeInteger(entry["threshold"]) ||
          !Number.isSafeInteger(entry["approved"]) ||
          (entry["threshold"] as number) < 0 ||
          (entry["approved"] as number) < 0
        ) {
          throw invalid();
        }
        const keyQuorumId = entry["keyQuorumId"];
        const memberUserIds = entry["memberUserIds"];
        const memberKeys = entry["memberAuthorizationPublicKeysDer"];
        // Both or neither: one without the other cannot tell which signers the intent was opened under.
        if ((memberUserIds === undefined) !== (memberKeys === undefined)) {
          throw invalid();
        }
        return Object.freeze({
          threshold: entry["threshold"] as number,
          approved: entry["approved"] as number,
          ...(keyQuorumId !== undefined
            ? { keyQuorumId: text(keyQuorumId) }
            : {}),
          signedUserIds: ids(entry["signedUserIds"]),
          signedAuthorizationPublicKeysDer: ids(
            entry["signedAuthorizationPublicKeysDer"],
          ),
          ...(memberUserIds !== undefined
            ? {
                memberUserIds: ids(memberUserIds),
                memberAuthorizationPublicKeysDer: ids(memberKeys),
              }
            : {}),
        });
      }),
    );
  };
  switch (value["intentType"]) {
    case "RAW_SIGN": {
      const signatureHex = value["signatureHex"];
      if (signatureHex !== undefined && typeof signatureHex !== "string") {
        throw invalid();
      }
      const actionStatusCode = value["actionStatusCode"];
      if (
        actionStatusCode !== undefined &&
        (typeof actionStatusCode !== "number" ||
          !Number.isSafeInteger(actionStatusCode))
      ) {
        throw invalid();
      }
      return Object.freeze({
        ...common,
        intentType: "RAW_SIGN",
        walletId: text(value["walletId"]),
        hashHex: text(value["hashHex"]),
        ...(signatureHex !== undefined ? { signatureHex } : {}),
        ...(actionStatusCode !== undefined ? { actionStatusCode } : {}),
        approvals: readApprovals(),
      });
    }
    case "KEY_QUORUM": {
      const update = value["update"];
      if (
        !isRecord(update) ||
        !hasOnlyKeys(update, [
          "threshold",
          "userIds",
          "authorizationPublicKeysDer",
          "nestedKeyQuorumIds",
          "displayName",
        ])
      ) {
        throw invalid();
      }
      const threshold = update["threshold"];
      if (
        threshold !== undefined &&
        (typeof threshold !== "number" || !Number.isSafeInteger(threshold))
      ) {
        throw invalid();
      }
      const displayName = update["displayName"];
      if (displayName !== undefined && typeof displayName !== "string") {
        throw invalid();
      }
      const actionStatusCode = value["actionStatusCode"];
      if (
        actionStatusCode !== undefined &&
        (typeof actionStatusCode !== "number" ||
          !Number.isSafeInteger(actionStatusCode))
      ) {
        throw invalid();
      }
      const executedAtMs = value["executedAtMs"];
      const optional = (key: string) =>
        update[key] === undefined ? {} : { [key]: ids(update[key]) };
      return Object.freeze({
        ...common,
        intentType: "KEY_QUORUM",
        keyQuorumId: text(value["keyQuorumId"]),
        update: Object.freeze({
          ...(threshold !== undefined ? { threshold } : {}),
          ...optional("userIds"),
          ...optional("authorizationPublicKeysDer"),
          ...optional("nestedKeyQuorumIds"),
          ...(displayName !== undefined ? { displayName } : {}),
        }),
        ...(actionStatusCode !== undefined ? { actionStatusCode } : {}),
        ...(executedAtMs !== undefined
          ? { executedAtMs: time(executedAtMs) }
          : {}),
        approvals: readApprovals(),
      });
    }
    case "OTHER":
      return Object.freeze({
        ...common,
        intentType: "OTHER",
        privyIntentType: text(value["privyIntentType"]),
        resourceId: text(value["resourceId"]),
      });
    default:
      throw invalid();
  }
}

/** The resource an intent acts on: the wallet, the key quorum, or whatever Privy names. */
function intentResourceId(record: PrivyIntentRecord): string {
  switch (record.intentType) {
    case "RAW_SIGN":
      return record.walletId;
    case "KEY_QUORUM":
      return record.keyQuorumId;
    case "OTHER":
      return record.resourceId;
  }
}

/** Privy's approvals as a status shows them: per quorum, its threshold and how many approved. */
export function approvalCounts(
  approvals: readonly PrivyIntentApproval[],
): readonly { readonly threshold: number; readonly approved: number }[] {
  return Object.freeze(
    approvals.map(({ threshold, approved }) =>
      Object.freeze({ threshold, approved }),
    ),
  );
}

/**
 * The intent must be the ticket's: the same ID, a raw-sign intent on this wallet, over exactly the prepared hash. A
 * mismatch is refused before anything is approved, rejected or executed.
 */
export function assertIntentMatches(
  record: PrivyIntentRecord,
  org: OrganizationContext,
  ticket: {
    readonly intentId?: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
): asserts record is PrivyRawSignIntentRecord {
  const mismatch = () =>
    new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "raw-sign",
      "The Privy intent is not this wallet's signature of the prepared operation.",
      { safeContext: { operationId: ticket.prepared.operationId } },
    );
  if (record.intentType !== "RAW_SIGN") throw mismatch();
  const hash = record.hashHex.toLowerCase().replace(/^0x/u, "");
  if (
    (ticket.intentId !== undefined && record.intentId !== ticket.intentId) ||
    record.walletId !== org.wallet.walletId ||
    hash !== ticket.prepared.payloadHex.toLowerCase()
  ) {
    throw mismatch();
  }
}
