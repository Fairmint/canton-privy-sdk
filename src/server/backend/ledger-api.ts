/** `ledgerApi`: the read-only Ledger API calls a provider may make, each pinned to the caller's party. */

import type { Cip103Account } from "../../core/cip103-types.js";
import { CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type { CantonLedgerRead } from "../../internal/rules.js";
import { UNSERVED_HTTP_STATUSES } from "../ledger-shared.js";
import type { BackendContext } from "./context.js";
import { ledgerFailure } from "./errors.js";

export const DEFAULT_MAX_PAGE_SIZE = 1_000;

/** The smallest cap on a paged read's `maxPageSize`: wallets page active contracts 200 at a time. */
export const MIN_MAX_PAGE_SIZE = 200;

/** The longest `stream_idle_timeout_ms` a read may ask the participant to wait for more elements. */
export const MAX_STREAM_IDLE_TIMEOUT_MS = 30_000;

/** Most identifier filters one read's party filter may carry. */
const MAX_CUMULATIVE_FILTERS = 100;

type ReadQuery = NonNullable<
  Extract<CantonLedgerRead, { readonly requestMethod: "post" }>["query"]
>;

/**
 * Serves one provider read: `GET /v2/state/ledger-end`, and `POST /v2/state/active-contracts-page`,
 * `/v2/state/active-contracts` and `/v2/updates`. Every event filter is rebuilt for the caller's party alone: a filter
 * for any party (`filtersForAnyParty`) becomes the caller's, and one naming another party is refused (4100). `query`
 * may be empty or carry the read's known keys, bounded (`limit` up to the backend's `maxPageSize`, which the updates
 * read always sends; `stream_idle_timeout_ms` up to {@link MAX_STREAM_IDLE_TIMEOUT_MS}); `path` is refused (4200).
 */
export async function ledgerApi<TAuth>(
  ctx: BackendContext<TAuth>,
  account: Cip103Account,
  params: unknown,
  signal: AbortSignal | undefined,
): Promise<unknown> {
  const { ledger, fail, badParams, maxPageSize } = ctx;
  const usage = "ledgerApi takes { requestMethod, resource, body?, query? }.";
  if (!isRecord(params)) throw badParams(usage);
  if ("path" in params) {
    throw fail(
      CODES.unsupportedMethod,
      "ledgerApi path parameters are not supported: put the values in resource.",
    );
  }
  if (!hasOnlyKeys(params, ["requestMethod", "resource", "body", "query"])) {
    throw badParams(usage);
  }
  const method =
    typeof params["requestMethod"] === "string"
      ? params["requestMethod"].toLowerCase()
      : undefined;
  const resource = params["resource"];
  const body = params["body"];
  const rawQuery = params["query"];
  if (rawQuery !== undefined && !isRecord(rawQuery)) {
    throw badParams("query must be an object.");
  }
  const queryKeys = Object.keys(rawQuery ?? {});
  let read: CantonLedgerRead;
  if (method === "get" && resource === "/v2/state/ledger-end") {
    if (body !== undefined) throw badParams("ledger-end takes no body.");
    if (queryKeys.length > 0) throw badParams("ledger-end takes no query.");
    read = { requestMethod: "get", resource: "/v2/state/ledger-end" };
  } else if (
    method === "post" &&
    resource === "/v2/state/active-contracts-page"
  ) {
    if (queryKeys.length > 0) {
      throw badParams(
        "The paged read takes no query: page with maxPageSize and pageToken.",
      );
    }
    read = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: activeContractsBody(ctx, account, body, true),
    };
  } else if (method === "post" && resource === "/v2/state/active-contracts") {
    const query = readQuery(ctx, rawQuery);
    read = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: activeContractsBody(ctx, account, body, false),
      // Only a limit the caller asked for: the unpaged read is otherwise bounded by the participant's
      // `http-list-max-elements-limit`, which refuses a larger snapshot rather than truncating it.
      ...(Object.keys(query).length > 0 ? { query } : {}),
    };
  } else if (method === "post" && resource === "/v2/updates") {
    const query = readQuery(ctx, rawQuery);
    read = {
      requestMethod: "post",
      resource: "/v2/updates",
      body: updatesBody(ctx, account, body),
      // Always bounded: the updates read is paged by offset, so a cut answer is the normal case.
      query: { ...query, limit: query.limit ?? maxPageSize },
    };
  } else {
    throw fail(CODES.unsupportedMethod, "This ledger read is not offered.");
  }
  try {
    return await ledger.read(
      read,
      ...(signal !== undefined ? [{ signal }] : []),
    );
  } catch (error) {
    // A participant that does not serve this endpoint (Canton 3.5 serves the paged read as GET only): 4200, so the
    // caller falls back to the unpaged read.
    if (
      isRecord(error) &&
      typeof error["status"] === "number" &&
      UNSERVED_HTTP_STATUSES.has(error["status"])
    ) {
      throw fail(
        CODES.unsupportedMethod,
        "The participant does not serve this ledger read.",
        undefined,
        error,
      );
    }
    throw ledgerFailure(
      ctx,
      error,
      "The ledger read failed.",
      undefined,
      true,
      signal,
    );
  }
}

/** A read's `query`: only `limit` (1 to `maxPageSize`) and `stream_idle_timeout_ms`, each an integer or its digits. */
function readQuery<TAuth>(
  ctx: BackendContext<TAuth>,
  raw: Record<string, unknown> | undefined,
): ReadQuery {
  const { badParams, maxPageSize } = ctx;
  if (raw === undefined) return {};
  if (!hasOnlyKeys(raw, ["limit", "stream_idle_timeout_ms"])) {
    throw badParams("query takes only limit and stream_idle_timeout_ms.");
  }
  const integer = (value: unknown): number | undefined | null => {
    if (value === undefined) return undefined;
    const number =
      typeof value === "string" && /^[0-9]{1,15}$/u.test(value)
        ? Number(value)
        : value;
    return typeof number === "number" && Number.isSafeInteger(number)
      ? number
      : null;
  };
  const limit = integer(raw["limit"]);
  if (
    limit === null ||
    (limit !== undefined && (limit < 1 || limit > maxPageSize))
  ) {
    throw badParams(`limit must be from 1 to ${String(maxPageSize)}.`);
  }
  const idle = integer(raw["stream_idle_timeout_ms"]);
  if (
    idle === null ||
    (idle !== undefined && (idle < 0 || idle > MAX_STREAM_IDLE_TIMEOUT_MS))
  ) {
    throw badParams(
      `stream_idle_timeout_ms must be from 0 to ${String(MAX_STREAM_IDLE_TIMEOUT_MS)}.`,
    );
  }
  return {
    ...(limit !== undefined ? { limit } : {}),
    ...(idle !== undefined ? { stream_idle_timeout_ms: idle } : {}),
  };
}

/**
 * An event format rebuilt for `account`'s party alone: `{ filtersByParty: { [party]: filter }, verbose? }`. The
 * filter is the caller's filter for its own party, or its filter for any party (`filtersForAnyParty`), their
 * identifier filters together when it gave both, copied as plain JSON. A filter for another party is refused (4100):
 * the read is never silently answered for a party the caller did not name.
 */
export function eventFormatFor<TAuth>(
  ctx: BackendContext<TAuth>,
  account: Cip103Account,
  eventFormat: unknown,
  label: string,
): Readonly<Record<string, unknown>> {
  const { badParams, unauthorized } = ctx;
  if (!isRecord(eventFormat)) throw badParams(`${label} is required.`);
  if (
    !hasOnlyKeys(eventFormat, [
      "filtersByParty",
      "filtersForAnyParty",
      "verbose",
    ])
  ) {
    throw badParams(`${label} has unsupported fields.`);
  }
  const byParty = eventFormat["filtersByParty"] ?? {};
  if (!isRecord(byParty)) {
    throw badParams(`${label}.filtersByParty is invalid.`);
  }
  if (Object.keys(byParty).some((party) => party !== account.partyId)) {
    throw unauthorized("Reads are filtered to this account's party only.");
  }
  const filters = [byParty[account.partyId], eventFormat["filtersForAnyParty"]]
    .filter((filter) => filter !== undefined)
    .map((filter) => partyFilter(ctx, filter, label));
  if (filters.length === 0) {
    throw badParams(
      `${label} needs filtersByParty for this account's party or filtersForAnyParty.`,
    );
  }
  const verbose = eventFormat["verbose"];
  if (verbose !== undefined && typeof verbose !== "boolean") {
    throw badParams("verbose must be a boolean.");
  }
  // A filter without identifier filters (none, or an empty list) is a wildcard (every template), which wins over a
  // narrower one.
  const wildcard = filters.some(
    (filter) =>
      filter.cumulative === undefined || filter.cumulative.length === 0,
  );
  const cumulative = filters.flatMap((filter) => filter.cumulative ?? []);
  if (cumulative.length > MAX_CUMULATIVE_FILTERS) {
    throw badParams(`${label} has too many identifier filters.`);
  }
  return {
    filtersByParty: {
      [account.partyId]: wildcard ? {} : { cumulative },
    },
    ...(verbose !== undefined ? { verbose } : {}),
  };
}

/** One party filter, `{ cumulative?: [...] }`, copied as plain JSON. */
function partyFilter<TAuth>(
  ctx: BackendContext<TAuth>,
  filter: unknown,
  label: string,
): { readonly cumulative?: readonly unknown[] } {
  const { badParams } = ctx;
  const invalid = () => badParams(`${label}'s party filter is invalid.`);
  if (!isRecord(filter) || !hasOnlyKeys(filter, ["cumulative"]))
    throw invalid();
  const cumulative = filter["cumulative"];
  if (cumulative === undefined) return {};
  if (
    !Array.isArray(cumulative) ||
    cumulative.length > MAX_CUMULATIVE_FILTERS ||
    !cumulative.every(isRecord)
  ) {
    throw invalid();
  }
  try {
    return { cumulative: JSON.parse(JSON.stringify(cumulative)) as unknown[] };
  } catch {
    throw invalid();
  }
}

export function activeContractsBody<TAuth>(
  ctx: BackendContext<TAuth>,
  account: Cip103Account,
  body: unknown,
  paged: boolean,
): Readonly<Record<string, unknown>> {
  const { maxPageSize, badParams, unauthorized } = ctx;
  if (!isRecord(body)) throw badParams("The read needs a body.");
  if ("filter" in body) {
    throw unauthorized("Reads are filtered to this account's party only.");
  }
  const allowed = paged
    ? ["activeAtOffset", "eventFormat", "maxPageSize", "pageToken", "verbose"]
    : ["activeAtOffset", "eventFormat", "verbose"];
  if (!hasOnlyKeys(body, allowed)) {
    throw badParams("The read body has unsupported fields.");
  }
  const eventFormat = eventFormatFor(
    ctx,
    account,
    body["eventFormat"],
    "eventFormat",
  );
  if (body["verbose"] !== undefined && typeof body["verbose"] !== "boolean") {
    throw badParams("verbose must be a boolean.");
  }
  const offset = body["activeAtOffset"];
  // Required, so every read is a snapshot. The unpaged read is bounded by the participant's
  // `http-list-max-elements-limit`, which refuses a snapshot with more matches.
  if (!isOffset(offset)) {
    throw badParams("activeAtOffset must be a non-negative integer.");
  }
  const pageSize = body["maxPageSize"];
  if (
    pageSize !== undefined &&
    (typeof pageSize !== "number" ||
      !Number.isSafeInteger(pageSize) ||
      pageSize < 1 ||
      pageSize > maxPageSize)
  ) {
    throw badParams(`maxPageSize must be from 1 to ${String(maxPageSize)}.`);
  }
  const pageToken = body["pageToken"];
  if (
    pageToken !== undefined &&
    (typeof pageToken !== "string" || pageToken.length > 4_096)
  ) {
    throw badParams("pageToken is invalid.");
  }
  return {
    activeAtOffset: offset,
    ...(body["verbose"] !== undefined ? { verbose: body["verbose"] } : {}),
    eventFormat,
    // A paged read always carries a page size, so an omitted one cannot bypass the configured cap.
    ...(paged ? { maxPageSize: pageSize ?? maxPageSize } : {}),
    ...(pageToken !== undefined ? { pageToken } : {}),
  };
}

/** The transaction shapes an updates read may ask for. */
const TRANSACTION_SHAPES: readonly unknown[] = [
  "TRANSACTION_SHAPE_ACS_DELTA",
  "TRANSACTION_SHAPE_LEDGER_EFFECTS",
];

/**
 * The body of `POST /v2/updates`, rebuilt: `beginExclusive` (required), `endInclusive` (optional, not before it) and
 * `updateFormat` with `includeTransactions` (`eventFormat` and `transactionShape`) and/or `includeReassignments` (an
 * event format), each event format for the caller's party alone ({@link eventFormatFor}). The deprecated `filter` and
 * `verbose` and topology events are refused.
 */
export function updatesBody<TAuth>(
  ctx: BackendContext<TAuth>,
  account: Cip103Account,
  body: unknown,
): Readonly<Record<string, unknown>> {
  const { badParams, unauthorized } = ctx;
  if (!isRecord(body)) throw badParams("The read needs a body.");
  if ("filter" in body) {
    throw unauthorized("Reads are filtered to this account's party only.");
  }
  if (!hasOnlyKeys(body, ["beginExclusive", "endInclusive", "updateFormat"])) {
    throw badParams(
      "The updates read takes { beginExclusive, endInclusive?, updateFormat }.",
    );
  }
  const begin = body["beginExclusive"];
  if (!isOffset(begin)) {
    throw badParams("beginExclusive must be a non-negative integer.");
  }
  const end = body["endInclusive"];
  if (end !== undefined && (!isOffset(end) || end < begin)) {
    throw badParams(
      "endInclusive must be a non-negative integer, not before beginExclusive.",
    );
  }
  const format = body["updateFormat"];
  if (
    !isRecord(format) ||
    !hasOnlyKeys(format, ["includeTransactions", "includeReassignments"]) ||
    (format["includeTransactions"] === undefined &&
      format["includeReassignments"] === undefined)
  ) {
    throw badParams(
      "updateFormat takes includeTransactions and/or includeReassignments.",
    );
  }
  const transactions = format["includeTransactions"];
  let includeTransactions: Readonly<Record<string, unknown>> | undefined;
  if (transactions !== undefined) {
    if (
      !isRecord(transactions) ||
      !hasOnlyKeys(transactions, ["eventFormat", "transactionShape"]) ||
      !TRANSACTION_SHAPES.includes(transactions["transactionShape"])
    ) {
      throw badParams(
        "includeTransactions takes { eventFormat, transactionShape }.",
      );
    }
    includeTransactions = {
      eventFormat: eventFormatFor(
        ctx,
        account,
        transactions["eventFormat"],
        "includeTransactions.eventFormat",
      ),
      transactionShape: transactions["transactionShape"],
    };
  }
  const reassignments = format["includeReassignments"];
  return {
    beginExclusive: begin,
    ...(end !== undefined ? { endInclusive: end } : {}),
    updateFormat: {
      ...(includeTransactions !== undefined ? { includeTransactions } : {}),
      ...(reassignments !== undefined
        ? {
            includeReassignments: eventFormatFor(
              ctx,
              account,
              reassignments,
              "includeReassignments",
            ),
          }
        : {}),
    },
  };
}

function isOffset(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
