/** `ledgerApi`: the read-only Ledger API calls a provider may make. */

import type { CantonPrivyCip103Account } from "../../core/cip103-types.js";
import { CANTON_PRIVY_CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type { CantonPrivyCip103Read } from "../../internal/rules.js";
import { UNSERVED_HTTP_STATUSES } from "../ledger-shared.js";
import type { BackendContext } from "./context.js";
import { ledgerFailure } from "./errors.js";

export const DEFAULT_MAX_PAGE_SIZE = 1_000;

/** `@fairmint/canton-node-sdk` asks for pages of 200 (`ACS_PAGE_SIZE`). */
export const MIN_MAX_PAGE_SIZE = 200;

export async function ledgerApi<TAuth>(
  ctx: BackendContext<TAuth>,
  account: CantonPrivyCip103Account,
  params: unknown,
): Promise<unknown> {
  const { ledger, fail, badParams } = ctx;
  if (!isRecord(params)) {
    throw badParams("ledgerApi takes { requestMethod, resource, body? }.");
  }
  if ("query" in params || "path" in params) {
    throw fail(CODES.unsupportedMethod, "This ledger read is not offered.");
  }
  if (!hasOnlyKeys(params, ["requestMethod", "resource", "body"])) {
    throw badParams("ledgerApi takes { requestMethod, resource, body? }.");
  }
  const method =
    typeof params["requestMethod"] === "string"
      ? params["requestMethod"].toLowerCase()
      : undefined;
  const resource = params["resource"];
  const body = params["body"];
  let read: CantonPrivyCip103Read;
  if (method === "get" && resource === "/v2/state/ledger-end") {
    if (body !== undefined) throw badParams("ledger-end takes no body.");
    read = { requestMethod: "get", resource: "/v2/state/ledger-end" };
  } else if (
    method === "post" &&
    resource === "/v2/state/active-contracts-page"
  ) {
    read = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: activeContractsBody(ctx, account, body, true),
    };
  } else if (method === "post" && resource === "/v2/state/active-contracts") {
    read = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: activeContractsBody(ctx, account, body, false),
    };
  } else {
    throw fail(CODES.unsupportedMethod, "This ledger read is not offered.");
  }
  try {
    return await ledger.read(read);
  } catch (error) {
    // A participant that does not serve this endpoint (Canton 3.5 serves the paged read as GET only): 4200, so
    // `@fairmint/canton-node-sdk` falls back to the unpaged read.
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
    throw ledgerFailure(ctx, error, "The ledger read failed.", undefined, true);
  }
}

export function activeContractsBody<TAuth>(
  ctx: BackendContext<TAuth>,
  account: CantonPrivyCip103Account,
  body: unknown,
  paged: boolean,
): Readonly<Record<string, unknown>> {
  const { maxPageSize, badParams, unauthorized } = ctx;
  if (!isRecord(body)) throw badParams("The read needs a body.");
  if ("filter" in body || "filtersForAnyParty" in body) {
    throw unauthorized("Reads are filtered to this account's party only.");
  }
  const allowed = paged
    ? ["activeAtOffset", "eventFormat", "maxPageSize", "pageToken", "verbose"]
    : ["activeAtOffset", "eventFormat", "verbose"];
  if (!hasOnlyKeys(body, allowed)) {
    throw badParams("The read body has unsupported fields.");
  }
  const eventFormat = body["eventFormat"];
  if (!isRecord(eventFormat)) throw badParams("eventFormat is required.");
  if ("filtersForAnyParty" in eventFormat) {
    throw unauthorized("Reads are filtered to this account's party only.");
  }
  if (!hasOnlyKeys(eventFormat, ["filtersByParty", "verbose"])) {
    throw badParams("eventFormat has unsupported fields.");
  }
  const filtersByParty = eventFormat["filtersByParty"];
  if (!isRecord(filtersByParty) || Object.keys(filtersByParty).length === 0) {
    throw badParams("eventFormat.filtersByParty is required.");
  }
  const parties = Object.keys(filtersByParty);
  if (parties.length !== 1 || parties[0] !== account.partyId) {
    throw unauthorized("Reads are filtered to this account's party only.");
  }
  const partyFilter = filtersByParty[account.partyId];
  if (!isRecord(partyFilter)) throw badParams("The party filter is invalid.");
  let filterCopy: Record<string, unknown>;
  try {
    filterCopy = JSON.parse(JSON.stringify(partyFilter)) as Record<
      string,
      unknown
    >;
  } catch {
    throw badParams("The party filter is invalid.");
  }
  for (const value of [body["verbose"], eventFormat["verbose"]]) {
    if (value !== undefined && typeof value !== "boolean") {
      throw badParams("verbose must be a boolean.");
    }
  }
  const offset = body["activeAtOffset"];
  // Required, so every read is a snapshot. The unpaged read is bounded by the participant's
  // `http-list-max-elements-limit`, which refuses a snapshot with more matches.
  if (
    typeof offset !== "number" ||
    !Number.isSafeInteger(offset) ||
    offset < 0
  ) {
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
    eventFormat: {
      filtersByParty: { [account.partyId]: filterCopy },
      ...(eventFormat["verbose"] !== undefined
        ? { verbose: eventFormat["verbose"] }
        : {}),
    },
    // A paged read always carries a page size, so an omitted one cannot bypass the configured cap.
    ...(paged ? { maxPageSize: pageSize ?? maxPageSize } : {}),
    ...(pageToken !== undefined ? { pageToken } : {}),
  };
}
