/**
 * The ledger update that hosted a party: a party allocation (`/v2/parties/external/allocate`) answers the party, never
 * an update, but the participant records the hosting as a topology transaction in its update stream, with an update id
 * and an offset like any transaction. This finds it through any {@link CantonLedgerApi} (both wirings), reading
 * `POST /v2/updates` with only the party's participant-authorization topology events (the participant filters them;
 * no transaction is read), from `beginExclusive` to the ledger end, paged and bounded.
 */
import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

/** The topology update that hosted the party on the participant. */
export interface PartyTopologyUpdate {
  readonly updateId: string;
  readonly offset: number;
  readonly recordTime?: string;
  readonly synchronizerId?: string;
  /** The participant the event authorized to host the party. */
  readonly participantId?: string;
  /** `ParticipantAuthorizationAdded` (a new party) or `ParticipantAuthorizationChanged` (a changed permission). */
  readonly event:
    "ParticipantAuthorizationAdded" | "ParticipantAuthorizationChanged";
}

export type PartyTopologyLookup =
  | ({ readonly status: "found" } & PartyTopologyUpdate)
  /** The whole range was read and holds no hosting of the party. */
  | { readonly status: "not-found"; readonly scannedTo: number }
  /** `maxPages` ran out (or the participant stopped advancing) before the end: nothing is known past `scannedTo`. */
  | { readonly status: "bounded"; readonly scannedTo: number };

export interface FindPartyTopologyUpdateOptions {
  readonly partyId: string;
  /** Exclusive lower bound: the ledger end read before the allocation, or the participant's pruning offset. */
  readonly beginExclusive: number;
  /** Inclusive upper bound. Defaults to the ledger end when the lookup starts. */
  readonly endInclusive?: number;
  /** Updates per page (`limit`). Defaults to 100. */
  readonly pageSize?: number;
  /** Pages read at most. Defaults to 50. */
  readonly maxPages?: number;
  readonly signal?: AbortSignal;
}

const HOSTING_EVENTS = [
  "ParticipantAuthorizationAdded",
  "ParticipantAuthorizationChanged",
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function offsetOf(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value
    : undefined;
}

/** The participant's ledger end (`GET /v2/state/ledger-end`). */
export async function readLedgerEnd(
  ledgerApi: CantonLedgerApi,
  signal?: AbortSignal,
): Promise<number> {
  const answer = await ledgerApi.request(
    {
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
    },
    { semantics: "read", ...(signal !== undefined ? { signal } : {}) },
  );
  const offset = isRecord(answer) ? offsetOf(answer["offset"] ?? 0) : undefined;
  if (offset === undefined) {
    throw new Error("/v2/state/ledger-end answered no offset.");
  }
  return offset;
}

/**
 * The offset up to which the participant pruned its ledger (`GET /v2/state/latest-pruned-offsets`,
 * `participantPrunedUpToInclusive`; 0 when it never pruned): the lowest `beginExclusive` the update stream accepts.
 */
export async function readPrunedOffset(
  ledgerApi: CantonLedgerApi,
  signal?: AbortSignal,
): Promise<number> {
  const answer = await ledgerApi.request(
    {
      method: "ledgerApi",
      params: {
        requestMethod: "get",
        resource: "/v2/state/latest-pruned-offsets",
      },
    },
    { semantics: "read", ...(signal !== undefined ? { signal } : {}) },
  );
  const offset = isRecord(answer)
    ? offsetOf(answer["participantPrunedUpToInclusive"] ?? 0)
    : undefined;
  if (offset === undefined) {
    throw new Error("/v2/state/latest-pruned-offsets answered no offset.");
  }
  return offset;
}

/** The hosting event of `partyId` in one topology transaction's events, if any. */
function hostingEvent(
  events: unknown,
  partyId: string,
):
  | { kind: PartyTopologyUpdate["event"]; participantId: string | undefined }
  | undefined {
  if (!Array.isArray(events)) return undefined;
  for (const item of events as unknown[]) {
    const event = isRecord(item) ? item["event"] : undefined;
    if (!isRecord(event)) continue;
    for (const kind of HOSTING_EVENTS) {
      const wrapped = event[kind];
      const value = isRecord(wrapped) ? wrapped["value"] : undefined;
      if (isRecord(value) && value["partyId"] === partyId) {
        const participantId = value["participantId"];
        return {
          kind,
          participantId:
            typeof participantId === "string" ? participantId : undefined,
        };
      }
    }
  }
  return undefined;
}

/**
 * The first topology update in `(beginExclusive, endInclusive]` that hosted `partyId` (an authorization added or
 * changed for it). Each page is `POST /v2/updates` (a read) with `limit` and a bounded `endInclusive`, so the participant
 * answers once the range is read or the page is full; the next page starts after the highest offset the page carried
 * (an offset checkpoint included). At most `maxPages` pages.
 */
export async function findPartyTopologyUpdate(
  ledgerApi: CantonLedgerApi,
  options: FindPartyTopologyUpdateOptions,
): Promise<PartyTopologyLookup> {
  const pageSize = options.pageSize ?? 100;
  const maxPages = options.maxPages ?? 50;
  if (!Number.isSafeInteger(pageSize) || pageSize < 1) {
    throw new Error("pageSize must be a positive whole number.");
  }
  if (!Number.isSafeInteger(maxPages) || maxPages < 1) {
    throw new Error("maxPages must be a positive whole number.");
  }
  if (offsetOf(options.beginExclusive) === undefined) {
    throw new Error("beginExclusive must be an offset.");
  }
  const signal = options.signal;
  const end = options.endInclusive ?? (await readLedgerEnd(ledgerApi, signal));
  let begin = options.beginExclusive;
  for (let page = 0; page < maxPages; page += 1) {
    if (begin >= end) return { status: "not-found", scannedTo: begin };
    const answer = await ledgerApi.request(
      {
        method: "ledgerApi",
        params: {
          requestMethod: "post",
          resource: "/v2/updates",
          body: {
            beginExclusive: begin,
            endInclusive: end,
            updateFormat: {
              includeTopologyEvents: {
                includeParticipantAuthorizationEvents: {
                  parties: [options.partyId],
                },
              },
            },
          },
          // No `stream_idle_timeout_ms`: with it the participant cuts even a bounded stream short when no element
          // arrives in time, and a short page could no longer be told from the end of the range.
          query: { limit: pageSize },
        },
      },
      { semantics: "read", ...(signal !== undefined ? { signal } : {}) },
    );
    if (!Array.isArray(answer)) {
      throw new Error("/v2/updates answered no list.");
    }
    let next = begin;
    for (const item of answer as unknown[]) {
      const update = isRecord(item) ? item["update"] : undefined;
      if (!isRecord(update)) continue;
      for (const [kind, wrapped] of Object.entries(update)) {
        const value = isRecord(wrapped) ? wrapped["value"] : undefined;
        if (!isRecord(value)) continue;
        const offset = offsetOf(value["offset"]);
        if (offset !== undefined) next = Math.max(next, offset);
        if (kind !== "TopologyTransaction" || offset === undefined) continue;
        const event = hostingEvent(value["events"], options.partyId);
        const updateId = value["updateId"];
        if (event !== undefined && typeof updateId === "string" && updateId) {
          return {
            status: "found",
            updateId,
            offset,
            event: event.kind,
            ...(event.participantId !== undefined
              ? { participantId: event.participantId }
              : {}),
            ...(typeof value["recordTime"] === "string"
              ? { recordTime: value["recordTime"] }
              : {}),
            ...(typeof value["synchronizerId"] === "string"
              ? { synchronizerId: value["synchronizerId"] }
              : {}),
          };
        }
      }
    }
    // A short page is the end of the bounded stream; a full page that did not advance cannot be paged past.
    if (answer.length < pageSize || next >= end) {
      return { status: "not-found", scannedTo: end };
    }
    if (next <= begin) return { status: "bounded", scannedTo: begin };
    begin = next;
  }
  return { status: "bounded", scannedTo: begin };
}
