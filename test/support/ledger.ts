/**
 * The participant's ledger and party ports for the suites, built over an in-memory Ledger JSON API
 * ({@link TestLedgerApi}): the suites describe what the participant answers, never which client library talks to it.
 *
 * Frozen at Phase 0: these names and signatures never change; only their implementations do. They build the server's
 * built-in ports over a structural fake {@link CantonLedgerApi} transport that hands each request to the
 * {@link TestLedgerApi}.
 */
import type {
  CantonLedgerApi,
  CantonLedgerPort,
  CantonPartyPort,
} from "../../src/server.js";
import { createBuiltInPartyPort } from "../../src/server/ledger/party-directory.js";
import { createBuiltInLedgerPort } from "../../src/server/ledger/ports.js";

/** One request a port sends to the participant's Ledger JSON API. */
export interface TestLedgerApiRequest {
  readonly method: "get" | "post";
  /** The resource and its query string, for example `/v2/parties?pageSize=2&identity-provider-id=idp`. */
  readonly path: string;
  /** A POST's JSON body. */
  readonly body?: unknown;
  /** Aborts the request (a bounded read). */
  readonly signal?: AbortSignal;
}

/**
 * The participant's Ledger JSON API in memory: returns the JSON answer (or a promise of it) for a request, or throws
 * (for example {@link testLedgerApiError}) to fail it.
 */
export type TestLedgerApi = (request: TestLedgerApiRequest) => unknown;

/** A participant's HTTP error: its status and, for a Canton error, the error code. */
export interface TestLedgerApiError extends Error {
  readonly status: number;
  readonly context?: { readonly code: string };
}

/** A participant's HTTP error answer, for a {@link TestLedgerApi} to throw. */
export function testLedgerApiError(
  status: number,
  options: { readonly message?: string; readonly code?: string } = {},
): TestLedgerApiError {
  return Object.assign(new Error(options.message ?? `HTTP ${status}`), {
    status,
    ...(options.code !== undefined ? { context: { code: options.code } } : {}),
  });
}

/** What {@link createTestLedgerPort} takes. */
export interface TestLedgerPortOptions {
  readonly ledgerApi: TestLedgerApi;
  /** The participant user prepare and execute run as. */
  readonly userId: string;
  /** The party connected synchronizers are asked about, for a server given no `synchronizerId`. */
  readonly synchronizerParty?: string;
}

/** What {@link createTestPartyPort} takes. */
export interface TestPartyPortOptions {
  readonly ledgerApi: TestLedgerApi;
  /** The identity provider parties are allocated and looked up under. */
  readonly identityProviderId?: string;
  /** The participant user granted `CanActAs` on a new party. */
  readonly userId?: string;
  /** Parties per page of a party list. */
  readonly listPageSize?: number;
  /** Pages one party list reads at most. */
  readonly listMaxPages?: number;
  /** How long one party list may take, in milliseconds. */
  readonly listTimeoutMs?: number;
  /** How long a complete party list answers every key, in milliseconds. */
  readonly listCacheMs?: number;
  readonly now?: () => number;
}

/** The server's ledger port over the in-memory participant. */
export function createTestLedgerPort(
  options: TestLedgerPortOptions,
): Required<CantonLedgerPort> {
  const port = createBuiltInLedgerPort({
    ledgerApi: fakeLedgerApi(options.ledgerApi),
    userId: options.userId,
  });
  const { synchronizerParty } = options;
  if (synchronizerParty === undefined) return port;
  // A suite that names the party connected synchronizers are asked about: used when the server names none.
  return {
    ...port,
    connectedSynchronizers: (input) =>
      port.connectedSynchronizers({
        ...input,
        partyId: input?.partyId ?? synchronizerParty,
      }),
  };
}

/** The server's party port over the in-memory participant. */
export function createTestPartyPort(
  options: TestPartyPortOptions,
): CantonPartyPort {
  const { ledgerApi, ...rest } = options;
  return createBuiltInPartyPort({
    ledgerApi: fakeLedgerApi(ledgerApi),
    ...rest,
  });
}

/**
 * A structural {@link CantonLedgerApi} over the in-memory participant: the resource with its `{name}` placeholders
 * filled from `path` and its query string (an array repeats its key) is the request's `path`; what the participant
 * throws is what the transport throws.
 */
function fakeLedgerApi(ledgerApi: TestLedgerApi): CantonLedgerApi {
  return {
    async request(args, options) {
      const { requestMethod, resource, body, query, path } = args.params;
      const values = (path ?? {}) as Record<string, unknown>;
      const expanded = resource.replace(
        /\{([^{}/]+)\}/gu,
        (_match, name: string) => encodeURIComponent(String(values[name])),
      );
      const search = new URLSearchParams();
      for (const [key, value] of Object.entries(
        (query ?? {}) as Record<string, unknown>,
      )) {
        for (const item of Array.isArray(value) ? value : [value]) {
          if (item !== undefined && item !== null)
            search.append(key, String(item));
        }
      }
      const queryString = search.toString();
      const method = requestMethod.toLowerCase();
      if (method !== "get" && method !== "post") {
        throw new Error(
          `The test participant serves GET and POST only, not ${requestMethod}.`,
        );
      }
      return ledgerApi({
        method,
        path: queryString === "" ? expanded : `${expanded}?${queryString}`,
        ...(method === "post" ? { body } : {}),
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },
  };
}
