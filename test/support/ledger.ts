/**
 * The participant's ledger and party ports for the suites, built over an in-memory Ledger JSON API
 * ({@link TestLedgerApi}): the suites describe what the participant answers, never which client library talks to it.
 *
 * Frozen at Phase 0: these names and signatures never change; only their implementations do. Today they build
 * `@fairmint/canton-node-sdk`'s ports (`/node-sdk`) over a structural client; the ledger-neutral core builds its own
 * ports over a fake transport instead, and no suite changes.
 */
import {
  createNodeSdkLedgerPort,
  createNodeSdkPartyPort,
  type CantonPrivyNodeSdkLedgerClient,
} from "../../src/node-sdk.js";
import type { CantonLedgerPort, CantonPartyPort } from "../../src/server.js";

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
  const { ledgerApi, ...rest } = options;
  return createNodeSdkLedgerPort({
    ledgerClient: clientOf(ledgerApi),
    ...rest,
  });
}

/** The server's party port over the in-memory participant. */
export function createTestPartyPort(
  options: TestPartyPortOptions,
): CantonPartyPort {
  const { ledgerApi, ...rest } = options;
  return createNodeSdkPartyPort({ ledgerClient: clientOf(ledgerApi), ...rest });
}

const BASE_URL = "https://participant.example";

function clientOf(ledgerApi: TestLedgerApi): CantonPrivyNodeSdkLedgerClient {
  const pathOf = (url: string) =>
    url.startsWith(BASE_URL) ? url.slice(BASE_URL.length) : url;
  return {
    getApiUrl: () => BASE_URL,
    makeGetRequest: async <T>(
      url: string,
      _config?: unknown,
      options?: { readonly signal?: AbortSignal },
    ): Promise<T> =>
      (await ledgerApi({
        method: "get",
        path: pathOf(url),
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      })) as T,
    makePostRequest: async <T, Body = unknown>(
      url: string,
      body: Body,
    ): Promise<T> =>
      (await ledgerApi({ method: "post", path: pathOf(url), body })) as T,
  };
}
