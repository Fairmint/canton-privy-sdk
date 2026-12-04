/**
 * The RAW-key check's ledger steps that decide its outcome (scripts/live-devnet-raw-key.ts), over an injected
 * {@link LedgerClient} so tests drive them with a fake fetch: the synchronizer, the party read back, and whether an
 * allocation answer names the party that was signed. Failures are kept as observations (status, Canton error id,
 * blocked), never as absence.
 */
import {
  readPartyDetails,
  soleSynchronizer,
} from "./live-devnet-raw-key-topology.ts";
import {
  LedgerHttpError,
  isBlocked,
  isObject,
  requestObserved,
  type LedgerClient,
  type OAuthToken,
  type Observed,
} from "./live-devnet-shared.ts";

/** Whether the participant answered that the party does not exist (404, or Canton's `PARTY_NOT_FOUND`). */
export function isPartyNotFound(error: unknown): boolean {
  return (
    error instanceof LedgerHttpError &&
    !error.blocked &&
    (error.status === 404 || error.cantonErrorId === "PARTY_NOT_FOUND")
  );
}

/** An allocation answer counts only when it names the party that was generated and signed. */
export function allocatedPartyMatches(
  answer: unknown,
  partyId: string,
): boolean {
  return isObject(answer) && answer["partyId"] === partyId;
}

/**
 * The synchronizer: the configured one, else the participant's one connected synchronizer. A failed discovery is
 * reported with its observations and whether the runner was blocked, so a blocked run exits as blocked.
 */
export async function resolveSynchronizer(
  ledger: LedgerClient,
  oauth: OAuthToken,
  configured: string | undefined,
): Promise<
  | { readonly ok: true; readonly synchronizerId: string }
  | {
      readonly ok: false;
      readonly blocked: boolean;
      readonly observed: Observed;
    }
> {
  if (configured !== undefined) return { ok: true, synchronizerId: configured };
  let answer: unknown;
  try {
    answer = await ledger.request("GET", "/v2/state/connected-synchronizers");
  } catch (error) {
    return {
      ok: false,
      blocked: isBlocked(error, oauth),
      observed: requestObserved(error, oauth, "synchronizers"),
    };
  }
  const synchronizerId = soleSynchronizer(answer);
  if (synchronizerId === null) {
    return {
      ok: false,
      blocked: false,
      observed: {
        synchronizerError:
          "not exactly one connected synchronizer: set CANTON_SYNCHRONIZER_ID",
      },
    };
  }
  return { ok: true, synchronizerId };
}

export interface ReadBack {
  readonly listed: boolean;
  readonly isLocal: boolean | null;
  /** The runner was refused in front of the participant or the token endpoint: the run is blocked. */
  readonly blocked: boolean;
  /** The last failure that was not "not found" (status, Canton error id, OAuth's), when the party was never listed. */
  readonly failure: Observed | null;
}

/**
 * Reads the party back (`GET /v2/parties/{party}`) until it is listed or `timeoutMs` passes. Only a genuine not-found
 * means "not listed yet"; any other failure is kept (the last one is reported) and asked again, except a blocked
 * refusal, which stops at once.
 */
export async function readPartyBack(
  ledger: LedgerClient,
  oauth: OAuthToken,
  partyId: string,
  options: {
    readonly timeoutMs: number;
    readonly intervalMs: number;
    readonly sleep?: (ms: number) => Promise<void>;
    readonly now?: () => number;
  },
): Promise<ReadBack> {
  const now = options.now ?? Date.now;
  const sleep =
    options.sleep ??
    ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const deadline = now() + options.timeoutMs;
  let failure: Observed | null = null;
  for (;;) {
    try {
      const read = readPartyDetails(
        await ledger.request(
          "GET",
          `/v2/parties/${encodeURIComponent(partyId)}`,
        ),
        partyId,
      );
      failure = null;
      if (read.listed) return { ...read, blocked: false, failure: null };
    } catch (error) {
      if (isBlocked(error, oauth)) {
        return {
          listed: false,
          isLocal: null,
          blocked: true,
          failure: requestObserved(error, oauth, "readBack"),
        };
      }
      failure = isPartyNotFound(error)
        ? null
        : requestObserved(error, oauth, "readBack");
    }
    if (now() >= deadline) {
      return { listed: false, isLocal: null, blocked: false, failure };
    }
    await sleep(options.intervalMs);
  }
}
