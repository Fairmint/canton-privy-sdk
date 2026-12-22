/**
 * Never pay twice: a row for every prepared transaction, and a lookup on the ledger that says what became of it.
 *
 * One row per party and command ID. A row with an `updateId` executed. A row without one is open: its outcome is
 * unknown. No row: nothing prepared under that command ID can execute, so it may be sent.
 *
 * `recordAttempt` runs after a transaction is prepared and before anyone can sign it. `settleAttempt` closes open rows.
 */
import type { CantonPrivyPreparedOperation } from "@fairmint/canton-privy-sdk";
import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

export interface Attempt {
  readonly partyId: string;
  readonly commandId: string;
  /** Names the prepared transaction: the same one always has the same ID. */
  readonly operationId: string;
  readonly synchronizerId: string;
  /** The participant's ledger end before anyone could sign: where the lookup starts. */
  readonly beginExclusive: number;
  /** ISO-8601. The ledger refuses the transaction after this time. */
  readonly expiresAt: string;
  /**
   * True when the ledger refuses any other transaction of this command ID for as long as this one could execute. Only
   * then may the payment be signed again while this attempt is open.
   */
  readonly deduplicated: boolean;
  /** Set once the ledger shows that it executed. */
  readonly updateId?: string;
}

/** Your database: `postgres.ts`, or your own. */
export interface AttemptStore {
  find(partyId: string, commandId: string): Promise<Attempt | undefined>;
  /**
   * Inserts the row. When an open one exists, keeps the lower `beginExclusive` and the later `expiresAt`. Saves
   * nothing and answers false when the row has an `updateId`, names another synchronizer, or either attempt is not
   * `deduplicated`. All in one statement: two of these can run at once.
   */
  save(attempt: Attempt): Promise<boolean>;
  setExecuted(attempt: Attempt, updateId: string): Promise<void>;
  /** Deletes the row if it is open and its `expiresAt` is still this one. */
  remove(attempt: Attempt): Promise<void>;
}

export type Outcome =
  | { readonly status: "executed"; readonly updateId: string }
  /** Final: it did not execute and never can. */
  | { readonly status: "not-executed" }
  /** Ask again later. */
  | { readonly status: "unknown" };

/** Nothing may be signed. The message is safe to show. */
export class AttemptRefused extends Error {}

/**
 * How long after its expiry a transaction can execute under hashing scheme V2, which signs no expiry. The ledger still
 * refuses one prepared more than `preparationTimeRecordTimeTolerance` ago: 24 hours by default. An hour more is for
 * clocks. Raise it if your synchronizer's tolerance is longer.
 */
const V2_EXTRA_MS = 25 * 60 * 60_000;

/**
 * Records a prepared transaction. When it rejects, let nobody sign: the payment was already made, an earlier attempt
 * may still execute, or the ledger or the database did not answer.
 */
export async function recordAttempt(
  ledger: CantonLedgerApi,
  attempts: AttemptStore,
  prepared: Omit<CantonPrivyPreparedOperation, "bindingToken">,
): Promise<void> {
  const { partyId, requestId: commandId, operationId } = prepared;
  // `name::fingerprint`, as checkpoints name it. A standalone signer's may end in `::<protocol version>-<serial>`.
  const synchronizerId = prepared.synchronizerId
    .split("::")
    .slice(0, 2)
    .join("::");
  // The SDK's server names the scheme. A standalone signer does not: its `expiresAt` is the signed expiry, or empty when
  // none is signed.
  const scheme = prepared.context?.["hashingSchemeVersion"];
  const signsExpiry =
    scheme === "HASHING_SCHEME_VERSION_V3" ||
    scheme === "HASHING_SCHEME_VERSION_V4" ||
    (scheme === undefined && prepared.expiresAt !== "");
  // The server sends every execute with a deduplication period longer than a transaction with an expiry can live. What a
  // standalone signer signs is sent by your code, with a period of its own.
  const deduplicated = signsExpiry && scheme !== undefined;
  const earlier = await attempts.find(partyId, commandId);
  if (earlier !== undefined) {
    const { status } = await settleAttempt(ledger, attempts, earlier);
    if (status === "executed") {
      throw new AttemptRefused("This payment was already made.");
    }
    // Until the expiry the user may sign again (they may have declined), when the ledger deduplicates both: whichever
    // executes second is refused. One that executed before the lookup is refused by the lookup. Past the expiry, or
    // without that deduplication, only the ledger's own answer will do.
    const waiting = Date.now() <= Date.parse(earlier.expiresAt);
    // The same transaction, asked about twice (a wallet policy that ran again): the server executes it once.
    const same = scheme !== undefined && earlier.operationId === operationId;
    if (status === "unknown" && waiting && same) return;
    const maySignAgain = waiting && earlier.deduplicated && deduplicated;
    if (status === "unknown" && !maySignAgain) throw stillOpen();
  }
  const expiry = Date.parse(prepared.expiresAt || prepared.issuedAt);
  const saved = await attempts.save({
    partyId,
    commandId,
    operationId,
    synchronizerId,
    beginExclusive: await ledgerEnd(ledger),
    expiresAt: new Date(expiry + (signsExpiry ? 0 : V2_EXTRA_MS)).toISOString(),
    deduplicated,
  });
  // Another attempt was saved since the lookup.
  if (!saved) throw stillOpen();
}

const stillOpen = () =>
  new AttemptRefused(
    "An earlier attempt may still go through. Try again later.",
  );

/**
 * For the SDK's route: pass its answer through this. The page gets no transaction to sign before its row is saved, and
 * an error to show instead when it cannot be.
 */
export async function recordPrepared(
  response: Response,
  ledger: CantonLedgerApi,
  attempts: AttemptStore,
): Promise<Response> {
  if (!response.ok) return response;
  const { result } = (await response.clone().json()) as {
    result?: CantonPrivyPreparedOperation;
  };
  if (result?.purpose !== "interactive-submission") return response;
  try {
    await recordAttempt(ledger, attempts, result);
    return response;
  } catch (error) {
    const refused = error instanceof AttemptRefused;
    if (!refused) console.error(error);
    const message = refused
      ? error.message
      : "The payment could not be recorded. Try again in a minute.";
    const data = { submitted: false, category: "conflict" };
    return Response.json(
      { error: { code: -32000, message, data } },
      { status: 409 },
    );
  }
}

/** Looks an open row up and closes it when the answer is final. */
export async function settleAttempt(
  ledger: CantonLedgerApi,
  attempts: AttemptStore,
  attempt: Attempt,
): Promise<Outcome> {
  if (attempt.updateId !== undefined) {
    return { status: "executed", updateId: attempt.updateId };
  }
  const outcome = await findOutcome(ledger, attempt);
  if (outcome.status === "executed") {
    await attempts.setExecuted(attempt, outcome.updateId);
  } else if (outcome.status === "not-executed") {
    await attempts.remove(attempt);
  }
  return outcome;
}

/**
 * What the ledger says about an attempt. Reads only. Rejects when the ledger does not answer, was pruned past the
 * attempt's start, or ends before it (another participant): treat that as `unknown`. Another participant whose ledger
 * end is higher is not noticed: settle every open row before you replace yours.
 */
export async function findOutcome(
  ledger: CantonLedgerApi,
  attempt: Attempt,
): Promise<Outcome> {
  // The ledger's time first, then its end: past the expiry, everything that could execute is in the range read below.
  // The server's clock only saves a read.
  const expired =
    Date.now() > Date.parse(attempt.expiresAt) &&
    (await ledgerPassedExpiry(ledger, attempt));
  const end = await ledgerEnd(ledger);
  let begin = attempt.beginExclusive;
  if (!(begin <= end)) {
    throw new Error("Not the participant this attempt was sent to.");
  }
  while (begin < end) {
    // No stream_idle_timeout_ms here: it could cut the answer short, which looks like "not found".
    const page = await readUpdates(
      ledger,
      { limit: 100 },
      {
        beginExclusive: begin,
        endInclusive: end,
        updateFormat: {
          includeTransactions: {
            eventFormat: {
              filtersByParty: { [attempt.partyId]: { cumulative: [] } },
              verbose: false,
            },
            transactionShape: "TRANSACTION_SHAPE_LEDGER_EFFECTS",
          },
        },
      },
    );
    if (page.length === 0) break; // only an empty page is the end of the range
    let last = begin;
    for (const { update } of page) {
      const transaction = update.Transaction?.value;
      if (transaction === undefined) continue;
      if (transaction.commandId === attempt.commandId) {
        return { status: "executed", updateId: transaction.updateId };
      }
      last = Math.max(last, transaction.offset);
    }
    if (!(last > begin)) throw new Error("/v2/updates did not advance.");
    begin = last;
  }
  return { status: expired ? "not-executed" : "unknown" };
}

/**
 * Whether the participant has processed its synchronizer past the expiry. An `OffsetCheckpoint` says so: every command
 * whose maximum record time is before its `recordTime` has completed by then, or never will. A server's clock cannot
 * say it: the participant may be behind. No checkpoint, or none for this synchronizer, is `false`.
 *
 * Only an open-ended read carries checkpoints. This one asks for the party's topology events because there are hardly
 * any, so the checkpoint comes first.
 */
async function ledgerPassedExpiry(
  ledger: CantonLedgerApi,
  attempt: Attempt,
): Promise<boolean> {
  const page = await readUpdates(
    ledger,
    { limit: 20, stream_idle_timeout_ms: 2_000 },
    {
      beginExclusive: attempt.beginExclusive,
      updateFormat: {
        includeTopologyEvents: {
          includeParticipantAuthorizationEvents: { parties: [attempt.partyId] },
        },
      },
    },
  );
  return page.some(({ update }) =>
    update.OffsetCheckpoint?.value.synchronizerTimes?.some(
      (time) =>
        time.synchronizerId === attempt.synchronizerId &&
        Date.parse(time.recordTime) > Date.parse(attempt.expiresAt),
    ),
  );
}

/** The kinds of `/v2/updates` element the two reads use. */
interface Update {
  readonly update: {
    readonly Transaction?: {
      readonly value: {
        readonly offset: number;
        readonly updateId: string;
        readonly commandId?: string;
      };
    };
    readonly OffsetCheckpoint?: {
      readonly value: {
        readonly synchronizerTimes?: readonly {
          readonly synchronizerId: string;
          readonly recordTime: string;
        }[];
      };
    };
  };
}

async function readUpdates(
  ledger: CantonLedgerApi,
  query: Readonly<Record<string, number>>,
  body: Readonly<Record<string, unknown>>,
): Promise<readonly Update[]> {
  const page = await ledger.request(
    {
      method: "ledgerApi",
      params: { requestMethod: "post", resource: "/v2/updates", query, body },
    },
    { semantics: "read" },
  );
  if (!Array.isArray(page)) throw new Error("/v2/updates answered no list.");
  return page as readonly Update[];
}

async function ledgerEnd(ledger: CantonLedgerApi): Promise<number> {
  const { offset } = (await ledger.request(
    {
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
    },
    { semantics: "read" },
  )) as { offset?: number };
  if (offset === undefined || !Number.isSafeInteger(offset)) {
    throw new Error("The participant gave no ledger end.");
  }
  return offset;
}
