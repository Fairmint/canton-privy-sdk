/**
 * Reads of a party's active contracts that keep working however many it has: one page at a time. DA's wallet-sdk reads
 * the unpaged list for `transfer.pending`, which a participant refuses above 200 contracts by default, so the pending
 * transfers are read here.
 */
import { TRANSFER_INSTRUCTION_INTERFACE } from "@fairmint/canton-protocol/token-standard";
import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import { readLedgerEnd } from "./scripts/topology-update.js";

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Statuses of a participant that does not serve the paged endpoint (Canton 3.5 answers it GET only). */
const UNSERVED_STATUSES: ReadonlySet<number> = new Set([404, 405, 501]);

/** The HTTP status on an error or its `cause` chain, if any. */
function statusOf(error: unknown): number | undefined {
  for (let depth = 0, next = error; depth < 4 && isRecord(next); depth++) {
    const status = next["status"] ?? next["statusCode"];
    if (typeof status === "number") return status;
    next = next["cause"];
  }
  return undefined;
}

/** Whether the paged endpoint is unserved: a 404/405/501, or a bare rejection (DA's client drops the status). */
function isPagedUnserved(error: unknown): boolean {
  const status = statusOf(error);
  if (status !== undefined) return UNSERVED_STATUSES.has(status);
  return !(error instanceof Error) && !(isRecord(error) && "code" in error);
}

function isListLimitRefusal(error: unknown): boolean {
  return (
    statusOf(error) === 413 ||
    (error instanceof Error && /list-max-elements-limit/u.test(error.message))
  );
}

/** The created event of an active-contracts entry, or undefined for any other kind of entry. */
export function createdEventOf(
  entry: unknown,
): (Record<string, unknown> & { readonly contractId: string }) | undefined {
  const contract =
    isRecord(entry) && isRecord(entry["contractEntry"])
      ? entry["contractEntry"]["JsActiveContract"]
      : undefined;
  const created = isRecord(contract) ? contract["createdEvent"] : undefined;
  if (!isRecord(created)) return undefined;
  const contractId = created["contractId"];
  return typeof contractId === "string"
    ? { ...created, contractId }
    : undefined;
}

/**
 * One page of at most `maxPageSize` active contracts at the ledger end, and whether there are more.
 *
 * Reads `POST /v2/state/active-contracts-page`. Canton 3.5 does not serve it (404/405/501), so then it reads the unpaged
 * `POST /v2/state/active-contracts`: there the participant refuses an answer above its `http-list-max-elements-limit`
 * (413) instead of cutting it, which throws an error that names `what`.
 */
export async function readActivePage(
  ledgerApi: CantonLedgerApi,
  eventFormat: unknown,
  maxPageSize: number,
  what: string,
): Promise<{
  readonly entries: readonly unknown[];
  readonly truncated: boolean;
}> {
  const activeAtOffset = await readLedgerEnd(ledgerApi);
  const post = (resource: string, body: Record<string, unknown>) =>
    ledgerApi.request(
      {
        method: "ledgerApi",
        params: { requestMethod: "post", resource, body },
      },
      { semantics: "read" },
    );

  let paged: unknown;
  try {
    paged = await post("/v2/state/active-contracts-page", {
      activeAtOffset,
      eventFormat,
      maxPageSize,
    });
  } catch (error) {
    if (!isPagedUnserved(error)) throw error;
  }
  if (paged !== undefined) {
    if (!isRecord(paged) || !Array.isArray(paged["activeContracts"])) {
      throw new Error("/v2/state/active-contracts-page answered no page.");
    }
    return {
      entries: paged["activeContracts"],
      truncated: typeof paged["nextPageToken"] === "string",
    };
  }

  let answer: unknown;
  try {
    answer = await post("/v2/state/active-contracts", {
      activeAtOffset,
      eventFormat,
    });
  } catch (error) {
    if (isListLimitRefusal(error)) {
      throw new Error(
        `This party has more ${what} than the participant lists at once.`,
      );
    }
    throw error;
  }
  if (!Array.isArray(answer)) {
    throw new Error("/v2/state/active-contracts answered no list.");
  }
  return { entries: answer, truncated: false };
}

/** A pending transfer instruction the party may accept. */
export interface PendingTransfer {
  readonly contractId: string;
}

/** The most pending transfers {@link readPendingTransfers} returns. */
export const MAX_PENDING_READ = 100;

/** The first page of the party's active V1 transfer instructions: the ones it sent and the ones sent to it. */
export async function readPendingTransfers(
  ledgerApi: CantonLedgerApi,
  partyId: string,
): Promise<readonly PendingTransfer[]> {
  const { entries } = await readActivePage(
    ledgerApi,
    {
      filtersByParty: {
        [partyId]: {
          cumulative: [
            {
              identifierFilter: {
                InterfaceFilter: {
                  value: {
                    interfaceId: TRANSFER_INSTRUCTION_INTERFACE,
                    includeInterfaceView: false,
                    includeCreatedEventBlob: false,
                  },
                },
              },
            },
          ],
        },
      },
      verbose: false,
    },
    MAX_PENDING_READ,
    "pending transfers",
  );
  return entries.flatMap((entry) => {
    const created = createdEventOf(entry);
    return created !== undefined ? [{ contractId: created.contractId }] : [];
  });
}
