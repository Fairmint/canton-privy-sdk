/**
 * The non-CC example on the participant: examples/daml's `canton-privy-note` package. The page builds the Note commands
 * itself (src/note-commands.ts); the server reads a party's active notes for it, so the page can name the contract its
 * `Note_Edit` exercises. Its DAR must be uploaded to the participant first (README.md, "Non-CC example").
 */
import { readFileSync } from "node:fs";

import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import { NOTE_TEMPLATE } from "../daml/note-policy.js";
import { readLedgerEnd } from "./scripts/topology-update.js";

/** The DAR's main package id, as examples/daml/build.sh checks it and examples/daml/upload.mjs uploads it. */
export const NOTE_PACKAGE_ID = readFileSync(
  new URL("../daml/package-id", import.meta.url),
  "utf8",
).trim();

/** An active `Note` of the party. */
export interface ActiveNote {
  readonly contractId: string;
  readonly text: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Whether the participant lists the Note package (`GET /v2/packages`): its DAR was uploaded. It proves presence only.
 * The commands, the ACS filter and the policy name the template by package name, and the policy refuses a
 * `packageIdSelectionPreference`, so the participant runs the highest vetted `canton-privy-note` version, which may be
 * another one than this package ID.
 */
export async function noteDarUploaded(
  ledgerApi: CantonLedgerApi,
): Promise<boolean> {
  const answer = await ledgerApi.request(
    {
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/packages" },
    },
    { semantics: "read" },
  );
  return (
    isRecord(answer) &&
    Array.isArray(answer["packageIds"]) &&
    answer["packageIds"].includes(NOTE_PACKAGE_ID)
  );
}

/** The most notes {@link readActiveNotes} returns. */
export const MAX_NOTES_READ = 100;

/** The party's active notes, and whether the participant holds more than were read. */
export interface ActiveNotes {
  readonly notes: readonly ActiveNote[];
  /** True when the list is cut at {@link MAX_NOTES_READ}. Only the paged read knows. */
  readonly truncated: boolean;
}

/** Statuses of a participant that does not serve the paged endpoint (Canton 3.5 answers it GET only). */
const UNSERVED_STATUSES: ReadonlySet<number> = new Set([404, 405, 501]);

const LIST_LIMIT_MESSAGE =
  "This party has more notes than the participant lists at once.";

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

function noteFilter(partyId: string): unknown {
  return {
    filtersByParty: {
      [partyId]: {
        cumulative: [
          {
            identifierFilter: {
              TemplateFilter: {
                value: {
                  templateId: NOTE_TEMPLATE,
                  includeCreatedEventBlob: false,
                },
              },
            },
          },
        ],
      },
    },
    verbose: false,
  };
}

function toNotes(entries: readonly unknown[]): ActiveNote[] {
  return entries.flatMap((entry: unknown) => {
    const contract =
      isRecord(entry) && isRecord(entry["contractEntry"])
        ? entry["contractEntry"]["JsActiveContract"]
        : undefined;
    const created = isRecord(contract) ? contract["createdEvent"] : undefined;
    if (!isRecord(created) || typeof created["contractId"] !== "string") {
      return [];
    }
    const argument = created["createArgument"];
    const text = isRecord(argument) ? argument["text"] : undefined;
    return typeof text === "string"
      ? [{ contractId: created["contractId"], text }]
      : [];
  });
}

/**
 * The party's active notes at the ledger end (the Note template only), in the participant's order.
 *
 * Reads one page of `POST /v2/state/active-contracts-page` with `maxPageSize` {@link MAX_NOTES_READ}: more notes than
 * that come back with `truncated: true`. Canton 3.5 does not serve the paged endpoint (404/405/501), so then it reads
 * the unpaged `POST /v2/state/active-contracts`. That read has no cap to claim: the participant refuses an answer above
 * its `http-list-max-elements-limit` (413) instead of cutting it, which throws {@link LIST_LIMIT_MESSAGE}.
 */
export async function readActiveNotes(
  ledgerApi: CantonLedgerApi,
  partyId: string,
): Promise<ActiveNotes> {
  const activeAtOffset = await readLedgerEnd(ledgerApi);
  const body = { activeAtOffset, eventFormat: noteFilter(partyId) };
  const post = (resource: string, extra: Record<string, unknown>) =>
    ledgerApi.request(
      {
        method: "ledgerApi",
        params: {
          requestMethod: "post",
          resource,
          ...extra,
        },
      },
      { semantics: "read" },
    );

  let paged: unknown;
  try {
    paged = await post("/v2/state/active-contracts-page", {
      body: { ...body, maxPageSize: MAX_NOTES_READ },
    });
  } catch (error) {
    if (!isPagedUnserved(error)) throw error;
  }
  if (paged !== undefined) {
    if (!isRecord(paged) || !Array.isArray(paged["activeContracts"])) {
      throw new Error("/v2/state/active-contracts-page answered no page.");
    }
    return {
      notes: toNotes(paged["activeContracts"]),
      truncated: typeof paged["nextPageToken"] === "string",
    };
  }

  let answer: unknown;
  try {
    answer = await post("/v2/state/active-contracts", { body });
  } catch (error) {
    if (isListLimitRefusal(error)) throw new Error(LIST_LIMIT_MESSAGE);
    throw error;
  }
  if (!Array.isArray(answer)) {
    throw new Error("/v2/state/active-contracts answered no list.");
  }
  return { notes: toNotes(answer), truncated: false };
}
