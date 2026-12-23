/**
 * The non-CC example on the participant: examples/daml's `canton-privy-note` package. The server reads a party's active
 * notes so the page can name the contract its `Note_Edit` exercises. Its DAR must be uploaded to the participant first
 * (README.md, "Non-CC example").
 */
import { readFileSync } from "node:fs";

import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import { NOTE_TEMPLATE } from "../daml/note-policy.js";
import {
  createdEventOf,
  isRecord,
  readActivePage,
} from "./active-contracts.js";

/** The DAR's main package id, as examples/daml/build.sh checks it and examples/daml/upload.mjs uploads it. */
export const NOTE_PACKAGE_ID = readFileSync(
  new URL("../daml/package-id", import.meta.url),
  "utf8",
).trim();

export interface ActiveNote {
  readonly contractId: string;
  readonly text: string;
}

/**
 * Whether the participant lists the Note package (`GET /v2/packages`). It proves presence only: the commands, the ACS
 * filter and the policy name the template by package name, so the participant runs the highest vetted
 * `canton-privy-note` version, which may be another one than this package ID.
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

/** The Ledger API event format of the party's notes. */
export function noteFilter(partyId: string): unknown {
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
  return entries.flatMap((entry) => {
    const created = createdEventOf(entry);
    const argument = created?.["createArgument"];
    const text = isRecord(argument) ? argument["text"] : undefined;
    return created !== undefined && typeof text === "string"
      ? [{ contractId: created.contractId, text }]
      : [];
  });
}

/** The party's active notes at the ledger end, in the participant's order: one page ({@link readActivePage}). */
export async function readActiveNotes(
  ledgerApi: CantonLedgerApi,
  partyId: string,
): Promise<ActiveNotes> {
  const { entries, truncated } = await readActivePage(
    ledgerApi,
    noteFilter(partyId),
    MAX_NOTES_READ,
    "notes",
  );
  return { notes: toNotes(entries), truncated };
}
