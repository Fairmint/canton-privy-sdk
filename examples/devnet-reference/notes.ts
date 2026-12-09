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

/** The most notes {@link readActiveNotes} returns: below the JSON API's default `http-list-max-elements-limit` (200). */
export const MAX_NOTES_READ = 100;

/**
 * The party's active notes at the ledger end (`POST /v2/state/active-contracts`, the Note template only), at most
 * {@link MAX_NOTES_READ}, in the participant's order. Unpaged and capped by `limit`: the unpaged read refuses an answer
 * above the participant's element limit rather than cutting it, and the paged endpoint differs across Canton versions.
 */
export async function readActiveNotes(
  ledgerApi: CantonLedgerApi,
  partyId: string,
): Promise<readonly ActiveNote[]> {
  const activeAtOffset = await readLedgerEnd(ledgerApi);
  const answer = await ledgerApi.request(
    {
      method: "ledgerApi",
      params: {
        requestMethod: "post",
        resource: "/v2/state/active-contracts",
        query: { limit: MAX_NOTES_READ },
        body: {
          activeAtOffset,
          eventFormat: {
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
          },
        },
      },
    },
    { semantics: "read" },
  );
  if (!Array.isArray(answer)) {
    throw new Error("/v2/state/active-contracts answered no list.");
  }
  return answer.flatMap((entry: unknown) => {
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
