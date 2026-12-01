/**
 * Records the DevNet evidence: reads the steps' update ids from the page's log (its `EVIDENCE {...}` lines, saved with
 * "Download the log") or from arguments, confirms each on the ledger through the row's own wiring (and on Scan where the
 * update is public), and writes evidence.json with one row per step: `{ step, walletKind, updateId, wiring, ... }`.
 *
 * It never signs or submits anything: every ledger step was approved and signed by the user's Privy wallet in the page
 * (or, for extra rows only, by a server wallet). A `server` row never fills a user-approved step.
 *
 *   npm run evidence -- --log page-log.txt [--log page-log-node-sdk.txt] [--out evidence.json]
 *   npm run evidence -- --row step=cc-send,walletKind=user,wiring=wallet-sdk,partyId=<party>,updateId=<id>
 *
 * The same environment as the server (README.md); SCAN_API_URL is used for the Scan lookups.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { argv, exit } from "node:process";

import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import {
  readReferenceEnv,
  type LedgerClientKind,
  type ReferenceEnv,
} from "../env.js";
import { ledgerApiFor } from "../ledger-clients.js";

const STEPS = [
  "party-allocation",
  "receiver-party",
  "cc-receive",
  "cc-send",
  "cc-send-accept",
  "non-cc-choice",
] as const;
type Step = (typeof STEPS)[number];

/** The rows grant M1 needs per wiring, each approved in the browser by the user's own wallet. */
const REQUIRED_USER_STEPS: readonly Step[] = [
  "party-allocation",
  "cc-receive",
  "cc-send",
  "non-cc-choice",
];
/** Steps whose update Scan shows (Amulet moves); a party allocation has no update id. */
const SCAN_STEPS: readonly Step[] = ["cc-receive", "cc-send", "cc-send-accept"];

interface InputRow {
  readonly step: Step;
  readonly walletKind: "user" | "server";
  readonly wiring: LedgerClientKind;
  readonly partyId: string;
  /** Null for a party allocation, which the participant answers with the party, not an update. */
  readonly updateId: string | null;
  /**
   * A party step's onboarding outcome as the page logged it (`created`, `already-existed` or `recovered`). Only a
   * `created` party-allocation row shows that this wiring allocated the party.
   */
  readonly outcome?: PartyOutcome;
}

const PARTY_OUTCOMES = ["created", "already-existed", "recovered"] as const;
type PartyOutcome = (typeof PARTY_OUTCOMES)[number];

interface EvidenceRow extends InputRow {
  readonly ledger:
    | {
        readonly confirmed: true;
        readonly offset?: number;
        readonly recordTime?: string;
      }
    | { readonly confirmed: false; readonly reason: string };
  readonly scan: "confirmed" | "not-found" | "unreachable" | "skipped";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseRow(value: unknown, where: string): InputRow {
  if (!isRecord(value)) throw new Error(`${where}: not an object.`);
  const { step, walletKind, wiring, partyId, updateId, outcome } = value;
  if (!STEPS.includes(step as Step)) throw new Error(`${where}: unknown step.`);
  if (walletKind !== "user" && walletKind !== "server") {
    throw new Error(`${where}: walletKind must be user or server.`);
  }
  if (wiring !== "wallet-sdk" && wiring !== "node-sdk") {
    throw new Error(`${where}: wiring must be wallet-sdk or node-sdk.`);
  }
  if (typeof partyId !== "string" || !partyId.includes("::")) {
    throw new Error(`${where}: partyId is required.`);
  }
  const partyStep = step === "party-allocation" || step === "receiver-party";
  if (
    !(partyStep && (updateId === null || updateId === undefined)) &&
    (typeof updateId !== "string" || updateId.length === 0)
  ) {
    throw new Error(`${where}: updateId is required for ${String(step)}.`);
  }
  if (
    outcome !== undefined &&
    !(partyStep && PARTY_OUTCOMES.includes(outcome as PartyOutcome))
  ) {
    throw new Error(
      `${where}: outcome is ${PARTY_OUTCOMES.join(", ")} on a party step only.`,
    );
  }
  return {
    step: step as Step,
    walletKind,
    wiring,
    partyId,
    updateId: typeof updateId === "string" ? updateId : null,
    ...(outcome !== undefined ? { outcome: outcome as PartyOutcome } : {}),
  };
}

function readArgs(args: readonly string[]): {
  rows: InputRow[];
  out: string;
} {
  const rows: InputRow[] = [];
  let out = "evidence.json";
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index];
    const value = args[index + 1];
    if (value === undefined) throw new Error(`${String(flag)} needs a value.`);
    index += 1;
    if (flag === "--out") {
      out = value;
    } else if (flag === "--log") {
      readFileSync(value, "utf8")
        .split("\n")
        .forEach((line, number) => {
          const at = line.indexOf("EVIDENCE ");
          if (at < 0) return;
          rows.push(
            parseRow(
              JSON.parse(line.slice(at + "EVIDENCE ".length)),
              `${value}:${String(number + 1)}`,
            ),
          );
        });
    } else if (flag === "--row") {
      const fields = Object.fromEntries(
        value.split(",").map((pair) => {
          const separator = pair.indexOf("=");
          return [pair.slice(0, separator), pair.slice(separator + 1)];
        }),
      );
      rows.push(parseRow(fields, `--row ${String(rows.length + 1)}`));
    } else {
      throw new Error(`Unknown argument ${String(flag)}.`);
    }
  }
  if (rows.length === 0) throw new Error("No rows: pass --log or --row.");
  return { rows, out };
}

/** The party is on the participant (a party allocation has no update to look up). */
async function confirmParty(
  ledger: CantonLedgerApi,
  partyId: string,
): Promise<EvidenceRow["ledger"]> {
  const answer = await ledger.request(
    {
      method: "ledgerApi",
      params: {
        requestMethod: "get",
        resource: "/v2/parties/{party}",
        path: { party: partyId },
      },
    },
    { semantics: "read" },
  );
  const details =
    isRecord(answer) && Array.isArray(answer["partyDetails"])
      ? answer["partyDetails"]
      : [];
  return details.some(
    (detail: unknown) => isRecord(detail) && detail["party"] === partyId,
  )
    ? { confirmed: true }
    : { confirmed: false, reason: "The participant does not list the party." };
}

/** The update exists on the ledger, as `partyId` sees it. */
async function confirmUpdate(
  ledger: CantonLedgerApi,
  updateId: string,
  partyId: string,
): Promise<EvidenceRow["ledger"]> {
  const answer = await ledger.request(
    {
      method: "ledgerApi",
      params: {
        requestMethod: "post",
        resource: "/v2/updates/update-by-id",
        body: {
          updateId,
          updateFormat: {
            includeTransactions: {
              eventFormat: {
                filtersByParty: { [partyId]: { cumulative: [] } },
                verbose: false,
              },
              transactionShape: "TRANSACTION_SHAPE_LEDGER_EFFECTS",
            },
          },
        },
      },
    },
    { semantics: "read" },
  );
  const update = isRecord(answer) ? answer["update"] : undefined;
  const transaction =
    isRecord(update) && isRecord(update["Transaction"])
      ? update["Transaction"]["value"]
      : undefined;
  if (!isRecord(transaction) || transaction["updateId"] !== updateId) {
    return {
      confirmed: false,
      reason: "The ledger answered no transaction with this update id.",
    };
  }
  return {
    confirmed: true,
    ...(typeof transaction["offset"] === "number"
      ? { offset: transaction["offset"] }
      : {}),
    ...(typeof transaction["recordTime"] === "string"
      ? { recordTime: transaction["recordTime"] }
      : {}),
  };
}

/** Scan's public view of the update (Amulet moves only). */
async function confirmOnScan(
  env: ReferenceEnv,
  updateId: string,
): Promise<EvidenceRow["scan"]> {
  try {
    const response = await fetch(
      `${env.scanApiUrl}/v2/updates/${encodeURIComponent(updateId)}`,
      { headers: { accept: "application/json" } },
    );
    if (response.status === 404) return "not-found";
    if (!response.ok) return "unreachable";
    const body: unknown = await response.json();
    return isRecord(body) && body["update_id"] === updateId
      ? "confirmed"
      : "not-found";
  } catch {
    return "unreachable";
  }
}

async function record(env: ReferenceEnv, row: InputRow): Promise<EvidenceRow> {
  const ledger = ledgerApiFor(env, row.wiring);
  let confirmation: EvidenceRow["ledger"];
  try {
    confirmation =
      row.updateId === null
        ? await confirmParty(ledger, row.partyId)
        : await confirmUpdate(ledger, row.updateId, row.partyId);
  } catch (error) {
    confirmation = {
      confirmed: false,
      reason: `The ledger lookup failed (${error instanceof Error ? error.name : "error"}).`,
    };
  }
  const scan =
    row.updateId !== null && SCAN_STEPS.includes(row.step)
      ? await confirmOnScan(env, row.updateId)
      : "skipped";
  return { ...row, ledger: confirmation, scan };
}

try {
  const env = readReferenceEnv();
  const { rows, out } = readArgs(argv.slice(2));
  const recorded: EvidenceRow[] = [];
  for (const row of rows) recorded.push(await record(env, row));
  writeFileSync(
    out,
    `${JSON.stringify({ networkId: env.networkId, recordedAt: new Date().toISOString(), rows: recorded }, null, 2)}\n`,
  );
  for (const row of recorded) {
    console.log(
      `${row.wiring} ${row.step} (${row.walletKind}): ledger ${row.ledger.confirmed ? "confirmed" : `NOT confirmed: ${row.ledger.reason}`}, scan ${row.scan}`,
    );
  }
  let complete = true;
  for (const wiring of ["wallet-sdk", "node-sdk"] as const) {
    const missing = REQUIRED_USER_STEPS.filter(
      (step) =>
        !recorded.some(
          (row) =>
            row.wiring === wiring &&
            row.step === step &&
            row.walletKind === "user" &&
            row.ledger.confirmed &&
            // A party that already existed was not allocated through this wiring.
            (step !== "party-allocation" || row.outcome === "created"),
        ),
    );
    if (missing.length > 0) complete = false;
    console.log(
      `${wiring}: ${missing.length === 0 ? "every user-approved step confirmed" : `missing user-approved ${missing.join(", ")} (a party-allocation row counts only with outcome created: use a fresh party hint per wiring)`}`,
    );
  }
  console.log(`Wrote ${out}.`);
  exit(recorded.every((row) => row.ledger.confirmed) && complete ? 0 : 1);
} catch (error) {
  console.error(error instanceof Error ? error.message : "failed");
  exit(2);
}
