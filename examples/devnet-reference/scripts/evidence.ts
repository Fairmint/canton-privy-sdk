/**
 * The evidence recorder's checks, without I/O of its own: scripts/record-evidence.ts reads the rows and writes
 * evidence.json; this confirms each row on the ledger (through the row's own wiring) and on Scan, and checks the logged
 * signer key and signatures. Tests pass a stub ledger and fetch.
 */
import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  decodeEd25519PublicKey,
  fingerprintEd25519PublicKey,
  readPartyNamespace,
} from "@fairmint/canton-protocol/party";
import { decodeEd25519Signature } from "@fairmint/canton-protocol/signature";
import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import type { LedgerClientKind } from "../env.js";
import {
  findPartyTopologyUpdate,
  readPrunedOffset,
} from "./topology-update.js";

export const STEPS = [
  "party-allocation",
  "receiver-party",
  "cc-receive",
  "cc-send",
  "cc-send-accept",
  "non-cc-create",
  "non-cc-choice",
] as const;
export type Step = (typeof STEPS)[number];

/** The rows grant M1 needs per wiring, each approved in the browser by the user's own wallet. */
export const REQUIRED_USER_STEPS: readonly Step[] = [
  "party-allocation",
  "cc-receive",
  "cc-send",
  "non-cc-choice",
];
/** Steps whose update Scan shows (Amulet moves); a party's topology update is the participant's, not Scan's. */
const SCAN_STEPS: readonly Step[] = ["cc-receive", "cc-send", "cc-send-accept"];

export interface InputRow {
  readonly step: Step;
  readonly walletKind: "user" | "server";
  readonly wiring: LedgerClientKind;
  readonly partyId: string;
  /**
   * The step's update. Null on input for a party step (the allocation answers the party, not an update): the recorder
   * fills in the topology update that hosted the party. Given on a party step, it must be that update.
   */
  readonly updateId: string | null;
  /**
   * A party step only, optional: the ledger end read before the allocation, so the topology lookup starts there. Without
   * it the lookup starts at the participant's pruning offset (the participant filters the party's events, and the scan
   * is bounded).
   */
  readonly allocatedAfter?: number;
  /**
   * A party step's onboarding outcome as the page logged it (`created`, `already-existed` or `recovered`). Only a
   * `created` party-allocation row shows that this wiring allocated the party.
   */
  readonly outcome?: PartyOutcome;
  /**
   * The signing wallet's Ed25519 public key as the page logged it (raw, hex). Absent in logs from before the page
   * logged it.
   */
  readonly publicKey?: string;
  /** Each signature the wallet made during the step: the bytes it signed (`0x` hex, as given to Privy) and Privy's signature. */
  readonly signatures?: readonly SignedHash[];
}

export interface SignedHash {
  readonly hash: string;
  readonly signature: string;
}

const PARTY_OUTCOMES = ["created", "already-existed", "recovered"] as const;
export type PartyOutcome = (typeof PARTY_OUTCOMES)[number];

/**
 * What anyone can check from the row alone, with no ledger access: the logged key against the party ID, and each
 * logged signature against the key.
 */
export interface SignerEvidence {
  /** The key as raw hex, or null when the row has none (or it is not an Ed25519 key: `partyNamespace` says which). */
  readonly publicKey: string | null;
  /** The key's Canton fingerprint (`1220` + sha256), which is an external party's namespace. */
  readonly fingerprint: string | null;
  readonly partyNamespace: "matches" | "mismatch" | "invalid-key" | "absent";
  /** `verified`: every logged signature verifies over its hash with the key. `absent`: no key or no signature logged. */
  readonly signature: "verified" | "failed" | "absent";
  readonly signatures?: readonly (SignedHash & {
    readonly verified: boolean;
  })[];
}

export type ScanHosting =
  `hosted-by:${string}` | "not-listed" | "unreachable" | "skipped";

export interface EvidenceRow extends InputRow {
  readonly ledger:
    | {
        readonly confirmed: true;
        readonly offset?: number;
        readonly recordTime?: string;
      }
    | { readonly confirmed: false; readonly reason: string };
  readonly scan: "confirmed" | "not-found" | "unreachable" | "skipped";
  readonly signer: SignerEvidence;
  /** Party steps: the participant Scan names as the party's host on the synchronizer. */
  readonly scanHosting?: ScanHosting;
  /** Party steps: the synchronizer the hosting lookup asked about, so a reviewer can repeat it. */
  readonly synchronizerId?: string;
}

/** What the recorder reads with: the row's ledger client, Scan, and the synchronizer when the environment names one. */
export interface RecorderDeps {
  readonly ledgerFor: (wiring: LedgerClientKind) => CantonLedgerApi;
  readonly scanApiUrl: string;
  readonly synchronizerId?: string | undefined;
  readonly fetch?: typeof fetch;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseRow(value: unknown, where: string): InputRow {
  if (!isRecord(value)) throw new Error(`${where}: not an object.`);
  const { step, walletKind, wiring, partyId, updateId, outcome } = value;
  const allocatedAfter =
    typeof value["allocatedAfter"] === "string"
      ? Number(value["allocatedAfter"])
      : value["allocatedAfter"];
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
  if (
    allocatedAfter !== undefined &&
    !(
      partyStep &&
      typeof allocatedAfter === "number" &&
      Number.isSafeInteger(allocatedAfter) &&
      allocatedAfter >= 0
    )
  ) {
    throw new Error(
      `${where}: allocatedAfter is an offset, on a party step only.`,
    );
  }
  const { publicKey } = value;
  if (
    publicKey !== undefined &&
    (typeof publicKey !== "string" || publicKey.length === 0)
  ) {
    throw new Error(`${where}: publicKey is the wallet's key, as a string.`);
  }
  const signatures = parseSignatures(value, where);
  if (
    publicKey === undefined &&
    signatures !== undefined &&
    signatures.length > 0
  ) {
    throw new Error(`${where}: signatures need the publicKey that made them.`);
  }
  return {
    step: step as Step,
    walletKind,
    wiring,
    partyId,
    updateId: typeof updateId === "string" ? updateId : null,
    ...(outcome !== undefined ? { outcome: outcome as PartyOutcome } : {}),
    ...(typeof allocatedAfter === "number" ? { allocatedAfter } : {}),
    ...(publicKey !== undefined ? { publicKey } : {}),
    ...(signatures !== undefined ? { signatures } : {}),
  };
}

/** A log line's `signatures` list, or a `--row`'s single `hash=` and `signature=` pair. */
function parseSignatures(
  value: Record<string, unknown>,
  where: string,
): readonly SignedHash[] | undefined {
  const { signatures, hash, signature } = value;
  const list =
    signatures === undefined && (hash !== undefined || signature !== undefined)
      ? [{ hash, signature }]
      : signatures;
  if (list === undefined) return undefined;
  if (
    !Array.isArray(list) ||
    !list.every(
      (entry: unknown) =>
        isRecord(entry) &&
        typeof entry["hash"] === "string" &&
        typeof entry["signature"] === "string",
    )
  ) {
    throw new Error(
      `${where}: signatures is a list of { hash, signature } strings.`,
    );
  }
  return (list as readonly Record<string, string>[]).map((entry) => ({
    hash: entry["hash"] ?? "",
    signature: entry["signature"] ?? "",
  }));
}

/** The rows of a page log: its `EVIDENCE {...}` lines, old (no key or signatures) and new alike. */
export function parseLog(text: string, source: string): InputRow[] {
  const rows: InputRow[] = [];
  text.split("\n").forEach((line, number) => {
    const at = line.indexOf("EVIDENCE ");
    if (at < 0) return;
    rows.push(
      parseRow(
        JSON.parse(line.slice(at + "EVIDENCE ".length)),
        `${source}:${String(number + 1)}`,
      ),
    );
  });
  return rows;
}

export function readArgs(args: readonly string[]): {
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
      rows.push(...parseLog(readFileSync(value, "utf8"), value));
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

/**
 * The party is on the participant, and the topology update that hosted it (found from `allocatedAfter`, else from the
 * pruning offset). The row's update id is that update's; a given one must match it.
 */
async function confirmParty(
  ledger: CantonLedgerApi,
  row: InputRow,
): Promise<{
  ledger: EvidenceRow["ledger"];
  updateId: string | null;
  synchronizerId?: string;
}> {
  const { partyId } = row;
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
  if (
    !details.some(
      (detail: unknown) => isRecord(detail) && detail["party"] === partyId,
    )
  ) {
    return {
      ledger: {
        confirmed: false,
        reason: "The participant does not list the party.",
      },
      updateId: row.updateId,
    };
  }
  const found = await findPartyTopologyUpdate(ledger, {
    partyId,
    beginExclusive: row.allocatedAfter ?? (await readPrunedOffset(ledger)),
  });
  if (found.status !== "found") {
    return {
      ledger: {
        confirmed: false,
        reason:
          found.status === "bounded"
            ? `No topology update hosting the party up to offset ${String(found.scannedTo)} (the lookup is bounded): pass allocatedAfter.`
            : "No topology update hosting the party in the participant's update stream.",
      },
      updateId: row.updateId,
    };
  }
  if (row.updateId !== null && row.updateId !== found.updateId) {
    return {
      ledger: {
        confirmed: false,
        reason: "The party's topology update is not the row's update id.",
      },
      updateId: row.updateId,
    };
  }
  return {
    ledger: {
      confirmed: true,
      offset: found.offset,
      ...(found.recordTime !== undefined
        ? { recordTime: found.recordTime }
        : {}),
    },
    updateId: found.updateId,
    ...(found.synchronizerId !== undefined
      ? { synchronizerId: found.synchronizerId }
      : {}),
  };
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
/** Covers the response body too: `fetch` keeps the signal for the body read. */
const SCAN_TIMEOUT_MS = 15_000;

async function confirmOnScan(
  deps: RecorderDeps,
  updateId: string,
): Promise<EvidenceRow["scan"]> {
  try {
    const response = await (deps.fetch ?? fetch)(
      `${deps.scanApiUrl}/v2/updates/${encodeURIComponent(updateId)}`,
      {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(SCAN_TIMEOUT_MS),
      },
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

/**
 * The participant Scan names as the party's host on the synchronizer (Scan's public
 * `/v0/domains/{domain}/parties/{party}/participant-id`). A 404 is recorded as `not-listed`, not a failure: whether
 * Scan answers for an external party is not established. A 200 without a participant id is `unreachable`: it proves no
 * absence.
 */
async function hostingOnScan(
  deps: RecorderDeps,
  synchronizerId: string,
  partyId: string,
): Promise<ScanHosting> {
  try {
    const response = await (deps.fetch ?? fetch)(
      `${deps.scanApiUrl}/v0/domains/${encodeURIComponent(synchronizerId)}/parties/${encodeURIComponent(partyId)}/participant-id`,
      {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(SCAN_TIMEOUT_MS),
      },
    );
    if (response.status === 404) return "not-listed";
    if (!response.ok) return "unreachable";
    const body: unknown = await response.json();
    return isRecord(body) &&
      typeof body["participant_id"] === "string" &&
      body["participant_id"].length > 0
      ? `hosted-by:${body["participant_id"]}`
      : "unreachable";
  } catch {
    return "unreachable";
  }
}

const DER_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function bytesFromHex(value: string): Uint8Array | null {
  const hex = value.startsWith("0x") ? value.slice(2) : value;
  return hex.length > 0 && hex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hex)
    ? Buffer.from(hex, "hex")
    : null;
}

/** Ed25519 over the signed bytes, with node:crypto (not the SDK's verifier, so the check is independent of it). */
function verifySignedHash(rawKey: Uint8Array, signed: SignedHash): boolean {
  try {
    const message = bytesFromHex(signed.hash);
    if (message === null) return false;
    const key = createPublicKey({
      key: Buffer.concat([DER_ED25519_PREFIX, rawKey]),
      format: "der",
      type: "spki",
    });
    return verify(null, message, key, decodeEd25519Signature(signed.signature));
  } catch {
    return false;
  }
}

/** The logged key against the party ID's namespace, and each logged signature against the key. No I/O. */
export function checkSigner(row: InputRow): SignerEvidence {
  if (row.publicKey === undefined) {
    return {
      publicKey: null,
      fingerprint: null,
      partyNamespace: "absent",
      signature: "absent",
    };
  }
  let rawKey: Uint8Array;
  try {
    rawKey = decodeEd25519PublicKey(row.publicKey);
  } catch {
    return {
      publicKey: null,
      fingerprint: null,
      partyNamespace: "invalid-key",
      signature: "absent",
    };
  }
  const fingerprint = fingerprintEd25519PublicKey(rawKey);
  const signatures = (row.signatures ?? []).map((signed) => ({
    ...signed,
    verified: verifySignedHash(rawKey, signed),
  }));
  return {
    publicKey: Buffer.from(rawKey).toString("hex"),
    fingerprint,
    partyNamespace:
      readPartyNamespace(row.partyId) === fingerprint ? "matches" : "mismatch",
    signature:
      signatures.length === 0
        ? "absent"
        : signatures.every((signed) => signed.verified)
          ? "verified"
          : "failed",
    ...(signatures.length > 0 ? { signatures } : {}),
  };
}

export function isPartyStep(step: Step): boolean {
  return step === "party-allocation" || step === "receiver-party";
}

export async function record(
  deps: RecorderDeps,
  row: InputRow,
): Promise<EvidenceRow> {
  const ledger = deps.ledgerFor(row.wiring);
  const partyStep = isPartyStep(row.step);
  let confirmation: EvidenceRow["ledger"];
  let updateId = row.updateId;
  let synchronizerId = deps.synchronizerId;
  try {
    if (partyStep) {
      const party = await confirmParty(ledger, row);
      ({ ledger: confirmation, updateId } = party);
      synchronizerId ??= party.synchronizerId;
    } else {
      confirmation = await confirmUpdate(
        ledger,
        row.updateId ?? "",
        row.partyId,
      );
    }
  } catch (error) {
    confirmation = {
      confirmed: false,
      reason: `The ledger lookup failed (${error instanceof Error ? error.name : "error"}).`,
    };
  }
  const scan =
    updateId !== null && SCAN_STEPS.includes(row.step)
      ? await confirmOnScan(deps, updateId)
      : "skipped";
  const signer = checkSigner(row);
  if (!partyStep)
    return { ...row, updateId, ledger: confirmation, scan, signer };
  if (synchronizerId === undefined) {
    return {
      ...row,
      updateId,
      ledger: confirmation,
      scan,
      signer,
      scanHosting: "skipped",
    };
  }
  return {
    ...row,
    updateId,
    ledger: confirmation,
    scan,
    signer,
    scanHosting: await hostingOnScan(deps, synchronizerId, row.partyId),
    synchronizerId,
  };
}
