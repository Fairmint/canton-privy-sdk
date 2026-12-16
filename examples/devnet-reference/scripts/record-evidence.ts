/**
 * Records evidence of a run against your participant (DevNet or LocalNet): reads the steps' update ids from the page's log (its `EVIDENCE {...}` lines, saved with
 * "Download the log") or from arguments, confirms each on the ledger through the row's own wiring (and on Scan where the
 * update is public), and writes evidence.json with one row per step: `{ step, walletKind, updateId, wiring, ... }`.
 * A party step's update id is the topology update that hosted the party on the participant: the page logs none (the
 * allocation answers the party only), so this finds it in the participant's update stream (scripts/topology-update.ts).
 * Each row also gets a `signer` block (the logged key's fingerprint against the party ID, each logged signature verified
 * over its hash) and, for a party step, the participant Scan names as the party's host (scripts/evidence.ts).
 *
 * It never signs or submits anything: every ledger step was approved and signed by the user's Privy wallet in the page
 * (or, for extra rows only, by a server wallet). A `server` row never fills a user-approved step.
 *
 *   npm run evidence -- --log page-log.txt [--log page-log-node-sdk.txt] [--out evidence.json]
 *   npm run evidence -- --row step=cc-send,walletKind=user,wiring=wallet-sdk,partyId=<party>,updateId=<id>
 *
 * The same environment as the server (README.md); SCAN_API_URL is used for the Scan lookups, SYNCHRONIZER_ID (else the
 * party's topology update) for the hosting lookup.
 */
import { writeFileSync } from "node:fs";
import { argv, exit } from "node:process";

import { readReferenceEnv, type LedgerClientKind } from "../env.js";
import { ledgerApiFor } from "../ledger-clients.js";
import {
  readArgs,
  record,
  REQUIRED_USER_STEPS,
  type EvidenceRow,
} from "./evidence.js";

try {
  const env = readReferenceEnv();
  const { rows, out } = readArgs(argv.slice(2));
  const recorded: EvidenceRow[] = [];
  const deps = {
    ledgerFor: (wiring: LedgerClientKind) => ledgerApiFor(env, wiring),
    scanApiUrl: env.scanApiUrl,
    synchronizerId: env.synchronizerId,
  };
  for (const row of rows) recorded.push(await record(deps, row));
  writeFileSync(
    out,
    `${JSON.stringify({ networkId: env.networkId, recordedAt: new Date().toISOString(), rows: recorded }, null, 2)}\n`,
  );
  for (const row of recorded) {
    console.log(
      `${row.wiring} ${row.step} (${row.walletKind}): update ${row.updateId ?? "none"}, ledger ${row.ledger.confirmed ? "confirmed" : `NOT confirmed: ${row.ledger.reason}`}, scan ${row.scan}, signer key ${row.signer.partyNamespace}, signature ${row.signer.signature}${row.scanHosting !== undefined ? `, scan hosting ${row.scanHosting}` : ""}`,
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
            row.updateId !== null &&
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
  // A logged key or signature that does not check out fails the run; one that was never logged (older logs) does not.
  const signersHold = recorded.every(
    (row) =>
      row.signer.signature !== "failed" &&
      (row.signer.partyNamespace === "matches" ||
        row.signer.partyNamespace === "absent"),
  );
  exit(
    recorded.every((row) => row.ledger.confirmed) && complete && signersHold
      ? 0
      : 1,
  );
} catch (error) {
  console.error(error instanceof Error ? error.message : "failed");
  exit(2);
}
