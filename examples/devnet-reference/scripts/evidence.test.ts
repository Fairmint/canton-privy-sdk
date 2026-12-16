/**
 * The evidence recorder (scripts/evidence.ts) against a fake ledger and a fake Scan: old log lines (no key, no
 * signatures) still parse and record `absent`; a logged key is checked against the party ID's namespace and each
 * logged signature against the key; Scan's hosting lookup records a 404 as `not-listed`.
 *
 *   npm test
 */
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { describe, it } from "node:test";

import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import {
  checkSigner,
  parseLog,
  record,
  type InputRow,
  type RecorderDeps,
} from "./evidence.js";

const UPDATE_ID = "1220" + "ab".repeat(32);
const SYNCHRONIZER = "global-domain::1220dd";
const PARTICIPANT = "PAR::participant1::1220cc";
const HASH = `0x${"5c".repeat(32)}`;

/** A fresh Ed25519 key standing in for the user's Privy wallet: its raw key (hex) and a signer over raw bytes. */
function walletKey(): {
  readonly publicKey: string;
  readonly fingerprint: string;
  readonly sign: (hash: string) => string;
} {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(12);
  return {
    publicKey: raw.toString("hex"),
    fingerprint: fingerprintEd25519PublicKey(raw),
    sign: (hash) =>
      `0x${sign(null, Buffer.from(hash.slice(2), "hex"), privateKey).toString("hex")}`,
  };
}

function line(fields: Record<string, unknown>): string {
  return `EVIDENCE ${JSON.stringify({ walletKind: "user", wiring: "wallet-sdk", ...fields })}`;
}

function onlyRow(text: string): InputRow {
  const rows = parseLog(text, "page-log.txt");
  assert.equal(rows.length, 1);
  const [row] = rows;
  assert.ok(row);
  return row;
}

/** A ledger that answers the update lookup with that update, and lists no party. */
const ledger: CantonLedgerApi = {
  request: async ({ params }) => {
    if (params.resource === "/v2/updates/update-by-id") {
      return {
        update: {
          Transaction: {
            value: {
              updateId: UPDATE_ID,
              offset: 42,
              recordTime: "2026-12-01T00:00:00Z",
            },
          },
        },
      };
    }
    if (params.resource === "/v2/parties/{party}") return { partyDetails: [] };
    throw new Error(`unexpected ${params.resource}`);
  },
};

function deps(scan: (url: string) => Response): {
  readonly deps: RecorderDeps;
  readonly urls: string[];
} {
  const urls: string[] = [];
  return {
    urls,
    deps: {
      ledgerFor: () => ledger,
      scanApiUrl: "https://scan.example/api/scan",
      synchronizerId: SYNCHRONIZER,
      fetch: async (input) => {
        const url = String(input);
        urls.push(url);
        return scan(url);
      },
    },
  };
}

describe("record-evidence", () => {
  it("parses an old-format line and records the signer as absent", async () => {
    const row = onlyRow(
      `[12:00] ${line({ step: "cc-send", partyId: "alice::1220aa", updateId: UPDATE_ID })}`,
    );
    assert.equal(row.publicKey, undefined);
    assert.equal(row.signatures, undefined);
    const { deps: recorder } = deps(() =>
      Response.json({ update_id: UPDATE_ID }),
    );
    const recorded = await record(recorder, row);
    assert.deepEqual(recorded.ledger, {
      confirmed: true,
      offset: 42,
      recordTime: "2026-12-01T00:00:00Z",
    });
    assert.equal(recorded.scan, "confirmed");
    assert.deepEqual(recorded.signer, {
      publicKey: null,
      fingerprint: null,
      partyNamespace: "absent",
      signature: "absent",
    });
    assert.equal(recorded.scanHosting, undefined);
  });

  it("verifies a new line's signature and matches the key to the party", () => {
    const key = walletKey();
    const signer = checkSigner(
      onlyRow(
        line({
          step: "cc-send",
          partyId: `reference-sender::${key.fingerprint}`,
          updateId: UPDATE_ID,
          publicKey: key.publicKey,
          signatures: [{ hash: HASH, signature: key.sign(HASH) }],
        }),
      ),
    );
    assert.equal(signer.publicKey, key.publicKey);
    assert.equal(signer.fingerprint, key.fingerprint);
    assert.equal(signer.partyNamespace, "matches");
    assert.equal(signer.signature, "verified");
  });

  it("fails a tampered signature", () => {
    const key = walletKey();
    const good = key.sign(HASH);
    const tampered = `${good.slice(0, -2)}${good.endsWith("00") ? "01" : "00"}`;
    const signer = checkSigner(
      onlyRow(
        line({
          step: "non-cc-choice",
          partyId: `reference-sender::${key.fingerprint}`,
          updateId: UPDATE_ID,
          publicKey: key.publicKey,
          signatures: [
            { hash: HASH, signature: good },
            { hash: HASH, signature: tampered },
          ],
        }),
      ),
    );
    assert.equal(signer.signature, "failed");
    assert.deepEqual(
      signer.signatures?.map((signed) => signed.verified),
      [true, false],
    );
  });

  it("records a signature the page could not read as failed", () => {
    const key = walletKey();
    const signer = checkSigner(
      onlyRow(
        line({
          step: "cc-send",
          partyId: `reference-sender::${key.fingerprint}`,
          updateId: UPDATE_ID,
          publicKey: key.publicKey,
          signatures: [{ hash: HASH, signature: "unreadable" }],
        }),
      ),
    );
    assert.equal(signer.signature, "failed");
  });

  it("refuses logged signatures without the key that made them", () => {
    assert.throws(
      () =>
        parseLog(
          line({
            step: "cc-send",
            partyId: "reference-sender::1220aa",
            updateId: UPDATE_ID,
            signatures: [{ hash: HASH, signature: "00" }],
          }),
          "page-log.txt",
        ),
      /signatures need the publicKey/,
    );
  });

  it("records a key whose fingerprint is not the party's namespace", () => {
    const key = walletKey();
    const other = walletKey();
    const signer = checkSigner(
      onlyRow(
        line({
          step: "cc-send",
          partyId: `reference-sender::${other.fingerprint}`,
          updateId: UPDATE_ID,
          publicKey: key.publicKey,
          signatures: [{ hash: HASH, signature: key.sign(HASH) }],
        }),
      ),
    );
    assert.equal(signer.partyNamespace, "mismatch");
    assert.equal(signer.signature, "verified");
  });

  it("records Scan's 404 for a party's host as not-listed", async () => {
    const key = walletKey();
    const partyId = `reference-sender::${key.fingerprint}`;
    const { deps: recorder, urls } = deps(
      () => new Response("not found", { status: 404 }),
    );
    const recorded = await record(
      recorder,
      onlyRow(
        line({
          step: "party-allocation",
          partyId,
          updateId: null,
          outcome: "created",
          publicKey: key.publicKey,
          signatures: [],
        }),
      ),
    );
    assert.equal(recorded.scanHosting, "not-listed");
    assert.equal(recorded.synchronizerId, SYNCHRONIZER);
    assert.equal(recorded.scan, "skipped");
    assert.equal(recorded.signer.partyNamespace, "matches");
    assert.equal(recorded.signer.signature, "absent");
    assert.deepEqual(urls, [
      `https://scan.example/api/scan/v0/domains/${encodeURIComponent(SYNCHRONIZER)}/parties/${encodeURIComponent(partyId)}/participant-id`,
    ]);
  });

  it("records the participant Scan names as the party's host", async () => {
    const { deps: recorder } = deps(() =>
      Response.json({ participant_id: PARTICIPANT }),
    );
    const recorded = await record(
      recorder,
      onlyRow(
        line({
          step: "receiver-party",
          partyId: "reference-receiver::1220aa",
          updateId: null,
        }),
      ),
    );
    assert.equal(recorded.scanHosting, `hosted-by:${PARTICIPANT}`);
  });

  it("takes the synchronizer from the party's topology update when the environment names none", async () => {
    const partyId = "reference-receiver::1220aa";
    const fromTopology = "global-domain::1220ee";
    const urls: string[] = [];
    const hosting: CantonLedgerApi = {
      request: async ({ params }) => {
        if (params.resource === "/v2/parties/{party}") {
          return { partyDetails: [{ party: partyId }] };
        }
        if (params.resource === "/v2/state/ledger-end") return { offset: 40 };
        if (params.resource === "/v2/updates") {
          return [
            {
              update: {
                TopologyTransaction: {
                  value: {
                    updateId: UPDATE_ID,
                    offset: 17,
                    synchronizerId: fromTopology,
                    recordTime: "2026-12-01T00:00:00Z",
                    events: [
                      {
                        event: {
                          ParticipantAuthorizationAdded: {
                            value: {
                              partyId,
                              participantId: PARTICIPANT,
                              participantPermission:
                                "PARTICIPANT_PERMISSION_CONFIRMATION",
                            },
                          },
                        },
                      },
                    ],
                  },
                },
              },
            },
          ];
        }
        throw new Error(`unexpected ${params.resource}`);
      },
    };
    const recorded = await record(
      {
        ledgerFor: () => hosting,
        scanApiUrl: "https://scan.example/api/scan",
        fetch: async (input) => {
          urls.push(String(input));
          return Response.json({ participant_id: PARTICIPANT });
        },
      },
      onlyRow(
        line({
          step: "receiver-party",
          partyId,
          updateId: null,
          allocatedAfter: 10,
        }),
      ),
    );
    assert.equal(recorded.ledger.confirmed, true);
    assert.equal(recorded.synchronizerId, fromTopology);
    assert.equal(recorded.scanHosting, `hosted-by:${PARTICIPANT}`);
    assert.deepEqual(urls, [
      `https://scan.example/api/scan/v0/domains/${encodeURIComponent(fromTopology)}/parties/${encodeURIComponent(partyId)}/participant-id`,
    ]);
  });

  it("records a 200 from Scan without a participant id as unreachable, not as absence", async () => {
    const { deps: recorder } = deps(() => Response.json({}));
    const recorded = await record(
      recorder,
      onlyRow(
        line({
          step: "receiver-party",
          partyId: "reference-receiver::1220aa",
          updateId: null,
        }),
      ),
    );
    assert.equal(recorded.scanHosting, "unreachable");
  });
});
