/**
 * The conformance fixtures: fixed keys, a fixed clock epoch and a participant's canned answers. Shared by
 * `docs-vectors.mjs` (which writes them to `docs/vectors/`) and `conformance-ts-server.mjs` (which serves them). Test
 * data only: every key here is public.
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as signBytes,
} from "node:crypto";

import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";

/** The fixture clock's start: every fixture transaction is prepared at this time. */
export const EPOCH = "2026-01-01T00:00:00.000Z";
export const EPOCH_MS = Date.parse(EPOCH);
export const AUDIENCE = "conformance.example";
export const NETWORK_ID = "canton:conformance";
/** The binding secret every conformance server uses (UTF-8, 54 bytes). Public: never use it outside a test. */
export const SECRET =
  "canton-privy-rpc v1 conformance secret: public, test only";
/** The prepared-operation lifetime a conformance server is started with, so the runner can wait for an expiry. */
export const TTL_MS = 4_000;
export const SYNCHRONIZER_ID = `global-domain::1220${"5a".repeat(32)}`;
/** The bearer token the conformance servers accept, and the caller subject it names. */
export const BEARER = "conformance-caller";

const PKCS8_ED25519_PREFIX = Buffer.from(
  "302e020100300506032b657004220420",
  "hex",
);
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** An Ed25519 key from a 32-byte seed, with its Canton forms. */
export function ed25519Key(hint, seedHex) {
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const spki = createPublicKey(privateKey).export({
    format: "der",
    type: "spki",
  });
  const raw = spki.subarray(SPKI_ED25519_PREFIX.length);
  const fingerprint = cantonFingerprint(raw);
  return {
    hint,
    seedHex,
    rawPublicKeyHex: raw.toString("hex"),
    publicKeyDer: Buffer.concat([SPKI_ED25519_PREFIX, raw]).toString("base64"),
    fingerprint,
    partyId: `${hint}::${fingerprint}`,
    /** The Ed25519 signature (64 bytes) over `bytes`. */
    sign: (bytes) =>
      new Uint8Array(signBytes(null, Buffer.from(bytes), privateKey)),
  };
}

/** Canton's fingerprint of a raw Ed25519 key: `1220` + hex(sha256(int32be(12) || key)). */
export function cantonFingerprint(raw) {
  const purpose = Buffer.alloc(4);
  purpose.writeInt32BE(12, 0);
  return `1220${createHash("sha256").update(purpose).update(raw).digest("hex")}`;
}

export const KEYS = {
  alice: ed25519Key("alice", "01".repeat(32)),
  bob: ed25519Key("bob", "02".repeat(32)),
  mallory: ed25519Key("mallory", "03".repeat(32)),
  /** The key of every party the onboarding cases create. A throwaway test key, like the others. */
  carol: ed25519Key("carol", "04".repeat(32)),
};

/**
 * A prepared transaction as a participant's Ledger JSON API returns it (V2: one create node acting as `partyId`), with
 * its Canton hash and metadata. Deterministic: the same input gives the same bytes.
 */
export async function buildPreparedTransaction(input) {
  const templateId = {
    packageId: "ab".repeat(32),
    moduleName: "Conformance",
    entityName: "Note",
  };
  const party = (value) => ({ sum: { oneofKind: "party", party: value } });
  const bytes = PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: "2.1",
        roots: ["0"],
        nodes: [
          {
            nodeId: "0",
            versionedNode: {
              oneofKind: "v1",
              v1: {
                nodeType: {
                  oneofKind: "create",
                  create: {
                    lfVersion: "2.1",
                    contractId: `00${"cd".repeat(33)}`,
                    packageName: "conformance",
                    templateId,
                    argument: {
                      sum: {
                        oneofKind: "record",
                        record: {
                          recordId: templateId,
                          fields: [
                            { label: "owner", value: party(input.partyId) },
                            {
                              label: "note",
                              value: {
                                sum: { oneofKind: "text", text: input.note },
                              },
                            },
                          ],
                        },
                      },
                    },
                    signatories: [input.partyId],
                    stakeholders: [input.partyId],
                  },
                },
              },
            },
          },
        ],
        nodeSeeds: [{ nodeId: 0, seed: new Uint8Array(32).fill(1) }],
      },
      metadata: {
        submitterInfo: { actAs: [input.partyId], commandId: input.commandId },
        synchronizerId: SYNCHRONIZER_ID,
        transactionUuid: "6f1d4c1e-0b4e-4f7e-9a51-3c1a2b7d9e10",
        preparationTime: BigInt(input.preparationTimeMs) * 1_000n,
        inputContracts: [],
      },
    }),
  );
  return describePreparedTransaction(
    Buffer.from(bytes).toString("base64"),
    "HASHING_SCHEME_VERSION_V2",
  );
}

/** The hash (recomputed with `@canton-network/core-tx-hashing`) and metadata of a base64 prepared transaction. */
export async function describePreparedTransaction(preparedTransaction, scheme) {
  const bytes = new Uint8Array(Buffer.from(preparedTransaction, "base64"));
  const decoded = PreparedTransaction.fromBinary(bytes);
  const metadata = decoded.metadata;
  const hash = await computePreparedTransactionHash(bytes, scheme);
  return {
    preparedTransaction,
    hashingSchemeVersion: scheme,
    hashHex: Buffer.from(hash).toString("hex"),
    metadata: {
      actAs: [...(metadata?.submitterInfo?.actAs ?? [])],
      commandId: metadata?.submitterInfo?.commandId ?? "",
      synchronizerId: metadata?.synchronizerId ?? "",
      preparationTimeMicros: String(metadata?.preparationTime ?? 0n),
      ...(metadata?.maxRecordTime !== undefined
        ? { maxRecordTimeMicros: String(metadata.maxRecordTime) }
        : {}),
    },
  };
}

/**
 * The participant's canned answers, keyed by command ID. `transaction` is what it prepares; `claimedHashHex`, when set,
 * is the hash it claims instead of the transaction's own; `execute` is how its execution ends.
 */
export const LEDGER_CASES = [
  {
    commandId: "conformance-ok-1",
    party: "alice",
    purpose: "A plain prepare and execute; then replayed and re-prepared.",
  },
  {
    commandId: "conformance-ok-2",
    party: "alice",
    purpose: "Binding-token tamper cases, then the untampered submission.",
  },
  {
    commandId: "conformance-ok-3",
    party: "alice",
    purpose: "Executed after its expiry.",
  },
  {
    commandId: "conformance-bob-1",
    party: "bob",
    purpose: "Another account's operation, submitted under alice's account.",
  },
  {
    commandId: "conformance-rejected",
    party: "alice",
    purpose: "The ledger rejects the execution.",
    execute: { error: { code: -32003, message: "CONTRACT_NOT_FOUND" } },
  },
  {
    commandId: "conformance-unknown",
    party: "alice",
    purpose: "The ledger's answer is lost: the outcome is unknown.",
    execute: { error: { outcomeUnknown: true, message: "connection reset" } },
  },
  {
    commandId: "conformance-stale",
    party: "alice",
    purpose:
      "preparationTime 10 minutes before the epoch: outside the 5-minute clock-skew window.",
    preparationOffsetMs: -10 * 60_000,
  },
  {
    commandId: "conformance-future",
    party: "alice",
    purpose:
      "preparationTime 10 minutes after the epoch: outside the 5-minute clock-skew window.",
    preparationOffsetMs: 10 * 60_000,
  },
  {
    commandId: "conformance-substitution",
    party: "alice",
    purpose:
      "The participant claims the hash of another transaction (table hash differs).",
    substitute: true,
  },
  {
    commandId: "conformance-wrong-party",
    party: "mallory",
    purpose: "The transaction acts as another party than the account.",
  },
];

/** The fixture ledger: what `docs/vectors/ledger-fixtures/conformance.json` holds. */
export async function buildLedgerFixtures() {
  const prepare = {};
  const execute = {};
  const transactions = [];
  let offset = 100;
  for (const item of LEDGER_CASES) {
    const tx = await buildPreparedTransaction({
      partyId: KEYS[item.party].partyId,
      commandId: item.commandId,
      note: item.commandId,
      preparationTimeMs: EPOCH_MS + (item.preparationOffsetMs ?? 0),
    });
    transactions.push({
      id: item.commandId,
      source: "conformance fixture",
      ...tx,
    });
    let claimed = tx.hashHex;
    if (item.substitute) {
      const other = await buildPreparedTransaction({
        partyId: KEYS[item.party].partyId,
        commandId: item.commandId,
        note: "substituted",
        preparationTimeMs: EPOCH_MS,
      });
      transactions.push({
        id: `${item.commandId}-other`,
        source: "conformance fixture",
        ...other,
      });
      claimed = other.hashHex;
    }
    prepare[item.commandId] = {
      purpose: item.purpose,
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHashHex: claimed,
      hashingSchemeVersion: tx.hashingSchemeVersion,
    };
    offset += 1;
    execute[item.commandId] = item.execute ?? {
      result: {
        updateId: `1220${createHash("sha256").update(item.commandId).digest("hex")}`,
        completionOffset: offset,
      },
    };
  }
  return {
    fixtures: {
      description:
        "Canned participant answers for the canton-privy-rpc v1 conformance run. prepare: what the participant returns for a prepare of each command ID (preparedTransactionHashHex is the participant's claim, not always the transaction's hash). execute: how the execution of each command ID ends. reads: the answers of the ledgerApi reads.",
      epoch: EPOCH,
      synchronizerId: SYNCHRONIZER_ID,
      prepare,
      execute,
      reads: { "/v2/state/ledger-end": { offset } },
    },
    transactions,
  };
}

/** A `CantonLedgerPort` over the fixtures: answers by command ID, never computes. */
export function createFixtureLedgerPort(fixtures) {
  return {
    async prepareSubmission(input) {
      const answer = fixtures.prepare[input.commandId];
      if (answer === undefined) {
        throw Object.assign(new Error("No fixture for this command ID."), {
          status: 400,
        });
      }
      return {
        preparedTransaction: answer.preparedTransaction,
        preparedTransactionHashHex: answer.preparedTransactionHashHex,
        hashingSchemeVersion: answer.hashingSchemeVersion,
      };
    },
    async executeSubmissionAndWait(input) {
      const commandId = Object.entries(fixtures.prepare).find(
        ([, answer]) =>
          answer.preparedTransaction === input.preparedTransaction,
      )?.[0];
      const answer =
        commandId === undefined ? undefined : fixtures.execute[commandId];
      if (answer?.result !== undefined) return answer.result;
      if (answer?.error?.code === -32003) {
        throw { code: -32003, message: answer.error.message };
      }
      throw new Error(
        answer?.error?.message ?? "No fixture for this transaction.",
      );
    },
    async read(input) {
      const answer = fixtures.reads[input.resource];
      if (answer === undefined) {
        throw Object.assign(new Error("Not served."), { status: 404 });
      }
      return answer;
    },
  };
}
