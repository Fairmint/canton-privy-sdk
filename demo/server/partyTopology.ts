/**
 * The simulation's party topology: what a Canton 3.7 participant's generate-topology returns on a protocol 36
 * synchronizer (one v30 `PartyToParticipant` transaction in its `UntypedVersionedMessage`, and Canton's multi-hash of
 * it), so the SDK's backend can bind and recompute it as it does a participant's. Browser-safe (WebCrypto only).
 */
import { TopologyTransaction } from "@canton-network/core-ledger-proto";
import { base64ToBytes, bytesToBase64 } from "@fairmint/canton-privy-sdk";

/** The simulated participant every party is hosted on. */
export const SIM_PARTICIPANT_UID = `simulated-participant::1220${"5a".repeat(32)}`;

const ED25519_SPKI_PREFIX = [
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

function varint(value: number): number[] {
  const bytes: number[] = [];
  let rest = value;
  while (rest >= 0x80) {
    bytes.push((rest % 0x80) | 0x80);
    rest = Math.floor(rest / 0x80);
  }
  bytes.push(rest);
  return bytes;
}

function int32BE(value: number): number[] {
  return [
    value >>> 24,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}

/** Canton's hash: 0x12 0x20, then SHA-256 of the 4-byte big-endian purpose and the bytes. */
async function cantonHash(
  purpose: number,
  bytes: readonly number[],
): Promise<number[]> {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    Uint8Array.from([...int32BE(purpose), ...bytes]),
  );
  return [0x12, 0x20, ...new Uint8Array(digest)];
}

/** The topology generate-topology returns for the party `partyId` of the Ed25519 key `publicKeyBase64` (raw or DER). */
export async function encodePartyTopology(input: {
  readonly partyId: string;
  readonly publicKeyBase64: string;
}): Promise<{
  readonly multiHashHex: string;
  readonly topologyTransactions: string[];
}> {
  const key = base64ToBytes(input.publicKeyBase64);
  const der =
    key.length === 32 ? Uint8Array.from([...ED25519_SPKI_PREFIX, ...key]) : key;
  const data = TopologyTransaction.toBinary(
    TopologyTransaction.create({
      operation: 1, // ADD_REPLACE
      serial: 1,
      mapping: {
        mapping: {
          oneofKind: "partyToParticipant",
          partyToParticipant: {
            party: input.partyId,
            threshold: 1,
            participants: [
              { participantUid: SIM_PARTICIPANT_UID, permission: 2 },
            ], // CONFIRMATION
            partySigningKeys: {
              // DER SPKI, Ed25519, usages namespace, identity delegation and protocol, as Canton gives them.
              keys: [
                {
                  format: 4,
                  publicKey: der,
                  scheme: 0,
                  usage: [1, 5, 4],
                  keySpec: 1,
                },
              ],
              threshold: 1,
            },
          },
        },
      },
    }),
  );
  // UntypedVersionedMessage { bytes data = 1; int32 version = 2 }, version 30.
  const wrapped = [0x0a, ...varint(data.length), ...data, 0x10, 30];
  const transactionHash = await cantonHash(11, wrapped);
  const multiHash = await cantonHash(55, [
    ...int32BE(1),
    ...int32BE(transactionHash.length),
    ...transactionHash,
  ]);
  return {
    multiHashHex: multiHash
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join(""),
    topologyTransactions: [bytesToBase64(Uint8Array.from(wrapped))],
  };
}
