/**
 * A test-only encoder of external-party onboarding topology, byte for byte what a Canton 3.7 participant's
 * generate-topology returns (canonical proto3: fields ascending, defaults omitted, `usage` packed), with knobs to build
 * the variants the backend must refuse. The multi-hash comes from `@canton-network/core-tx-hashing` (the oracle), not from
 * the code under test.
 */
import {
  computeMultiHashForTopology,
  computeSha256CantonHash,
} from "@canton-network/core-tx-hashing";
import { base64ToBytes, bytesToBase64 } from "../../src/core/encoding.js";

/** One encoded field: a varint, or a length-delimited value. */
export type ProtoField =
  | readonly [field: number, wire: 0, value: number]
  | readonly [field: number, wire: 2, value: Uint8Array];

export function varint(value: number): number[] {
  const bytes: number[] = [];
  let rest = value;
  while (rest >= 0x80) {
    bytes.push((rest % 0x80) | 0x80);
    rest = Math.floor(rest / 0x80);
  }
  bytes.push(rest);
  return bytes;
}

/** Writes `fields` in the order given, exactly (no sorting, no default omission). */
export function message(fields: readonly ProtoField[]): Uint8Array {
  const out: number[] = [];
  for (const [field, wire, value] of fields) {
    out.push(...varint(field * 8 + wire));
    if (wire === 0) out.push(...varint(value));
    else out.push(...varint(value.length), ...value);
  }
  return Uint8Array.from(out);
}

/** A proto3 scalar: omitted at its default. */
const num = (field: number, value: number): ProtoField[] =>
  value === 0 ? [] : [[field, 0, value]];
const str = (field: number, value: string): ProtoField[] =>
  value === "" ? [] : [[field, 2, new TextEncoder().encode(value)]];
const sub = (field: number, value: Uint8Array): ProtoField => [field, 2, value];

export interface TopologyKey {
  readonly format?: number;
  /** DER SPKI (or raw) key bytes, base64. */
  readonly publicKeyDer: string;
  readonly usage?: readonly number[];
  readonly keySpec?: number;
}

export interface TopologyParticipant {
  readonly participantUid: string;
  readonly permission?: number;
  /** v31 hosting state; defaults to ACTIVE (4). */
  readonly state?: number;
  /** v30 only: the empty `onboarding` message. */
  readonly onboarding?: boolean;
}

export interface PartyTopologyInput {
  readonly protoVersion?: 30 | 31;
  readonly wrapperVersion?: number;
  readonly operation?: number;
  readonly serial?: number;
  readonly partyId: string;
  readonly threshold?: number;
  readonly participants: readonly TopologyParticipant[];
  readonly keys: readonly TopologyKey[];
  readonly keysThreshold?: number;
}

const ED25519_SPKI_PREFIX = Uint8Array.of(
  0x30,
  0x2a,
  0x30,
  0x05,
  0x06,
  0x03,
  0x2b,
  0x65,
  0x70,
  0x03,
  0x21,
  0x00,
);

/** An Ed25519 key, raw or DER, as DER SPKI base64. */
export function derKey(publicKeyDer: string): string {
  const bytes = base64ToBytes(publicKeyDer);
  return bytesToBase64(
    bytes.length === 32
      ? Uint8Array.from([...ED25519_SPKI_PREFIX, ...bytes])
      : bytes,
  );
}

function encodeKey(key: TopologyKey): Uint8Array {
  return message([
    ...num(2, key.format ?? 4),
    [3, 2, base64ToBytes(key.publicKeyDer)],
    [5, 2, Uint8Array.from((key.usage ?? [1, 5, 4]).flatMap(varint))],
    ...num(6, key.keySpec ?? 1),
  ]);
}

function encodeParticipant(
  version: 30 | 31,
  participant: TopologyParticipant,
): Uint8Array {
  return message([
    ...str(1, participant.participantUid),
    ...num(2, participant.permission ?? 2),
    ...(version === 31
      ? num(3, participant.state ?? 4)
      : participant.onboarding
        ? [sub(3, new Uint8Array())]
        : []),
  ]);
}

/** The inner `TopologyTransaction` bytes. */
export function encodePartyTopologyTransaction(
  input: PartyTopologyInput,
): Uint8Array {
  const version = input.protoVersion ?? 31;
  const keys = message([
    ...input.keys.map((key) => sub(1, encodeKey(key))),
    ...num(2, input.keysThreshold ?? 1),
  ]);
  const p2p = message([
    ...str(1, input.partyId),
    ...num(2, input.threshold ?? 1),
    ...input.participants.map((participant) =>
      sub(3, encodeParticipant(version, participant)),
    ),
    sub(version === 31 ? 4 : 6, keys),
  ]);
  return message([
    ...num(1, input.operation ?? 1),
    ...num(2, input.serial ?? 1),
    sub(3, message([sub(9, p2p)])),
  ]);
}

/** The `UntypedVersionedMessage` around `data`. */
export function wrapTopologyTransaction(
  data: Uint8Array,
  version: number,
): Uint8Array {
  return message([sub(1, data), ...num(2, version)]);
}

/** One generated topology transaction, base64, as the JSON API returns it. */
export function encodePartyTopology(input: PartyTopologyInput): string {
  return bytesToBase64(
    wrapTopologyTransaction(
      encodePartyTopologyTransaction(input),
      input.wrapperVersion ?? input.protoVersion ?? 31,
    ),
  );
}

/** The oracle's multi-hash (`@canton-network/core-tx-hashing`), lowercase hex. Distinct transactions only. */
export async function oracleMultiHashHex(
  transactionsBase64: readonly string[],
): Promise<string> {
  const hashes = await Promise.all(
    transactionsBase64.map((transaction) =>
      computeSha256CantonHash(11, base64ToBytes(transaction)),
    ),
  );
  const combined = await computeSha256CantonHash(
    55,
    await computeMultiHashForTopology(hashes),
  );
  return Buffer.from(combined).toString("hex");
}

/** The test participant every test party ledger answers for. */
export const TEST_PARTICIPANT_UID = `participant1::1220${"ab".repeat(32)}`;

/**
 * What generate-topology returns for this party and key: on {@link TEST_PARTICIPANT_UID} alone, or on `participants`
 * (permissions as Canton numbers them) at `threshold`.
 */
export async function generatedTopology(input: {
  readonly partyId: string;
  readonly publicKeyDer: string;
  readonly participantUid?: string;
  readonly participants?: readonly TopologyParticipant[];
  readonly threshold?: number;
  readonly protoVersion?: 30 | 31;
}): Promise<{
  readonly topologyTransactions: string[];
  readonly multiHashHex: string;
}> {
  const transaction = encodePartyTopology({
    protoVersion: input.protoVersion ?? 31,
    partyId: input.partyId,
    participants: input.participants ?? [
      { participantUid: input.participantUid ?? TEST_PARTICIPANT_UID },
    ],
    threshold: input.threshold ?? 1,
    keys: [{ publicKeyDer: derKey(input.publicKeyDer) }],
  });
  return {
    topologyTransactions: [transaction],
    multiHashHex: await oracleMultiHashHex([transaction]),
  };
}
