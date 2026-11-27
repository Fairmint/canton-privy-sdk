/**
 * The backend's own check of an external party's onboarding topology (server-only by location; it needs only
 * `@noble/hashes`).
 *
 * To onboard a party the participant generates its topology transactions and their multi-hash, and the party's key
 * signs the multi-hash. The backend never signs the participant's word for either. It reads the transactions and binds
 * them to the request: exactly one `PartyToParticipant` that adds the party being onboarded (`hint::fingerprint` of the
 * caller's key), with the caller's key as its only signing key, hosted by this participant alone with confirmation
 * rights. Then it recomputes Canton's multi-hash of those exact bytes and refuses any other hash. Nothing else (a second
 * mapping, another key or participant, a namespace delegation) is accepted, so the signature cannot authorize more than
 * the request asked for.
 *
 * Canton's algorithm (`TopologyTransaction.hash` and `MultiTransactionSignature.computeCombinedHash`):
 *
 * - `cantonHash(purpose, bytes) = 0x12 0x20 || SHA-256(int32BE(purpose) || bytes)` (a SHA-256 multihash);
 * - each transaction's hash is `cantonHash(11, bytes)` over the serialized `UntypedVersionedMessage` the JSON API
 *   returns (base64), unchanged;
 * - the multi-hash is `cantonHash(55, int32BE(n) || for each hash, deduplicated and sorted by its hex: int32BE(34) ||
 *   hash)`.
 *
 * The decoder reads only the protobuf messages a generated topology holds, by hand, strictly: fields in ascending order,
 * each known to the message's version and of its wire type, singular fields once, defaults omitted, minimal varints,
 * packed `usage`, no trailing bytes. Any other encoding is refused, so the bytes the participant applies are the bytes
 * this check read.
 */
import { sha256 } from "@noble/hashes/sha2.js";

import { base64ToBytes, bytesToBase64 } from "../index.js";
import { bytesToHex } from "../internal/provider.js";

/** Canton's `HashPurpose.TopologyTransactionSignature`. */
const TOPOLOGY_TRANSACTION_PURPOSE = 11;
/** Canton's `HashPurpose.MultiTopologyTransaction`. */
const MULTI_TOPOLOGY_TRANSACTION_PURPOSE = 55;
/** A generated onboarding topology is a few hundred bytes: anything longer is refused before decoding. */
export const MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH = 4096;
/** The most transactions {@link computeCantonTopologyMultiHashHex} hashes. */
const MAX_TOPOLOGY_TRANSACTIONS = 64;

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
/** `participant::1220<64 hex>`: Canton's unique identifier of a participant, without the `PAR::` member prefix. */
const PARTICIPANT_UID =
  /^[A-Za-z0-9_-]{1,185}(?::[A-Za-z0-9_-]{1,185})*::1220[0-9a-f]{64}$/u;
const MAX_PARTICIPANT_UID_LENGTH = 255;
const MULTI_HASH_HEX = /^1220[0-9a-f]{64}$/u;

/** Whether `value` is a participant's unique identifier, `name::1220<64 hex>`, as the Ledger API names it. */
export function isCantonParticipantUid(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= MAX_PARTICIPANT_UID_LENGTH &&
    PARTICIPANT_UID.test(value)
  );
}

/** `TopologyChangeOp.ADD_REPLACE`. */
const OPERATION_ADD_REPLACE = 1;
/** `ParticipantPermission.CONFIRMATION`. */
const PERMISSION_CONFIRMATION = 2;
/** v31 `HostingParticipant.HostingState.ACTIVE`. */
const HOSTING_STATE_ACTIVE = 4;
/** `CryptoKeyFormat.DER_X509_SUBJECT_PUBLIC_KEY_INFO`. */
const KEY_FORMAT_DER_SPKI = 4;
/** `SigningKeySpec.EC_CURVE25519`. */
const KEY_SPEC_EC_CURVE25519 = 1;
/** `SigningKeyUsage` NAMESPACE (1), PROTOCOL (4) and PROOF_OF_OWNERSHIP (5): what generate-topology gives the key. */
const EXPECTED_KEY_USAGE = Object.freeze([1, 4, 5]);

/**
 * Strict UTF-8 that reads every byte: `fatal` refuses invalid sequences instead of replacing them, and `ignoreBOM` keeps
 * a leading U+FEFF that `TextDecoder` otherwise drops, which would read two byte strings as one party or participant.
 */
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function int32BE(value: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setInt32(0, value, false);
  return bytes;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function cantonHash(purpose: number, bytes: Uint8Array): Uint8Array {
  return concat([
    Uint8Array.of(0x12, 0x20),
    sha256(concat([int32BE(purpose), bytes])),
  ]);
}

/** Strict standard base64 (padded, canonical): what the participant's JSON API decodes the same way. */
function strictBase64ToBytes(value: string): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]+={0,2}$/u.test(value)
  ) {
    throw new Error("A topology transaction is not standard base64.");
  }
  const bytes = base64ToBytes(value);
  if (bytesToBase64(bytes) !== value) {
    throw new Error("A topology transaction is not canonical base64.");
  }
  return bytes;
}

/**
 * Canton's multi-hash of topology transactions (the JSON API's base64 `UntypedVersionedMessage` bytes), as lowercase
 * hex. Duplicates count once, as in Canton. Throws on an empty list, more than 64 transactions or bad base64.
 */
export function computeCantonTopologyMultiHashHex(
  transactionsBase64: readonly string[],
): string {
  if (
    !Array.isArray(transactionsBase64) ||
    transactionsBase64.length === 0 ||
    transactionsBase64.length > MAX_TOPOLOGY_TRANSACTIONS
  ) {
    throw new Error("Expected 1 to 64 topology transactions.");
  }
  const unique = new Map<string, Uint8Array>();
  for (const transaction of transactionsBase64) {
    const hash = cantonHash(
      TOPOLOGY_TRANSACTION_PURPOSE,
      strictBase64ToBytes(transaction),
    );
    unique.set(bytesToHex(hash), hash);
  }
  const sorted = [...unique.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, hash]) => hash);
  return bytesToHex(
    cantonHash(
      MULTI_TOPOLOGY_TRANSACTION_PURPOSE,
      concat([
        int32BE(sorted.length),
        ...sorted.flatMap((hash) => [int32BE(hash.length), hash]),
      ]),
    ),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Minimal strict protobuf reading.

type WireType = 0 | 2;

interface FieldSpec {
  readonly wire: WireType;
  /** A repeated field may repeat consecutively; a packed one is a single length-delimited record. */
  readonly repeated?: boolean;
  /** A sub-message: may be empty (it is present). Scalars (varints, strings, bytes) are never their default. */
  readonly message?: boolean;
}

type FieldValue = number | Uint8Array;

class DecodeError extends Error {}

function readVarint(bytes: Uint8Array, start: number): [number, number] {
  let value = 0;
  let offset = start;
  for (let index = 0; index < 5; index += 1) {
    if (offset >= bytes.length) throw new DecodeError("truncated varint");
    const byte = bytes[offset] as number;
    offset += 1;
    value += (byte & 0x7f) * 2 ** (7 * index);
    if ((byte & 0x80) === 0) {
      // Minimal: a continued varint never ends in a zero byte.
      if (index > 0 && byte === 0) throw new DecodeError("non-minimal varint");
      if (value > 0x7fffffff) throw new DecodeError("varint out of range");
      return [value, offset];
    }
  }
  throw new DecodeError("varint too long");
}

/** Reads one message's fields against `schema`, refusing anything a canonical encoder would not write. */
function readFields(
  bytes: Uint8Array,
  schema: Readonly<Record<number, FieldSpec>>,
  name: string,
): Map<number, FieldValue[]> {
  const fields = new Map<number, FieldValue[]>();
  let offset = 0;
  let previous = 0;
  while (offset < bytes.length) {
    let tag: number;
    [tag, offset] = readVarint(bytes, offset);
    const field = Math.floor(tag / 8);
    const wire = tag % 8;
    const spec = schema[field];
    if (spec === undefined) {
      throw new DecodeError(`${name} has an unexpected field ${String(field)}`);
    }
    if (wire !== spec.wire) {
      throw new DecodeError(
        `${name} field ${String(field)} has wire type ${String(wire)}`,
      );
    }
    if (field < previous || (field === previous && spec.repeated !== true)) {
      throw new DecodeError(
        `${name} field ${String(field)} is out of order or repeated`,
      );
    }
    previous = field;
    let value: FieldValue;
    if (wire === 0) {
      [value, offset] = readVarint(bytes, offset);
      if (value === 0) {
        throw new DecodeError(
          `${name} field ${String(field)} encodes its default`,
        );
      }
    } else {
      let length: number;
      [length, offset] = readVarint(bytes, offset);
      if (length > bytes.length - offset) {
        throw new DecodeError(`${name} field ${String(field)} is truncated`);
      }
      value = bytes.subarray(offset, offset + length);
      offset += length;
      if (length === 0 && spec.message !== true) {
        throw new DecodeError(
          `${name} field ${String(field)} encodes its default`,
        );
      }
    }
    const values = fields.get(field);
    if (values === undefined) fields.set(field, [value]);
    else values.push(value);
  }
  return fields;
}

function one(
  fields: Map<number, FieldValue[]>,
  field: number,
  name: string,
): FieldValue | undefined {
  const values = fields.get(field);
  if (values === undefined) return undefined;
  if (values.length !== 1)
    throw new DecodeError(`${name} field ${String(field)} repeats`);
  return values[0];
}

function scalar(
  fields: Map<number, FieldValue[]>,
  field: number,
  name: string,
): number {
  const value = one(fields, field, name);
  // An omitted scalar is its default, 0.
  return typeof value === "number" ? value : 0;
}

function bytesField(
  fields: Map<number, FieldValue[]>,
  field: number,
  name: string,
): Uint8Array | undefined {
  const value = one(fields, field, name);
  return value instanceof Uint8Array ? value : undefined;
}

function text(
  fields: Map<number, FieldValue[]>,
  field: number,
  name: string,
): string {
  const value = bytesField(fields, field, name);
  if (value === undefined) return "";
  try {
    return utf8.decode(value);
  } catch {
    throw new DecodeError(`${name} field ${String(field)} is not UTF-8`);
  }
}

function messages(
  fields: Map<number, FieldValue[]>,
  field: number,
): Uint8Array[] {
  return (fields.get(field) ?? []).filter(
    (value): value is Uint8Array => value instanceof Uint8Array,
  );
}

function packedVarints(bytes: Uint8Array | undefined): number[] {
  if (bytes === undefined) return [];
  const values: number[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    let value: number;
    [value, offset] = readVarint(bytes, offset);
    values.push(value);
  }
  return values;
}

/** A signing key of the party, as the topology states it. */
export interface DecodedTopologySigningKey {
  readonly format: number;
  readonly publicKey: Uint8Array;
  readonly scheme: number;
  readonly usage: readonly number[];
  readonly keySpec: number;
}

/** A participant hosting the party. `state` is v31's hosting state (v30 has none; its onboarding flag is refused). */
export interface DecodedHostingParticipant {
  readonly participantUid: string;
  readonly permission: number;
  readonly state?: number;
}

/** One topology transaction adding or replacing a `PartyToParticipant` mapping, as read from its bytes. */
export interface DecodedPartyToParticipantTransaction {
  readonly protoVersion: 30 | 31;
  readonly operation: number;
  readonly serial: number;
  readonly party: string;
  readonly threshold: number;
  readonly participants: readonly DecodedHostingParticipant[];
  readonly partySigningKeys?: {
    readonly keys: readonly DecodedTopologySigningKey[];
    readonly threshold: number;
  };
}

const WRAPPER: Record<number, FieldSpec> = { 1: { wire: 2 }, 2: { wire: 0 } };
const TRANSACTION: Record<number, FieldSpec> = {
  1: { wire: 0 },
  2: { wire: 0 },
  3: { wire: 2, message: true },
};
/** Only `party_to_participant` (9): every other mapping is refused. */
const MAPPING: Record<number, FieldSpec> = { 9: { wire: 2, message: true } };
const PARTY_TO_PARTICIPANT: Record<30 | 31, Record<number, FieldSpec>> = {
  30: {
    1: { wire: 2 },
    2: { wire: 0 },
    3: { wire: 2, repeated: true, message: true },
    6: { wire: 2, message: true },
  },
  31: {
    1: { wire: 2 },
    2: { wire: 0 },
    3: { wire: 2, repeated: true, message: true },
    4: { wire: 2, message: true },
  },
};
/** v30's `onboarding` (3) is not listed: a participant still onboarding is refused. */
const HOSTING_PARTICIPANT: Record<30 | 31, Record<number, FieldSpec>> = {
  30: { 1: { wire: 2 }, 2: { wire: 0 } },
  31: { 1: { wire: 2 }, 2: { wire: 0 }, 3: { wire: 0 } },
};
const SIGNING_KEYS: Record<number, FieldSpec> = {
  1: { wire: 2, repeated: true, message: true },
  2: { wire: 0 },
};
/** The deprecated `scheme` (4) is not listed: generate-topology leaves it unset. */
const SIGNING_PUBLIC_KEY: Record<number, FieldSpec> = {
  2: { wire: 0 },
  3: { wire: 2 },
  5: { wire: 2 },
  6: { wire: 0 },
};

function decodeSigningKey(bytes: Uint8Array): DecodedTopologySigningKey {
  const name = "SigningPublicKey";
  const fields = readFields(bytes, SIGNING_PUBLIC_KEY, name);
  return {
    format: scalar(fields, 2, name),
    publicKey: bytesField(fields, 3, name) ?? new Uint8Array(),
    scheme: 0,
    usage: packedVarints(bytesField(fields, 5, name)),
    keySpec: scalar(fields, 6, name),
  };
}

/**
 * Reads one topology transaction (an `UntypedVersionedMessage` of version 30 or 31) that must hold a
 * `PartyToParticipant` mapping. Throws on anything else or on a non-canonical encoding.
 */
export function decodePartyToParticipantTransaction(
  bytes: Uint8Array,
): DecodedPartyToParticipantTransaction {
  const wrapper = readFields(bytes, WRAPPER, "UntypedVersionedMessage");
  const version = scalar(wrapper, 2, "UntypedVersionedMessage");
  if (version !== 30 && version !== 31) {
    throw new DecodeError(
      `topology protocol version ${String(version)} is not supported`,
    );
  }
  const data = bytesField(wrapper, 1, "UntypedVersionedMessage");
  if (data === undefined)
    throw new DecodeError("the topology transaction is empty");
  const transaction = readFields(data, TRANSACTION, "TopologyTransaction");
  const mappingBytes = bytesField(transaction, 3, "TopologyTransaction");
  if (mappingBytes === undefined)
    throw new DecodeError("the transaction has no mapping");
  const mapping = readFields(mappingBytes, MAPPING, "TopologyMapping");
  const p2pBytes = bytesField(mapping, 9, "TopologyMapping");
  if (p2pBytes === undefined)
    throw new DecodeError("the mapping is not a PartyToParticipant");
  const p2pName = "PartyToParticipant";
  const p2p = readFields(p2pBytes, PARTY_TO_PARTICIPANT[version], p2pName);
  const participants = messages(p2p, 3).map((participantBytes) => {
    const name = "HostingParticipant";
    const fields = readFields(
      participantBytes,
      HOSTING_PARTICIPANT[version],
      name,
    );
    return {
      participantUid: text(fields, 1, name),
      permission: scalar(fields, 2, name),
      ...(version === 31 ? { state: scalar(fields, 3, name) } : {}),
    };
  });
  const keysBytes = bytesField(p2p, version === 31 ? 4 : 6, p2pName);
  let partySigningKeys: DecodedPartyToParticipantTransaction["partySigningKeys"];
  if (keysBytes !== undefined) {
    const name = "SigningKeysWithThreshold";
    const keys = readFields(keysBytes, SIGNING_KEYS, name);
    partySigningKeys = {
      keys: messages(keys, 1).map(decodeSigningKey),
      threshold: scalar(keys, 2, name),
    };
  }
  return {
    protoVersion: version,
    operation: scalar(transaction, 1, "TopologyTransaction"),
    serial: scalar(transaction, 2, "TopologyTransaction"),
    party: text(p2p, 1, p2pName),
    threshold: scalar(p2p, 2, p2pName),
    participants,
    ...(partySigningKeys !== undefined ? { partySigningKeys } : {}),
  };
}

// ---------------------------------------------------------------------------------------------------------------

/** What the onboarding request asked for: the topology must be exactly this. */
export interface ExpectedPartyTopology {
  /** `hint::fingerprint` of the caller's key. */
  readonly partyId: string;
  /** The caller's Ed25519 key, canonical DER base64. */
  readonly publicKeyBase64: string;
  /** The participant the backend talks to (`name::1220…`), the only one that may host the party. */
  readonly participantUid: string;
}

export type PartyTopologyCheck =
  | {
      readonly ok: true;
      /** The backend's own multi-hash, lowercase hex: what the party signs. */
      readonly multiHashHex: string;
      readonly protoVersion: 30 | 31;
    }
  | {
      readonly ok: false;
      readonly reason: "too-large" | "undecodable" | "unexpected" | "mismatch";
      readonly cause: Error;
    };

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

/** Why `decoded` is not exactly the topology `expected` asks for, or undefined when it is. */
function unexpectedField(
  decoded: DecodedPartyToParticipantTransaction,
  expected: ExpectedPartyTopology,
  expectedKey: Uint8Array,
): string | undefined {
  if (decoded.operation !== OPERATION_ADD_REPLACE)
    return "operation is not ADD_REPLACE";
  if (decoded.serial !== 1) return "serial is not 1";
  if (decoded.party !== expected.partyId) return "party differs";
  if (decoded.threshold !== 1) return "party threshold is not 1";
  if (decoded.participants.length !== 1)
    return "hosting participants are not exactly one";
  const [participant] = decoded.participants;
  if (participant?.participantUid !== expected.participantUid)
    return "participant_uid differs";
  if (participant.permission !== PERMISSION_CONFIRMATION)
    return "permission is not CONFIRMATION";
  if (
    decoded.protoVersion === 31 &&
    participant.state !== HOSTING_STATE_ACTIVE
  ) {
    return "hosting state is not ACTIVE";
  }
  const keys = decoded.partySigningKeys;
  if (keys === undefined) return "party_signing_keys is missing";
  if (keys.threshold !== 1) return "signing key threshold is not 1";
  if (keys.keys.length !== 1) return "signing keys are not exactly one";
  const [key] = keys.keys;
  if (key === undefined) return "signing keys are not exactly one";
  if (key.format !== KEY_FORMAT_DER_SPKI) return "key format is not DER SPKI";
  if (key.keySpec !== KEY_SPEC_EC_CURVE25519)
    return "key spec is not EC_CURVE25519";
  if (key.scheme !== 0) return "key scheme is set";
  if (!sameBytes(key.publicKey, expectedKey)) return "public key differs";
  const usage = [...key.usage].sort((a, b) => a - b);
  if (
    usage.length !== EXPECTED_KEY_USAGE.length ||
    usage.some((value, index) => value !== EXPECTED_KEY_USAGE[index])
  ) {
    return "key usage differs";
  }
  return undefined;
}

/**
 * Checks the participant's generated topology against the onboarding request, then recomputes its multi-hash and
 * compares it with `participantMultiHashHex`. Never throws. The topology must be one transaction (Canton 3.4 and later
 * generate one): `ADD_REPLACE` serial 1 of a `PartyToParticipant` for `expected.partyId` (whose namespace is the key's
 * fingerprint), party threshold 1, hosted only by `expected.participantUid` with `CONFIRMATION` (and, in v31, `ACTIVE`),
 * whose only signing key, threshold 1, is `expected.publicKeyBase64` as DER SPKI Ed25519 with Canton's three usages.
 * The cause names the first field that differs and never a secret.
 */
export function checkPartyTopology(
  transactionsBase64: readonly string[],
  participantMultiHashHex: string,
  expected: ExpectedPartyTopology,
): PartyTopologyCheck {
  const refuse = (
    reason: "too-large" | "undecodable" | "unexpected" | "mismatch",
    message: string,
  ): PartyTopologyCheck => ({ ok: false, reason, cause: new Error(message) });
  if (!Array.isArray(transactionsBase64) || transactionsBase64.length !== 1) {
    return refuse(
      "unexpected",
      "The party topology is not exactly one transaction.",
    );
  }
  const [transaction] = transactionsBase64;
  if (typeof transaction !== "string") {
    return refuse(
      "undecodable",
      "The party topology transaction is not a string.",
    );
  }
  if (transaction.length > MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH) {
    return refuse(
      "too-large",
      `The party topology transaction is longer than ${String(MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH)} characters.`,
    );
  }
  if (!isCantonParticipantUid(expected.participantUid)) {
    return refuse(
      "unexpected",
      "The participant id is not a participant unique identifier.",
    );
  }
  const separator =
    typeof expected.partyId === "string"
      ? expected.partyId.lastIndexOf("::")
      : -1;
  const fingerprint =
    separator > 0 ? expected.partyId.slice(separator + 2) : undefined;
  let keyBytes: Uint8Array;
  try {
    keyBytes = base64ToBytes(expected.publicKeyBase64);
  } catch {
    return refuse("unexpected", "The expected public key is not base64.");
  }
  // The key as the topology states it: DER SPKI (the raw 32 bytes are wrapped).
  const expectedKey =
    keyBytes.length === 32 ? concat([ED25519_SPKI_PREFIX, keyBytes]) : keyBytes;
  if (
    expectedKey.length !== 44 ||
    !sameBytes(expectedKey.subarray(0, 12), ED25519_SPKI_PREFIX) ||
    fingerprint === undefined ||
    bytesToHex(cantonHash(12, expectedKey.subarray(12))) !== fingerprint
  ) {
    return refuse(
      "unexpected",
      "The party's namespace is not the key's fingerprint.",
    );
  }
  let decoded: DecodedPartyToParticipantTransaction;
  try {
    decoded = decodePartyToParticipantTransaction(
      strictBase64ToBytes(transaction),
    );
  } catch (error) {
    return refuse(
      "undecodable",
      `The party topology transaction could not be read: ${
        error instanceof Error ? error.message : "undecodable"
      }.`,
    );
  }
  const unexpected = unexpectedField(decoded, expected, expectedKey);
  if (unexpected !== undefined) {
    return refuse(
      "unexpected",
      `The party topology does not match the request: ${unexpected}.`,
    );
  }
  const multiHashHex = computeCantonTopologyMultiHashHex([transaction]);
  if (
    typeof participantMultiHashHex !== "string" ||
    !MULTI_HASH_HEX.test(participantMultiHashHex) ||
    participantMultiHashHex !== multiHashHex
  ) {
    return refuse(
      "mismatch",
      "The participant's multi-hash is not the hash of its topology transactions.",
    );
  }
  return { ok: true, multiHashHex, protoVersion: decoded.protoVersion };
}
