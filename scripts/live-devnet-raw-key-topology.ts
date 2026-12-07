/**
 * The pure parts of the RAW-key topology check (scripts/live-devnet-raw-key.ts): the generate-topology and allocate
 * request bodies, and the reading of the participant's generated topology with canton-protocol. No I/O; unit-tested in
 * test/unit/scripts/live-devnet-raw-key.test.ts.
 */
import {
  encodeCantonPublicKey,
  fingerprintEd25519PublicKey,
  normalizeCantonHash,
} from "@fairmint/canton-protocol/party";
import {
  computeTopologyMultiHash,
  decodePartyToParticipantTransaction,
  isCantonProtocolError,
  verifyPartyOnboardingTopology,
} from "@fairmint/canton-protocol/topology";

import type { Observed } from "./live-devnet-shared.ts";

/** How the party's key is given to generate-topology: the Ledger API's `CryptoKeyFormat` names. */
export type KeyVariant = "RAW" | "DER";

export const LEDGER_KEY_FORMAT: Readonly<Record<KeyVariant, string>> = {
  RAW: "CRYPTO_KEY_FORMAT_RAW",
  DER: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
};

/**
 * Canton's `CryptoKeyFormat` in a topology transaction (`com.digitalasset.canton.crypto.v30`), by number: what the
 * participant stored for the key (`@canton-network/core-ledger-proto` 1.19.0: DER 2 is the legacy format, RAW 3, DER
 * SubjectPublicKeyInfo 4; 1 is unused). Its numbers are not the Ledger API's (`com.daml.ledger.api.v2`: DER 1, RAW 2,
 * DER SubjectPublicKeyInfo 3), which the request uses by name.
 */
export const TOPOLOGY_KEY_FORMAT_NAMES: Readonly<Record<number, string>> = {
  0: "UNSPECIFIED",
  2: "DER",
  3: "RAW",
  4: "DER_X509_SUBJECT_PUBLIC_KEY_INFO",
  5: "DER_PKCS8_PRIVATE_KEY_INFO",
  10000: "SYMBOLIC",
};

/** The party hint of a variant's fresh test party: `privy-live-rawkey-<stamp>` or `privy-live-derkey-<stamp>`. */
export function partyHint(variant: KeyVariant, nowMs: number): string {
  const stamp = new Date(nowMs)
    .toISOString()
    .replace(/[-:]/gu, "")
    .replace(/\.\d+Z$/u, "Z");
  return `privy-live-${variant.toLowerCase()}key-${stamp}`;
}

/** `/v2/parties/external/generate-topology`: the party on this participant alone, its key in the variant's format. */
export function generateTopologyBody(input: {
  readonly synchronizerId: string;
  readonly partyHint: string;
  readonly rawPublicKey: Uint8Array;
  readonly variant: KeyVariant;
}): unknown {
  const key = publicKeyForms(input.rawPublicKey);
  return {
    synchronizer: input.synchronizerId,
    partyHint: input.partyHint,
    publicKey: {
      format: LEDGER_KEY_FORMAT[input.variant],
      keyData: input.variant === "RAW" ? key.raw : key.der,
      keySpec: "SIGNING_KEY_SPEC_EC_CURVE25519",
    },
    localParticipantObservationOnly: false,
    confirmationThreshold: 0,
  };
}

/**
 * `/v2/parties/external/allocate`: the generated transactions and the key's raw Ed25519 signature of the multi-hash. No
 * `userId`: the check reads the party back and never acts as it, so no user is granted rights over it.
 */
export function allocateBody(input: {
  readonly synchronizerId: string;
  readonly topologyTransactions: readonly string[];
  readonly signatureBase64: string;
  readonly publicKeyFingerprint: string;
}): unknown {
  return {
    synchronizer: input.synchronizerId,
    identityProviderId: "",
    onboardingTransactions: input.topologyTransactions.map((transaction) => ({
      transaction,
    })),
    multiHashSignatures: [
      {
        format: "SIGNATURE_FORMAT_RAW",
        signature: input.signatureBase64,
        signedBy: input.publicKeyFingerprint,
        signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
      },
    ],
  };
}

/** The key as raw and DER base64 and its Canton fingerprint (canton-protocol's encodings). */
export function publicKeyForms(rawPublicKey: Uint8Array): {
  readonly raw: string;
  readonly der: string;
  readonly fingerprint: string;
} {
  return {
    raw: bytesToBase64(rawPublicKey),
    der: encodeCantonPublicKey(rawPublicKey),
    fingerprint: fingerprintEd25519PublicKey(rawPublicKey),
  };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

function protocolFailure(error: unknown): string {
  return isCantonProtocolError(error)
    ? `${error.code}${error.field !== undefined ? `:${error.field}` : ""}`
    : "not-a-canton-protocol-error";
}

/** What the generated topology says, and the multi-hash to sign when it is the participant's. */
export interface TopologyReading {
  readonly observed: Observed;
  /** Our recomputed multi-hash, lowercase hex, when it equals the participant's: what the key signs. Else null. */
  readonly multiHashHex: string | null;
  readonly topologyTransactions: readonly string[];
  readonly partyId: string | null;
}

/**
 * Reads a generate-topology answer for a key given in `variant`'s format, as observations: whether the participant
 * answered for the expected party; how many transactions; the key's format and bytes as the transaction stores them
 * (decoded by canton-protocol's `decodePartyToParticipantTransaction`, which reads the encoding without judging it);
 * whether canton-protocol's `computeTopologyMultiHash` equals the participant's multi-hash; and what
 * `verifyPartyOnboardingTopology`, given the raw key as the expectation, answers (`ok`, or its code and field). Never
 * throws; prints no value but ids, numbers and canton-protocol's codes.
 */
export function readGeneratedTopology(
  answer: unknown,
  expected: {
    readonly variant: KeyVariant;
    readonly partyHint: string;
    readonly rawPublicKey: Uint8Array;
    readonly participantUid: string;
  },
): TopologyReading {
  const observed: Observed = {};
  const key = publicKeyForms(expected.rawPublicKey);
  const expectedPartyId = `${expected.partyHint}::${key.fingerprint}`;
  const record =
    answer !== null && typeof answer === "object"
      ? (answer as Record<string, unknown>)
      : {};
  const partyId =
    typeof record["partyId"] === "string" ? record["partyId"] : null;
  const transactions = Array.isArray(record["topologyTransactions"])
    ? record["topologyTransactions"].filter(
        (transaction): transaction is string => typeof transaction === "string",
      )
    : [];
  const participantMultiHash =
    typeof record["multiHash"] === "string" ? record["multiHash"] : null;
  observed["partyIdAsExpected"] = partyId === expectedPartyId;
  observed["transactionCount"] = transactions.length;
  const none = { observed, multiHashHex: null, topologyTransactions: [] };
  if (transactions.length === 0 || participantMultiHash === null) {
    observed["topologyReadable"] = false;
    return { ...none, partyId };
  }

  // What the participant put in the transaction for the key: its format number and which bytes.
  try {
    const decoded = decodePartyToParticipantTransaction(transactions[0] ?? "");
    observed["protoVersion"] = decoded.protoVersion;
    const keys = decoded.partySigningKeys?.keys ?? [];
    observed["storedKeyCount"] = keys.length;
    const stored = keys[0];
    if (stored !== undefined) {
      observed["storedKeyFormat"] = stored.format;
      observed["storedKeyFormatName"] =
        TOPOLOGY_KEY_FORMAT_NAMES[stored.format] ?? "UNKNOWN";
      observed["storedKeyBytes"] = bytesEqual(
        stored.publicKey,
        expected.rawPublicKey,
      )
        ? "raw"
        : bytesEqual(stored.publicKey, base64ToBytes(key.der))
          ? "der-spki"
          : "other";
    }
  } catch (error) {
    observed["decode"] = protocolFailure(error);
  }

  // canton-protocol's multi-hash against the participant's.
  let ours: string | null = null;
  let theirs: string | null = null;
  try {
    ours = computeTopologyMultiHash(transactions);
    theirs = normalizeCantonHash(participantMultiHash);
    observed["multiHashMatches"] = ours === theirs;
  } catch (error) {
    observed["multiHash"] = protocolFailure(error);
  }

  // Would canton-protocol accept this topology for the raw key, as the SDK's onboarding check runs it?
  try {
    verifyPartyOnboardingTopology({
      transactions,
      ...(theirs !== null ? { multiHash: theirs } : {}),
      expected: {
        partyId: expectedPartyId,
        publicKey: expected.rawPublicKey,
        threshold: 1,
        participants: [
          {
            participantUid: expected.participantUid,
            permission: "CONFIRMATION",
          },
        ],
        keyUsages: ["NAMESPACE", "PROTOCOL", "PROOF_OF_OWNERSHIP"],
      },
    });
    observed["protocolVerify"] = "ok";
  } catch (error) {
    observed["protocolVerify"] = protocolFailure(error);
  }

  return {
    observed,
    multiHashHex: ours !== null && ours === theirs ? ours : null,
    topologyTransactions: transactions,
    partyId,
  };
}

/** The participant's party read back (`GET /v2/parties/{party}`): whether it lists the party, and as local. */
export function readPartyDetails(
  answer: unknown,
  partyId: string,
): { readonly listed: boolean; readonly isLocal: boolean | null } {
  const details =
    answer !== null &&
    typeof answer === "object" &&
    Array.isArray((answer as Record<string, unknown>)["partyDetails"])
      ? ((answer as Record<string, unknown>)["partyDetails"] as unknown[])
      : [];
  const entry = details.find(
    (detail): detail is Record<string, unknown> =>
      detail !== null &&
      typeof detail === "object" &&
      (detail as Record<string, unknown>)["party"] === partyId,
  );
  if (entry === undefined) return { listed: false, isLocal: null };
  return {
    listed: true,
    isLocal: typeof entry["isLocal"] === "boolean" ? entry["isLocal"] : null,
  };
}

/** The synchronizer: the one the participant is connected to (`/v2/state/connected-synchronizers`), or null. */
export function soleSynchronizer(answer: unknown): string | null {
  const list =
    answer !== null &&
    typeof answer === "object" &&
    Array.isArray((answer as Record<string, unknown>)["connectedSynchronizers"])
      ? ((answer as Record<string, unknown>)[
          "connectedSynchronizers"
        ] as unknown[])
      : [];
  const ids = new Set<string>();
  for (const entry of list) {
    const id =
      entry !== null && typeof entry === "object"
        ? (entry as Record<string, unknown>)["synchronizerId"]
        : undefined;
    if (typeof id === "string" && id !== "") ids.add(id);
  }
  return ids.size === 1 ? ([...ids][0] ?? null) : null;
}

function base64ToBytes(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

function bytesToBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}
