/**
 * The backend's check of an external party's onboarding topology, which the browser's organization-ticket check runs too:
 * this package's onboarding policy, checked with `@fairmint/canton-protocol/topology`.
 *
 * To onboard a party the participant generates its topology transactions and their multi-hash, and the party's key
 * signs the multi-hash. The backend never signs the participant's word for either. canton-protocol reads the
 * transaction strictly (a canonical encoding of a version 30 or 31 `PartyToParticipant`, strings in printable ASCII),
 * compares it with an expectation and recomputes Canton's multi-hash of those exact bytes. The expectation is this
 * package's policy: exactly one transaction that adds the party being onboarded (`hint::fingerprint` of the caller's
 * key), hosted by exactly the participants the app expects, with their permissions and threshold (this participant alone
 * with `CONFIRMATION`, threshold 1, unless the app set `partyHosting`), whose only signing key is the caller's with
 * Canton's three usages (`NAMESPACE`, `PROTOCOL`, `PROOF_OF_OWNERSHIP`). Nothing else (a second mapping, another key
 * or host, a namespace delegation) is accepted, so the signature cannot authorize more than the request asked
 * for. The policy also caps a transaction at 4096 base64 characters before anything reads it, and takes the
 * participant's multi-hash only as lowercase hex, as the backend issues it.
 */
import {
  isCantonProtocolError,
  verifyPartyOnboardingTopology,
} from "@fairmint/canton-protocol/topology";

import { base64ToBytes } from "../core/encoding.js";
import type { CantonPrivyTopologyHosting } from "../core/wire.js";
import { readSignedHosting } from "./party-hosting.js";

/** A generated onboarding topology is a few hundred bytes: anything longer is refused before decoding. */
export const MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH = 4096;

/** The participant's multi-hash as the backend issues and signs it: `1220` and a SHA-256 digest, lowercase hex. */
const MULTI_HASH_HEX = /^1220[0-9a-f]{64}$/u;

/** What the onboarding request asked for: the topology must be exactly this. */
export interface ExpectedPartyTopology {
  /** `hint::fingerprint` of the caller's key. */
  readonly partyId: string;
  /** The caller's Ed25519 key, raw or DER, base64. */
  readonly publicKeyDer: string;
  /** Every participant that may host the party, with its permission, and the threshold: nothing more or less. */
  readonly hosting: CantonPrivyTopologyHosting;
}

export type PartyTopologyRefusal =
  "too-large" | "undecodable" | "unexpected" | "mismatch";

export type PartyTopologyCheck =
  | {
      readonly ok: true;
      /** The backend's own multi-hash, lowercase hex: what the party signs. */
      readonly multiHashHex: string;
      /** The hosting read from those bytes, in their order: the expected one. */
      readonly hosting: CantonPrivyTopologyHosting;
    }
  | {
      readonly ok: false;
      readonly reason: PartyTopologyRefusal;
      /** This package's own `Error`, or canton-protocol's `CantonProtocolError` naming the refused `field`; no value. */
      readonly cause: Error;
    };

function refuse(
  reason: PartyTopologyRefusal,
  cause: Error,
): PartyTopologyCheck {
  return { ok: false, reason, cause };
}

/**
 * canton-protocol's refusal as this check's reason. Fails closed: anything it does not recognise is `undecodable`, and
 * an error that is not canton-protocol's is replaced (its message could hold a value).
 */
function refusalOf(error: unknown): PartyTopologyCheck {
  if (!isCantonProtocolError(error)) {
    return refuse(
      "undecodable",
      new Error("The party topology transaction could not be read."),
    );
  }
  switch (error.code) {
    case "UNEXPECTED":
      return refuse("unexpected", error);
    case "HASH_MISMATCH":
      return refuse("mismatch", error);
    case "INVALID_INPUT":
      // The multi-hash is the participant's answer; the expectation (`expected.*`) is the request, which must be
      // consistent: a participant UID, a key and a party whose namespace is the key's fingerprint.
      return refuse(
        error.field === "multiHash" ? "mismatch" : "unexpected",
        error,
      );
    default:
      // UNDECODABLE, UNSUPPORTED and any other code.
      return refuse("undecodable", error);
  }
}

/**
 * Checks the participant's generated topology against the onboarding request, then recomputes its multi-hash and
 * compares it with `participantMultiHashHex`. Never throws. In order: exactly one transaction (Canton 3.4 and later
 * generate one), a string, at most {@link MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH} characters; then canton-protocol's
 * `verifyPartyOnboardingTopology` with this package's expectation: `ADD_REPLACE` serial 1 of a `PartyToParticipant` for
 * `expected.partyId` (whose namespace is the key's fingerprint), hosted by exactly
 * `expected.hosting` (each host, in v31, `ACTIVE`) at its threshold, whose only signing key, threshold 1, is
 * `expected.publicKeyDer` as DER SPKI Ed25519 with Canton's three usages; last, the participant's multi-hash, which
 * must be that of the transaction in lowercase hex. The cause names the first field that differs and never a value.
 */
export function checkPartyTopology(
  transactionsBase64: readonly string[],
  participantMultiHashHex: string,
  expected: ExpectedPartyTopology,
): PartyTopologyCheck {
  if (!Array.isArray(transactionsBase64) || transactionsBase64.length !== 1) {
    return refuse(
      "unexpected",
      new Error("The party topology is not exactly one transaction."),
    );
  }
  const [transaction] = transactionsBase64;
  if (typeof transaction !== "string") {
    return refuse(
      "undecodable",
      new Error("The party topology transaction is not a string."),
    );
  }
  if (transaction.length > MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH) {
    return refuse(
      "too-large",
      new Error(
        `The party topology transaction is longer than ${String(MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH)} characters.`,
      ),
    );
  }
  let publicKey: Uint8Array;
  try {
    publicKey = base64ToBytes(expected.publicKeyDer);
  } catch {
    return refuse(
      "unexpected",
      new Error("The expected public key is not base64."),
    );
  }
  const wellFormedHash =
    typeof participantMultiHashHex === "string" &&
    MULTI_HASH_HEX.test(participantMultiHashHex);
  let multiHashHex: string;
  let hosting: CantonPrivyTopologyHosting;
  try {
    ({ multiHash: multiHashHex } = verifyPartyOnboardingTopology({
      transactions: [transaction],
      // A malformed multi-hash is left out, so the topology is still read and bound to the request before the hash is
      // refused below.
      ...(wellFormedHash ? { multiHash: participantMultiHashHex } : {}),
      expected: {
        partyId: expected.partyId,
        publicKey,
        threshold: expected.hosting.threshold,
        participants: expected.hosting.participants,
        keyUsages: ["NAMESPACE", "PROTOCOL", "PROOF_OF_OWNERSHIP"],
      },
    }));
    hosting = readSignedHosting(transaction);
  } catch (error) {
    return refusalOf(error);
  }
  if (!wellFormedHash || multiHashHex !== participantMultiHashHex) {
    return refuse(
      "mismatch",
      new Error(
        "The participant's multi-hash is not the hash of its topology transactions.",
      ),
    );
  }
  return { ok: true, multiHashHex, hosting };
}
