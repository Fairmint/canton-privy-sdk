/**
 * The backend's own check of a prepared transaction (server-only: it loads `@fairmint/canton-protocol/transaction` and
 * its hashing library, which the root and browser entries never do): this package's policy over canton-protocol's
 * `verifyPreparedTransaction`.
 *
 * The participant returns a prepared transaction with its hash, and the party signs the hash. The backend never trusts
 * that hash: canton-protocol recomputes it from the transaction bytes under the scheme the backend asked for (with
 * `@canton-network/core-tx-hashing`, the hashing `@canton-network/wallet-sdk` ships), and the operation the backend
 * issues names that recomputed hash. A participant whose hash does not match its transaction is refused before anything
 * is signed.
 *
 * A matching hash only proves the hash is the participant's hash of the bytes it returned. The backend also binds the
 * transaction's metadata ({@link PreparedTransactionMetadata}) to the request before anything is signed:
 *
 * - {@link checkPreparedTransaction}: acting as the party only, under the requested command ID, on the requested
 *   synchronizer (or its physical form), all checked by canton-protocol against this package's expectation.
 * - {@link checkPreparedTransactionTimes}: this package's policy: prepared during the prepare call (within the
 *   clock-skew allowance), and, under hashing scheme V3, carrying a `maxRecordTime` no later than the operation's
 *   expiry. The operation's expiry is clamped to that `maxRecordTime`.
 *
 * The policy also caps a transaction at the binding-token length before anything decodes it, takes the participant's
 * hash only as 64 hex characters, and (in `server.ts`) refuses an answer under another scheme than the one requested.
 *
 * Two parts of the request are not compared from the bytes, by design. `readAs` is not in the prepared transaction at
 * all (only the prepare request carries it, and the backend always sends `readAs: []`); it only widens what
 * interpretation may read and is never part of what is confirmed or signed. Disclosed contracts appear as the
 * transaction's `inputContracts`, which both hashing schemes cover (each contract's `createdAt` and the hash of its
 * create node), and a contract ID authenticates its contents on the synchronizer, so a participant cannot alter one
 * undetected; their `eventBlob` is not hashed and its re-serialization is not guaranteed byte for byte, so it is not
 * compared. The transaction's nodes (its ledger effects), `mediatorGroup` and `transactionUuid` are not compared with
 * the command: the participant is trusted for them.
 */
import {
  isCantonProtocolError,
  verifyPreparedTransaction,
  type PreparedTransactionMetadata,
} from "@fairmint/canton-protocol/transaction";

import { CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH } from "../internal/schemas.js";
import type { CantonPrivyCip103HashingScheme } from "../server.js";

/** The participant's hash as the backend takes it: 32 bytes as hex, either case (surrounding whitespace trimmed). */
const PREPARED_HASH_HEX = /^[0-9a-fA-F]{64}$/u;
/**
 * Stands in for a hash that is not {@link PREPARED_HASH_HEX}, so the transaction is still read before the hash is
 * refused. It is never the hash of a transaction, and a malformed hash is refused whatever it is.
 */
const PLACEHOLDER_HASH_HEX = "00".repeat(32);

/** What the backend asked the participant to prepare. */
export interface PreparedTransactionSubject {
  /** The transaction must act as this party alone. */
  readonly partyId: string;
  readonly commandId: string;
  /** The requested synchronizer: the transaction's must be it, or its physical form (`<id>::<pv>-<serial>`). */
  readonly synchronizerId: string;
}

export type PreparedTransactionSubjectField =
  "actAs" | "commandId" | "synchronizerId";

export type PreparedTransactionCheck =
  | {
      readonly ok: true;
      /** The recomputed hash, lowercase hex: what the party signs. */
      readonly hashHex: string;
      readonly metadata: PreparedTransactionMetadata;
    }
  | {
      readonly ok: false;
      readonly reason: "too-large" | "mismatch" | "unverifiable";
      /**
       * This package's own `Error`, canton-protocol's `CantonProtocolError` naming the refused `field`, or, for a
       * transaction the hashing library refuses, that library's `TxHashingError` (with its `code`); never a value.
       */
      readonly cause: Error;
    }
  | {
      readonly ok: false;
      /** The hash matched, but the transaction is not the request's: the first field that differs. */
      readonly reason: "subject";
      readonly field: PreparedTransactionSubjectField;
      readonly cause: Error;
    };

/**
 * canton-protocol's refusal as this check's result. Fails closed: anything it does not recognise is `unverifiable`, and
 * an error that is not canton-protocol's is replaced (its message could hold a value).
 */
function refusalOf(error: unknown): PreparedTransactionCheck {
  if (!isCantonProtocolError(error)) {
    return {
      ok: false,
      reason: "unverifiable",
      cause: new Error("The prepared transaction could not be verified."),
    };
  }
  switch (error.code) {
    case "HASH_MISMATCH":
      return { ok: false, reason: "mismatch", cause: error };
    case "UNEXPECTED": {
      const field = subjectField(error.field);
      return field === undefined
        ? { ok: false, reason: "unverifiable", cause: error }
        : { ok: false, reason: "subject", field, cause: error };
    }
    case "INVALID_INPUT": {
      if (error.field === "hash") {
        return { ok: false, reason: "mismatch", cause: error };
      }
      // The expectation is the request (or, at execute, the operation's token): one that is not a party ID, an empty
      // command or synchronizer ID, is a subject that cannot match.
      const field = error.field?.startsWith("expected.")
        ? subjectField(error.field.slice("expected.".length))
        : undefined;
      return field === undefined
        ? { ok: false, reason: "unverifiable", cause: error }
        : { ok: false, reason: "subject", field, cause: error };
    }
    case "UNDECODABLE":
      // The hashing library's `TxHashingError` (with its `code`) for every refusal it documents.
      return {
        ok: false,
        reason: "unverifiable",
        cause: error.cause instanceof Error ? error.cause : error,
      };
    default:
      // UNSUPPORTED and any other code.
      return { ok: false, reason: "unverifiable", cause: error };
  }
}

/** The subject field a canton-protocol `field` names (`actAs`, `actAs[0]`, `commandId`, `synchronizerId`), if any. */
function subjectField(
  field: string | undefined,
): PreparedTransactionSubjectField | undefined {
  if (field === "actAs" || field?.startsWith("actAs[") === true) {
    return "actAs";
  }
  if (field === "commandId" || field === "synchronizerId") return field;
  return undefined;
}

/**
 * Checks the participant's prepared transaction (the JSON API's base64) against the request: recomputes its hash under
 * `scheme` (the scheme the backend asked for, never the one the answer names) and compares it with
 * `participantHashHex`, then binds its metadata to `expected`. Never rejects. In order:
 *
 * 1. Longer than the binding-token cap: `too-large`, without decoding (decoding is not bounded by the hashing library's
 *    limits, and such a transaction could not fit in the operation's binding token anyway).
 * 2. canton-protocol's `verifyPreparedTransaction`, expecting `actAs` exactly `[expected.partyId]`, the command ID and
 *    the synchronizer (or its physical form): a request that cannot match (not a party ID, an empty command or
 *    synchronizer ID) is `subject`; a transaction the hashing library refuses (undecodable, an unsupported node or
 *    Daml-LF version for the scheme, over its traversal limits), or a platform that cannot hash, is `unverifiable`; a
 *    hash that is not the transaction's, or not 64 hex characters, is `mismatch`; metadata naming another party (or
 *    more), command or synchronizer is `subject` with that field, checked in that order.
 *
 * Anything else that goes wrong is `unverifiable`.
 */
export async function checkPreparedTransaction(
  preparedTransaction: string,
  scheme: CantonPrivyCip103HashingScheme,
  participantHashHex: string,
  expected: PreparedTransactionSubject,
): Promise<PreparedTransactionCheck> {
  if (
    typeof preparedTransaction === "string" &&
    preparedTransaction.length > CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH
  ) {
    return {
      ok: false,
      reason: "too-large",
      cause: new Error(
        `The prepared transaction is longer than ${String(CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH)} characters.`,
      ),
    };
  }
  const trimmedHash =
    typeof participantHashHex === "string" ? participantHashHex.trim() : "";
  const wellFormedHash = PREPARED_HASH_HEX.test(trimmedHash);
  let verified: Awaited<ReturnType<typeof verifyPreparedTransaction>>;
  try {
    verified = await verifyPreparedTransaction({
      preparedTransaction,
      hashingScheme: scheme,
      hash: wellFormedHash ? trimmedHash : PLACEHOLDER_HASH_HEX,
      expected: {
        actAs: [expected.partyId],
        commandId: expected.commandId,
        synchronizerId: expected.synchronizerId,
      },
    });
  } catch (error) {
    return refusalOf(error);
  }
  if (!wellFormedHash || verified.hash !== trimmedHash.toLowerCase()) {
    // Unreachable for a placeholder in practice (canton-protocol compared the bytes); kept so it never passes.
    return {
      ok: false,
      reason: "mismatch",
      cause: new Error(
        "The participant's hash is not the hash of its prepared transaction.",
      ),
    };
  }
  return { ok: true, hashHex: verified.hash, metadata: verified.metadata };
}

/** The prepare call's times, as the backend saw them (milliseconds since the epoch). */
export interface PreparedTransactionTimes {
  /** The scheme the transaction was hashed under (and the backend asked for). */
  readonly scheme: CantonPrivyCip103HashingScheme;
  /** The expiry the backend asked for: the prepare request's `maxRecordTime`. */
  readonly requestedNotAfterMs: number;
  /** The backend's clock just before it asked the participant to prepare. */
  readonly preparedAtMs: number;
  /** The backend's clock once the participant answered. */
  readonly checkedAtMs: number;
  /** The allowance for clock skew between the backend and the participant. */
  readonly clockSkewMs: number;
}

export type PreparedTimesCheck =
  | {
      readonly ok: true;
      /** The operation's expiry: the requested one, clamped to the transaction's `maxRecordTime`. */
      readonly notAfterMs: number;
    }
  | {
      readonly ok: false;
      readonly field: "preparationTime" | "maxRecordTime";
      readonly reason:
        | "out-of-window"
        | "missing"
        | "later"
        | "not-after-preparation"
        | "no-time";
    };

/**
 * Binds the transaction's times to the prepare call. Pure (no clock read), and checked in this order:
 *
 * 1. `preparationTime` lies in `[preparedAtMs - clockSkewMs, checkedAtMs + clockSkewMs]` (an absent or zero one is
 *    refused): the transaction was prepared for this call, not earlier or for later.
 * 2. Under hashing scheme V3, `maxRecordTime` is present: the backend always asks for one under V3, and without it the
 *    signed transaction would carry no ledger-enforced bound.
 * 3. A `maxRecordTime` is no later than requested.
 * 4. The expiry, the requested one clamped to `maxRecordTime`, leaves at least a second to sign from `checkedAtMs` (the
 *    participant's answer, not the request: a slow participant spends the operation's time).
 * 5. A `maxRecordTime` is after `preparationTime`.
 *
 * Millisecond inputs are floored to whole milliseconds first, so an injected clock with a fractional reading still
 * compares (in microseconds, as the proto carries them).
 */
export function checkPreparedTransactionTimes(
  metadata: PreparedTransactionMetadata,
  times: PreparedTransactionTimes,
): PreparedTimesCheck {
  const preparation = metadata.preparationTimeMicros;
  const earliest = microsOf(times.preparedAtMs - times.clockSkewMs);
  const latest = microsOf(times.checkedAtMs + times.clockSkewMs);
  if (preparation <= 0n || preparation < earliest || preparation > latest) {
    return { ok: false, field: "preparationTime", reason: "out-of-window" };
  }
  const maxRecordTime = metadata.maxRecordTimeMicros;
  if (maxRecordTime === undefined) {
    if (times.scheme === "HASHING_SCHEME_VERSION_V3") {
      return { ok: false, field: "maxRecordTime", reason: "missing" };
    }
    return { ok: true, notAfterMs: Math.floor(times.requestedNotAfterMs) };
  }
  if (maxRecordTime > microsOf(times.requestedNotAfterMs)) {
    return { ok: false, field: "maxRecordTime", reason: "later" };
  }
  const notAfterMs = Math.min(
    Math.floor(times.requestedNotAfterMs),
    Number(maxRecordTime / 1_000n),
  );
  if (notAfterMs < Math.floor(times.checkedAtMs) + 1_000) {
    return { ok: false, field: "maxRecordTime", reason: "no-time" };
  }
  // Within the skew allowance the participant's preparationTime may be ahead of the backend's clock: a bound that
  // leaves the backend time to sign can still be at or before the transaction's own preparation.
  if (maxRecordTime <= preparation) {
    return {
      ok: false,
      field: "maxRecordTime",
      reason: "not-after-preparation",
    };
  }
  return { ok: true, notAfterMs };
}

/** Whole microseconds of a millisecond reading, floored (a fractional or unsafe reading never throws a RangeError). */
export function microsOf(ms: number): bigint {
  if (!Number.isFinite(ms)) {
    throw new RangeError("The clock reading is not a finite number.");
  }
  return BigInt(Math.floor(ms)) * 1_000n;
}
