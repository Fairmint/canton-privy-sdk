/**
 * The backend's own hash of a prepared transaction (server-only: it loads the hashing library, which the root and
 * browser entries never do).
 *
 * The participant returns a prepared transaction with its hash, and the party signs the hash. The backend never trusts
 * that hash: it recomputes it from the transaction bytes under the named hashing scheme with
 * `@canton-network/core-tx-hashing` (the hashing `@canton-network/wallet-sdk` ships), and the operation it issues names
 * its own hash. A participant whose hash does not match its transaction is refused before anything is signed.
 *
 * A matching hash only proves the hash is the participant's hash of the bytes it returned. The backend also reads the
 * transaction's metadata ({@link PreparedTransactionMetadata}) and binds it to the request before anything is signed:
 *
 * - {@link preparedSubjectMismatch}: acting as the party only, under the requested command ID, on the requested
 *   synchronizer.
 * - {@link checkPreparedTransactionTimes}: prepared during the prepare call (within the clock-skew allowance), and,
 *   under hashing scheme V3, carrying a `maxRecordTime` no later than the operation's expiry. The operation's expiry is
 *   clamped to that `maxRecordTime`.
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
import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";

import { base64ToBytes } from "../index.js";
import { bytesToHex } from "../internal/provider.js";
import { CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH } from "../internal/schemas.js";
import type { CantonPrivyCip103HashingScheme } from "../server.js";

/** What the prepared transaction's own metadata says, read from the bytes whose hash the party signs. */
export interface PreparedTransactionMetadata {
  readonly actAs: readonly string[];
  readonly commandId: string;
  /** The participant names the physical synchronizer (`<logical id>::<protocol version>-<serial>`). */
  readonly synchronizerId: string;
  /** When the participant prepared the transaction, in microseconds since the epoch (0 when absent). */
  readonly preparationTimeMicros: bigint;
  /** Microseconds since the epoch, when the participant set one (only hashing scheme V3 covers it). */
  readonly maxRecordTimeMicros?: bigint;
}

export type PreparedHashCheck =
  | {
      readonly ok: true;
      readonly hashHex: string;
      readonly metadata: PreparedTransactionMetadata;
    }
  | {
      readonly ok: false;
      readonly reason: "too-large" | "mismatch" | "unverifiable";
      readonly cause: Error;
    };

/**
 * Recomputes the hash of `preparedTransaction` (the JSON API's base64) under `scheme` and compares it with
 * `expectedHashHex`. Never throws: a transaction the library refuses (undecodable, an unsupported node or Daml-LF
 * version for the scheme, over its traversal limits) is `unverifiable`, with the library's `TxHashingError` as the
 * cause. A transaction longer than the binding-token cap is `too-large` without decoding, since decoding is not bounded
 * by the library's limits (and such a transaction could not fit in the operation's binding token anyway).
 */
export async function checkPreparedTransactionHash(
  preparedTransaction: string,
  scheme: CantonPrivyCip103HashingScheme,
  expectedHashHex: string,
): Promise<PreparedHashCheck> {
  if (preparedTransaction.length > CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH) {
    return {
      ok: false,
      reason: "too-large",
      cause: new Error(
        `The prepared transaction is longer than ${String(CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH)} characters.`,
      ),
    };
  }
  let recomputed: Uint8Array;
  try {
    recomputed = await computePreparedTransactionHash(
      preparedTransaction,
      scheme,
    );
  } catch (error) {
    return {
      ok: false,
      reason: "unverifiable",
      // A `TxHashingError` (with its `code`) for every refusal the library documents.
      cause:
        error instanceof Error
          ? error
          : new Error("The prepared transaction could not be hashed."),
    };
  }
  const hashHex = bytesToHex(recomputed);
  const expected = expectedHashHex.trim().toLowerCase();
  if (expected !== hashHex) {
    // Hashes are not secret; the cause reaches only the app's `onError`.
    return {
      ok: false,
      reason: "mismatch",
      cause: new Error(
        `The participant's hash ${expected} does not match the recomputed ${hashHex} (${scheme}).`,
      ),
    };
  }
  // The library decoded the same bytes to hash them (refusing unknown fields), so this decode cannot fail.
  let metadata: PreparedTransactionMetadata;
  try {
    const decoded = PreparedTransaction.fromBinary(
      base64ToBytes(preparedTransaction),
    ).metadata;
    metadata = {
      actAs: [...(decoded?.submitterInfo?.actAs ?? [])],
      commandId: decoded?.submitterInfo?.commandId ?? "",
      synchronizerId: decoded?.synchronizerId ?? "",
      preparationTimeMicros: decoded?.preparationTime ?? 0n,
      ...(decoded?.maxRecordTime !== undefined
        ? { maxRecordTimeMicros: decoded.maxRecordTime }
        : {}),
    };
  } catch (error) {
    return {
      ok: false,
      reason: "unverifiable",
      cause:
        error instanceof Error
          ? error
          : new Error("The prepared transaction could not be decoded."),
    };
  }
  return { ok: true, hashHex, metadata };
}

/**
 * Whether the metadata's synchronizer is `requested`: the same id, or its physical form (`requested` followed by
 * `::<protocol version>-<serial>`, as a participant names it in the prepared transaction).
 */
export function isSameSynchronizer(
  requested: string,
  prepared: string,
): boolean {
  if (prepared === requested) return true;
  if (!prepared.startsWith(`${requested}::`)) return false;
  return /^\d+-\d+$/.test(prepared.slice(requested.length + 2));
}

/** What the backend asked the participant to prepare. */
export interface PreparedTransactionSubject {
  readonly partyId: string;
  readonly commandId: string;
  readonly synchronizerId: string;
}

/**
 * The first field of the transaction's metadata that is not the request's, or undefined when all match: `actAs` must
 * be exactly `[partyId]`, `commandId` the requested one, and the synchronizer the requested one
 * ({@link isSameSynchronizer}). Checked in that order.
 */
export function preparedSubjectMismatch(
  metadata: PreparedTransactionMetadata,
  expected: PreparedTransactionSubject,
): "actAs" | "commandId" | "synchronizerId" | undefined {
  if (metadata.actAs.length !== 1 || metadata.actAs[0] !== expected.partyId) {
    return "actAs";
  }
  if (metadata.commandId !== expected.commandId) return "commandId";
  if (!isSameSynchronizer(expected.synchronizerId, metadata.synchronizerId)) {
    return "synchronizerId";
  }
  return undefined;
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
