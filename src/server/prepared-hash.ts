/**
 * The backend's time policy for a prepared transaction, and what its checks prove. The hash and subject check lives in
 * `src/internal/prepared-transaction.ts`, which the browser's organization-ticket check runs too.
 *
 * The participant returns a prepared transaction with its hash, and the party signs the hash. The backend never trusts
 * that hash: canton-protocol recomputes it from the transaction bytes under the scheme the backend asked for, and the
 * operation the backend issues names the recomputed hash.
 *
 * A matching hash only proves the hash is that of the bytes returned. The backend also binds the transaction's metadata
 * ({@link PreparedTransactionMetadata}) to the request: {@link checkPreparedTransaction} its party, command ID and
 * synchronizer, {@link checkPreparedTransactionTimes} its times.
 *
 * Not compared from the bytes, by design:
 *
 * - `readAs` is not in the prepared transaction (the backend always sends `readAs: []`); it only widens what
 *   interpretation may read.
 * - Disclosed contracts: the hash covers them as `inputContracts`, and a contract ID authenticates its contents, so a
 *   participant cannot alter one undetected. Their `eventBlob` is not hashed.
 * - The transaction's nodes (its ledger effects), `mediatorGroup` and `transactionUuid`: the participant is trusted for
 *   them.
 */
import type { PreparedTransactionMetadata } from "@fairmint/canton-protocol/transaction";

import { signsMaxRecordTime } from "../internal/hashing-schemes.js";
import type { CantonHashingScheme } from "./backend/ports.js";

export {
  checkPreparedTransaction,
  type PreparedTransactionCheck,
  type PreparedTransactionSubject,
  type PreparedTransactionSubjectField,
} from "../internal/prepared-transaction.js";

/** The prepare call's times, as the backend saw them (milliseconds since the epoch). */
export interface PreparedTransactionTimes {
  /** The scheme the transaction was hashed under (and the backend asked for). */
  readonly scheme: CantonHashingScheme;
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
 * Binds the transaction's times to the prepare call. Reads no clock. Checked in this order:
 *
 * 1. `preparationTime` lies in `[preparedAtMs - clockSkewMs, checkedAtMs + clockSkewMs]` (an absent or zero one is
 *    refused): the transaction was prepared for this call.
 * 2. Under hashing scheme V3 or V4, `maxRecordTime` is present: without it the signed transaction would carry no
 *    ledger-enforced bound.
 * 3. A `maxRecordTime` is no later than requested.
 * 4. The expiry, the requested one clamped to `maxRecordTime`, leaves at least a second to sign from `checkedAtMs` (the
 *    participant's answer, not the request: a slow participant spends the operation's time).
 * 5. A `maxRecordTime` is after `preparationTime`.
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
    if (signsMaxRecordTime(times.scheme)) {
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
  // The participant's preparationTime may be ahead of the backend's clock within the skew allowance, so a bound that
  // leaves time to sign can still be at or before the preparation.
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
