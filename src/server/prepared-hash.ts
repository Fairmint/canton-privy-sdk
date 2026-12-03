/**
 * The backend's own check of a prepared transaction: this package's policy over canton-protocol's
 * `verifyPreparedTransaction`. The hash and subject check lives in `src/internal/prepared-transaction.ts` (the browser's
 * organization-ticket check runs it too, and it loads `@fairmint/canton-protocol/transaction`, which the root never
 * does); the time policy below is the backend's alone.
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
 *   clock-skew allowance), and, under hashing scheme V3 or V4, carrying a `maxRecordTime` no later than the operation's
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
 * Binds the transaction's times to the prepare call. Pure (no clock read), and checked in this order:
 *
 * 1. `preparationTime` lies in `[preparedAtMs - clockSkewMs, checkedAtMs + clockSkewMs]` (an absent or zero one is
 *    refused): the transaction was prepared for this call, not earlier or for later.
 * 2. Under hashing scheme V3 or V4, `maxRecordTime` is present: the backend always asks for one under them, and without
 *    it the signed transaction would carry no ledger-enforced bound.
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
