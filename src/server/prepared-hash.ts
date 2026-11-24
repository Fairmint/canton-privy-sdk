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
 * transaction's metadata, so that the caller can refuse a transaction prepared for another party, command or
 * synchronizer ({@link PreparedTransactionMetadata}). The transaction's nodes (its ledger effects) are not compared
 * with the command: the participant is trusted for them.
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
