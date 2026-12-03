/**
 * The prepared-transaction check the backend runs at prepare and the browser's organization-ticket check runs before a
 * member approves: this package's policy over `@fairmint/canton-protocol/transaction`'s `verifyPreparedTransaction`.
 * Not a package entry point. It loads canton-protocol's `/transaction` entry (and its hashing library), so only the
 * server and browser entries reach it, never the root (`scripts/check-entry-boundaries.mjs`).
 *
 * See `src/server/prepared-hash.ts` for what a matching hash proves and what the backend checks besides.
 */
import {
  decodePreparedTransaction,
  isCantonProtocolError,
  verifyPreparedTransaction,
  type HashingScheme,
  type PreparedExternalCall,
  type PreparedTransactionMetadata,
} from "@fairmint/canton-protocol/transaction";

import type { CantonPrivyExternalCall } from "../core/wire.js";
import { externalCallsSchema, MAX_BINDING_TOKEN_LENGTH } from "./schemas.js";

/** The participant's hash as the backend takes it: 32 bytes as hex, either case (surrounding whitespace trimmed). */
const PREPARED_HASH_HEX = /^[0-9a-fA-F]{64}$/u;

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
  scheme: HashingScheme,
  participantHashHex: string,
  expected: PreparedTransactionSubject,
): Promise<PreparedTransactionCheck> {
  if (
    typeof preparedTransaction === "string" &&
    preparedTransaction.length > MAX_BINDING_TOKEN_LENGTH
  ) {
    return {
      ok: false,
      reason: "too-large",
      cause: new Error(
        `The prepared transaction is longer than ${String(MAX_BINDING_TOKEN_LENGTH)} characters.`,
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
      // A malformed hash is left out, so the transaction is still read and bound to the request before the hash is
      // refused below.
      ...(wellFormedHash ? { hash: trimmedHash } : {}),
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
    // A malformed hash (left out above); a well-formed one canton-protocol already compared.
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

/**
 * canton-protocol's external calls as the SDK carries and shows them (frozen copies), or null when they cannot all be
 * shown in full: more than `MAX_EXTERNAL_CALLS`, or an ID or byte string longer than its bound. None is an empty list.
 */
export function externalCallsToShow(
  calls: readonly PreparedExternalCall[],
): readonly CantonPrivyExternalCall[] | null {
  if (calls.length === 0) return Object.freeze([]);
  const parsed = externalCallsSchema.safeParse(calls);
  if (!parsed.success) return null;
  return Object.freeze(
    parsed.data.map(({ extensionId, functionId, config, input, output }) =>
      Object.freeze({ extensionId, functionId, config, input, output }),
    ),
  );
}

export type PreparedExternalCallsRead =
  | {
      readonly ok: true;
      readonly externalCalls: readonly CantonPrivyExternalCall[];
    }
  | {
      readonly ok: false;
      /** `unreadable`: canton-protocol cannot decode the transaction; `too-large`: a call cannot be shown in full. */
      readonly reason: "unreadable" | "too-large";
      readonly cause: Error;
    };

/**
 * Every external call a prepared transaction makes (any exercise node, in node order), for the approval. Call it only
 * on a transaction whose hash was recomputed and matched (`checkPreparedTransaction`), so what it reads is what the
 * party signs. Never throws.
 */
export function readPreparedExternalCalls(
  preparedTransaction: string,
): PreparedExternalCallsRead {
  let calls: readonly PreparedExternalCall[];
  try {
    calls = decodePreparedTransaction(preparedTransaction).externalCalls;
  } catch (error) {
    return {
      ok: false,
      reason: "unreadable",
      cause: isCantonProtocolError(error)
        ? error
        : new Error("The prepared transaction could not be decoded."),
    };
  }
  const externalCalls = externalCallsToShow(calls);
  return externalCalls === null
    ? {
        ok: false,
        reason: "too-large",
        cause: new Error(
          "The prepared transaction's external calls are too large to show in full.",
        ),
      }
    : { ok: true, externalCalls };
}
