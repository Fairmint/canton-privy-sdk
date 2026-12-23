/** The backend's ledger and party ports. */

import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "../../core/cip103-types.js";
import type {
  ExternalPartyListAnswer,
  ExternalPartyLookupAnswer,
} from "@fairmint/canton-protocol/party";
import type { CantonPartyHosting } from "../../core/party.js";
import type { CantonHashingScheme } from "../../internal/hashing-schemes.js";
import type { CantonLedgerRead } from "../../internal/rules.js";

export type { CantonHashingScheme };

/**
 * The participant the app hosts its users' external parties on. `createCantonPrivyServer` builds one over its
 * `ledgerApi` transport; pass your own as `ledger` only to replace it.
 */
export interface CantonLedgerPort {
  /**
   * Prepare an interactive submission acting as `partyId` only: send `actAs: [partyId]` and `readAs: []` (the backend
   * owns both; nothing else may widen them), the backend's `commands` in order, `disclosedContracts`, `synchronizerId`,
   * `commandId` and `hashingSchemeVersion` as given. Return the participant's `preparedTransaction` unchanged, Canton's own 32-byte hash
   * of it as hex, and the scheme it was hashed under. Before anything is signed, the backend refuses with -32603
   * `submitted: false`: another scheme than requested; a hash it cannot recompute from the transaction (with
   * `@fairmint/canton-protocol/transaction`) or that differs; a transaction whose metadata acts as anyone but the
   * party, names another command ID or synchronizer, was not prepared during this call (its `preparationTime`, within
   * 5 minutes of clock skew), or, under V3 or V4, carries no `maxRecordTime` or a later one
   * than requested; under V4, external calls it cannot show in full.
   */
  prepareSubmission(
    input: {
      readonly partyId: string;
      readonly commandId: string;
      /** 1 to `MAX_COMMANDS_PER_SUBMISSION` (32) commands, in order. */
      readonly commands: readonly Cip103Command[];
      readonly disclosedContracts: readonly Cip103DisclosedContract[];
      readonly synchronizerId: string;
      readonly packageIdSelectionPreference?: readonly string[];
      /** The caller's request: once it aborts, the answer is no longer read. Never given to an execute. */
      readonly signal?: AbortSignal;
    } & (
      | {
          /** The hashing scheme to prepare under (the backend's `hashingSchemeVersion`); the answer must name the same. */
          readonly hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2";
          /** Absent: V2's hash cannot cover a `maxRecordTime` (`FIELD_NOT_COVERED_BY_SCHEME`), so none is sent. */
          readonly maxRecordTime?: never;
        }
      | {
          /** The hashing scheme to prepare under (the backend's `hashingSchemeVersion`); the answer must name the same. */
          readonly hashingSchemeVersion:
            "HASHING_SCHEME_VERSION_V3" | "HASHING_SCHEME_VERSION_V4";
          /**
           * The latest record time the participant may accept the transaction at (ISO-8601 UTC): the operation's
           * expiry. Required under V3 and V4, whose hash covers it: forward it as the prepare request's
           * `maxRecordTime`, so the synchronizer, not only the binding token, refuses the transaction after the
           * operation expires. The backend requires it in the transaction.
           */
          readonly maxRecordTime: string;
        }
    ),
  ): Promise<{
    /** The participant's prepared transaction, base64, unchanged. */
    readonly preparedTransaction: string;
    /** The participant's 32-byte hash of it, hex. */
    readonly preparedTransactionHashHex: string;
    /** The scheme it was hashed under: the one requested. */
    readonly hashingSchemeVersion: CantonHashingScheme;
  }>;
  /**
   * Execute the signed submission and wait for its completion. Use the same participant user as `prepareSubmission`,
   * and pass `deduplicationPeriodMs` as the submission's deduplication period (`{ DeduplicationDuration: { value: {
   * seconds, nanos } } }`): it covers the prepared operation's whole lifetime plus clock skew, so the participant
   * refuses a replay of the same signed operation on any instance (`DUPLICATE_COMMAND`). That is the replay guard
   * across instances, and what makes a transport's retry of an execute safe; a port that drops it falls back to the
   * participant's default.
   *
   * A transport may retry reads and prepares freely, and may retry this execute: the participant deduplicates the
   * second copy, and the built-in port then looks the first one's completion up (by `submissionId`, in
   * `/v2/commands/completions` from the ledger end it read before sending) and returns its `updateId` when it
   * succeeded. A port of your own should do the same or throw the duplicate; never resubmit.
   *
   * Throw `{ code: -32003, message }` when the ledger rejected the transaction, or a `CantonLedgerPortError` (its
   * `status`, Canton error and `outcomeUnknown`), which the backend classifies: a definite refusal is -32003, a
   * duplicate or anything else -32002 (outcome unknown).
   */
  executeSubmissionAndWait(input: {
    readonly partyId: string;
    readonly publicKeyFingerprint: string;
    readonly signatureBase64: string;
    readonly preparedTransaction: string;
    readonly hashingSchemeVersion: CantonHashingScheme;
    readonly submissionId: string;
    /** The command deduplication period to submit with: the operation's lifetime (at least `ttlMs`) plus a skew margin. */
    readonly deduplicationPeriodMs: number;
  }): Promise<{
    /** The ledger's update ID. */
    readonly updateId: string; /** The completion's ledger offset. */
    readonly completionOffset: number;
  }>;
  /**
   * Only ever receives one of the backend's reads ({@link CantonLedgerRead}): ledger end, the paged and unpaged active
   * contracts, the updates and one contract's events, each filtered to one party, with their bounded `query`. A
   * transport may retry any of them. On failure throw a `CantonLedgerPortError` with its `status` (429 becomes
   * -32005; 404, 405 and 501 become 4200, so the provider's caller falls back to the unpaged read) or `{ code }` with a
   * CIP-0103 code. The unpaged `/v2/state/active-contracts` read always names `activeAtOffset` and is bounded by the
   * participant's `http-list-max-elements-limit`; do not raise that limit for the participant user this relays to.
   *
   * `/v2/events/events-by-contract-id` reads the one offer an organization accepts or rejects. Pass Canton's error on:
   * `CONTRACT_EVENTS_NOT_FOUND` says the participant has no such create event for the party. When a port refuses the
   * read, the SDK looks for the offer in the unpaged list instead, which fails once the party has more offers than the
   * participant lists.
   * `options.signal` is the caller's request: once it aborts, the answer is no longer read.
   */
  read(
    input: CantonLedgerRead,
    options?: { readonly signal?: AbortSignal },
  ): Promise<unknown>;
  /**
   * The synchronizer IDs the participant is connected to for `partyId` (`/v2/state/connected-synchronizers`; without a
   * party, the participant's own), for a backend given no `synchronizerId`: the backend accepts exactly one unique ID,
   * and refuses none or several. `signal` is the caller's request, as for `read`. Optional; the built-in port
   * implements it.
   */
  connectedSynchronizers?(input?: {
    readonly partyId?: string;
    readonly signal?: AbortSignal;
  }): Promise<readonly string[]>;
}

/**
 * The participant's external-party onboarding. `createCantonPrivyServer` builds one over its `ledgerApi` transport;
 * pass your own as `parties` only to replace it.
 */
export interface CantonPartyPort {
  /**
   * This participant's unique identifier, `name::1220…` (the Ledger API's `GET /v2/parties/participant-id`, without a
   * `PAR::` prefix). The backend refuses a topology that does not host the party on it. It takes no signal: a port
   * that keeps the answer must bound the read itself, as the built-in one does (10 seconds).
   */
  participantId(): Promise<string>;
  /**
   * Generate the external party's topology for `publicKeyDer` (DER) and its multi-hash. The backend never signs the
   * participant's word for either: it reads the transactions, refuses anything but this party with this key alone, on
   * exactly the hosts of `hosting` (without it, this participant alone, confirming, at threshold 1), recomputes the multi-hash from their bytes and refuses a mismatch, all before anything is signed.
   * `signal` is the caller's request: once it aborts, the answer is no longer read.
   */
  generateTopology(input: {
    readonly partyHint: string;
    readonly publicKeyDer: string;
    readonly publicKeyFingerprint: string;
    readonly synchronizerId: string;
    /** The server's `partyHosting`, this participant included; absent without that option. */
    readonly hosting?: CantonPartyHosting;
    readonly signal?: AbortSignal;
  }): Promise<{
    /** The party the topology creates: `partyHint::publicKeyFingerprint`. */
    readonly partyId: string;
    /** The multi-hash of `topologyTransactions`, hex. */
    readonly multiHashHex: string;
    /** The unsigned topology transactions, base64, in order. */
    readonly topologyTransactions: readonly string[];
  }>;
  /**
   * Allocate the party with the signed multi-hash. Report a party that already existed as `already-existed`, and one
   * this participant accepted but that still waits for its other hosts as `pending`, never as `created`. Must be
   * idempotent: the backend does not claim topology submissions in the replay store (except an organization's party
   * proposal, claimed once per proposal), so the same signed topology (and `submissionId`) can arrive again, after a
   * lost response or concurrently. Repeats are not deduplicated, so a caller can send them until the binding token
   * expires: rate-limit `allocateParty` per account.
   */
  allocate(input: {
    readonly partyId: string;
    readonly partyHint: string;
    readonly synchronizerId: string;
    /** The party's key, base64 DER, so an allocation pipeline can check the party against it again. */
    readonly publicKeyDer: string;
    readonly publicKeyFingerprint: string;
    /** The topology multi-hash the signature covers: the backend's own hash of `topologyTransactions`, hex. */
    readonly multiHashHex: string;
    readonly signatureBase64: string;
    readonly topologyTransactions: readonly string[];
    readonly submissionId: string;
    /** The server's `partyHosting`, which `topologyTransactions` state; absent without that option. */
    readonly hosting?: CantonPartyHosting;
  }): Promise<{ readonly outcome: "created" | "already-existed" | "pending" }>;
  /**
   * Exact lookup of `partyId` on this participant, for onboarding's recovery and `listParties`' exact lookups of the
   * requested hints. `exists` is whether the party exists; `hostedHere: false` says it exists but this participant does
   * not host it (the backend then refuses it); omitted counts as hosted. `signal` is the caller's request: once it
   * aborts, the answer is no longer read.
   */
  findParty(input: {
    readonly partyId: string;
    readonly publicKeyDer: string;
    readonly publicKeyFingerprint: string;
    readonly signal?: AbortSignal;
  }): Promise<ExternalPartyLookupAnswer>;
  /**
   * Every party on this participant whose namespace is `publicKeyFingerprint` (the key's parties), for `listParties`.
   * Read-only and bounded: stop after a bounded number of pages or time and answer `complete: false`; each call must
   * settle within its bound even when one participant request stalls. `signal` is the caller's request: once it aborts
   * its answer is no longer read. A listing is a read any authenticated caller may make, so keep it cheap (cache the
   * participant's scan briefly). The built-in port reads `GET /v2/parties`, bounded and cached.
   */
  listParties(input: {
    readonly publicKeyDer: string;
    readonly publicKeyFingerprint: string;
    readonly signal?: AbortSignal;
  }): Promise<ExternalPartyListAnswer>;
}
