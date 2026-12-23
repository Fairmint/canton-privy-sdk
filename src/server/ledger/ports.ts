/**
 * The built-in ledger port: prepare, execute, the forwarded reads and the connected synchronizers, over a
 * {@link CantonLedgerApi}. Server only; `createCantonPrivyServer` builds it from `ledgerApi` and `userId`.
 */
import { base64ToBytes } from "../../core/encoding.js";
import { CantonPrivyError } from "../../core/errors.js";
import { isRecord } from "../../internal/cip103.js";
import { bytesToHex } from "../../provider/seam.js";
import type {
  CantonHashingScheme,
  CantonLedgerPort,
} from "../backend/ports.js";
import { classifyLedgerFailure } from "../../internal/ledger-errors.js";
import { HASHING_SCHEMES, UNSERVED_HTTP_STATUSES } from "../ledger-shared.js";
import {
  type CantonLedgerApi,
  isFailureBeforeFetch,
  LedgerNotSentError,
  toCantonLedgerPortError,
} from "./transport.js";

/** What {@link createBuiltInLedgerPort} takes. */
export interface BuiltInLedgerPortOptions {
  readonly ledgerApi: CantonLedgerApi;
  /** The participant user prepare and execute run as (already validated). */
  readonly userId: string;
  /** The identity provider connected synchronizers are asked under; "" or absent is the participant's default. */
  readonly identityProviderId?: string;
}

/** One request through the transport; anything it throws becomes a `CantonLedgerPortError`. */
export async function ledgerRequest(
  ledgerApi: CantonLedgerApi,
  params: {
    readonly requestMethod: "get" | "post";
    readonly resource: string;
    readonly body?: unknown;
    readonly query?: Readonly<Record<string, string | number | undefined>>;
    readonly path?: Readonly<Record<string, string>>;
  },
  semantics: "read" | "mutation",
  signal?: AbortSignal,
): Promise<unknown> {
  try {
    return await ledgerApi.request(
      { method: "ledgerApi", params },
      { semantics, ...(signal !== undefined ? { signal } : {}) },
    );
  } catch (error) {
    throw toCantonLedgerPortError(error, semantics);
  }
}

/**
 * The backend's {@link CantonLedgerPort} over the transport:
 *
 * - `prepareSubmission` posts `/v2/interactive-submission/prepare` as `userId`, acting as the party only (`actAs:
 *   [partyId]`, `readAs: []`), with the commands in order, under the backend's `hashingSchemeVersion`, forwarding the
 *   V3 or V4 `maxRecordTime` (the operation's expiry; V2 has none). The hash comes back as hex; the backend recomputes it
 *   before anything is signed. A read: a transport may retry it.
 * - `executeSubmissionAndWait` posts `/v2/interactive-submission/executeAndWait` as the same user with the party's
 *   Ed25519 signature (`SIGNATURE_FORMAT_RAW`) and the backend's deduplication period, so the participant refuses a
 *   replay on any instance. A mutation. It reads the ledger end first (`/v2/state/ledger-end`); when the built-in
 *   transport cannot send even that (no access token), it throws {@link LedgerNotSentError} and sends no execute. When
 *   the participant answers that it already has the command (`DUPLICATE_COMMAND`: a transport retried the execute, or an
 *   earlier answer was lost), it looks the earlier attempt up in `/v2/commands/completions` by its `submissionId`,
 *   this user and the party, from that offset, and returns its `updateId` and offset when it succeeded. Not found,
 *   failed, or a lookup that fails: it throws the duplicate (outcome unknown). It never sends the execute again.
 * - `read` forwards the backend's reads (with their bounded query). Once the participant answered the paged read with 404,
 *   405 or 501
 *   (Canton 3.5 serves it as GET only), later paged reads answer 404 without a round trip, so the caller falls back to
 *   the unpaged read at once. A transport that rejects with the answer's body alone (DA's `LedgerProvider`: no status,
 *   no Canton error) is answered 404 for that read too, without remembering it. So is one contract's events
 *   (`/v2/events/events-by-contract-id`), where a 404 may also be the contract's (`CONTRACT_EVENTS_NOT_FOUND`).
 * - `connectedSynchronizers` reads `/v2/state/connected-synchronizers` for the party asked about (no configured party:
 *   without one, the participant's own).
 */
export function createBuiltInLedgerPort(
  options: BuiltInLedgerPortOptions,
): Required<CantonLedgerPort> {
  const { ledgerApi, userId } = options;
  const identityProviderId = options.identityProviderId ?? "";
  let pagedUnserved = false;
  const invalidResponse = (message: string) =>
    new CantonPrivyError("TRANSPORT_INVALID_RESPONSE", "transport", message);

  return {
    async prepareSubmission(input) {
      const response = await ledgerRequest(
        ledgerApi,
        {
          requestMethod: "post",
          resource: "/v2/interactive-submission/prepare",
          body: {
            userId,
            commandId: input.commandId,
            commands: [...input.commands],
            actAs: [input.partyId],
            readAs: [],
            synchronizerId: input.synchronizerId,
            disclosedContracts: input.disclosedContracts,
            packageIdSelectionPreference:
              input.packageIdSelectionPreference ?? [],
            verboseHashing: false,
            hashingSchemeVersion: input.hashingSchemeVersion,
            // The operation's expiry, required under V3 and V4, whose hash covers it: the synchronizer refuses the
            // transaction recorded after it.
            ...(input.hashingSchemeVersion !== "HASHING_SCHEME_VERSION_V2"
              ? { maxRecordTime: input.maxRecordTime }
              : {}),
          },
        },
        "read",
        input.signal,
      );
      const prepared = isRecord(response) ? response : {};
      const transaction = prepared["preparedTransaction"];
      const hash = prepared["preparedTransactionHash"];
      const scheme =
        prepared["hashingSchemeVersion"] ?? input.hashingSchemeVersion;
      if (
        typeof transaction !== "string" ||
        transaction.length === 0 ||
        typeof hash !== "string" ||
        typeof scheme !== "string" ||
        !HASHING_SCHEMES.includes(scheme)
      ) {
        throw invalidResponse(
          "The participant returned an invalid prepared transaction.",
        );
      }
      const hashBytes = decodeBase64(hash);
      if (hashBytes.length === 0) {
        throw invalidResponse(
          "The participant returned an empty prepared transaction hash.",
        );
      }
      return {
        preparedTransaction: transaction,
        preparedTransactionHashHex: bytesToHex(hashBytes),
        hashingSchemeVersion: scheme as CantonHashingScheme,
      };
    },

    async executeSubmissionAndWait(input) {
      if (
        !Number.isSafeInteger(input.deduplicationPeriodMs) ||
        input.deduplicationPeriodMs < 1_000
      ) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "deduplicationPeriodMs must be a whole number of milliseconds, at least 1 second.",
        );
      }
      const seconds = Math.floor(input.deduplicationPeriodMs / 1_000);
      const nanos = (input.deduplicationPeriodMs % 1_000) * 1_000_000;
      // Where a duplicate's earlier attempt can be looked up from: the ledger end before anything is sent, so a
      // transport's retry inside this call (a transport may retry an execute; DA's client retries only errors shaped
      // as a gRPC status) is always after it.
      const beginExclusive = await ledgerEnd(ledgerApi);
      let response: unknown;
      try {
        response = await ledgerRequest(
          ledgerApi,
          {
            requestMethod: "post",
            resource: "/v2/interactive-submission/executeAndWait",
            body: {
              userId,
              preparedTransaction: input.preparedTransaction,
              hashingSchemeVersion: input.hashingSchemeVersion,
              submissionId: input.submissionId,
              deduplicationPeriod: {
                DeduplicationDuration: { value: { seconds, nanos } },
              },
              partySignatures: {
                signatures: [
                  {
                    party: input.partyId,
                    signatures: [
                      {
                        signature: input.signatureBase64,
                        signedBy: input.publicKeyFingerprint,
                        format: "SIGNATURE_FORMAT_RAW",
                        signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
                      },
                    ],
                  },
                ],
              },
            },
          },
          "mutation",
        );
      } catch (error) {
        // The participant already has this command: the earlier attempt (a transport's retry, or a lost answer) may
        // have run. Look its completion up; never send the execute again.
        if (
          beginExclusive !== undefined &&
          classifyLedgerFailure(error).category === "duplicate"
        ) {
          const earlier = await findSucceededCompletion(ledgerApi, {
            userId,
            partyId: input.partyId,
            submissionId: input.submissionId,
            beginExclusive,
          });
          if (earlier !== undefined) return earlier;
        }
        throw error;
      }
      const executed = isRecord(response) ? response : {};
      const updateId = executed["updateId"];
      const completionOffset = executed["completionOffset"];
      if (
        typeof updateId !== "string" ||
        typeof completionOffset !== "number"
      ) {
        // The participant accepted the submission but answered something unreadable: the outcome is unknown.
        throw invalidResponse(
          "The participant returned an invalid execution result.",
        );
      }
      return { updateId, completionOffset };
    },

    async read(input, readOptions) {
      const signal = readOptions?.signal;
      if (input.requestMethod === "get") {
        return ledgerRequest(
          ledgerApi,
          { requestMethod: "get", resource: input.resource },
          "read",
          signal,
        );
      }
      const paged = input.resource === "/v2/state/active-contracts-page";
      const byContractId =
        input.resource === "/v2/events/events-by-contract-id";
      if (paged && pagedUnserved) {
        throw toCantonLedgerPortError({ status: 404 }, "read");
      }
      const params = {
        requestMethod: "post",
        resource: input.resource,
        body: input.body,
        ...(input.query !== undefined ? { query: input.query } : {}),
      } as const;
      if (!paged && !byContractId) {
        return ledgerRequest(ledgerApi, params, "read", signal);
      }
      let raw: unknown;
      try {
        return await ledgerApi.request(
          { method: "ledgerApi", params },
          { semantics: "read", ...(signal !== undefined ? { signal } : {}) },
        );
      } catch (thrown) {
        raw = thrown;
      }
      const error = toCantonLedgerPortError(raw, "read");
      if (
        paged &&
        isRecord(error) &&
        typeof error["status"] === "number" &&
        UNSERVED_HTTP_STATUSES.has(error["status"])
      ) {
        pagedUnserved = true;
      } else if (isBareRejection(raw, error)) {
        // DA's client rejects a non-2xx with the parsed body alone, never its status: the 405 text Canton 3.5 answers,
        // or nothing. Without a status or a Canton error the endpoint may be unserved, so the caller falls back to the
        // unpaged read (always correct); a contract that is not found is a Canton error, never this. Not remembered: the
        // same answer may come from a passing failure.
        throw toCantonLedgerPortError({ status: 404, cause: raw }, "read");
      }
      throw error;
    },

    async connectedSynchronizers(input) {
      const partyId = input?.partyId;
      const response = await ledgerRequest(
        ledgerApi,
        {
          requestMethod: "get",
          resource: "/v2/state/connected-synchronizers",
          query: {
            ...(partyId !== undefined ? { party: partyId } : {}),
            ...(identityProviderId !== "" ? { identityProviderId } : {}),
          },
        },
        "read",
        input?.signal,
      );
      const list =
        isRecord(response) && Array.isArray(response["connectedSynchronizers"])
          ? (response["connectedSynchronizers"] as unknown[])
          : null;
      if (list === null) {
        throw invalidResponse(
          "The participant returned an invalid list of connected synchronizers.",
        );
      }
      const ids = new Set<string>();
      for (const entry of list) {
        const id = isRecord(entry) ? entry["synchronizerId"] : undefined;
        if (typeof id === "string" && id.length > 0) ids.add(id);
      }
      return [...ids];
    },
  };
}

/** Completions one page of the duplicate lookup asks for (DA's `awaitCompletion` uses the same). */
const COMPLETIONS_PAGE_LIMIT = 100;
/** How long the participant waits for more completions before it answers a page, in milliseconds. */
const COMPLETIONS_IDLE_TIMEOUT_MS = 1_000;
/** Pages the duplicate lookup reads at most: bounded, whatever the participant answers. */
const COMPLETIONS_MAX_PAGES = 5;

/**
 * The participant's ledger end (`GET /v2/state/ledger-end`), or undefined when it cannot be read (no lookup then).
 * Called before the execute, so a failure before `fetch` proves nothing was sent: {@link LedgerNotSentError}. The same
 * failure of the execute itself proves nothing (a retrying transport may have sent it before) and is never read so.
 */
async function ledgerEnd(
  ledgerApi: CantonLedgerApi,
): Promise<number | undefined> {
  try {
    const answer = await ledgerRequest(
      ledgerApi,
      { requestMethod: "get", resource: "/v2/state/ledger-end" },
      "read",
    );
    const offset = isRecord(answer) ? answer["offset"] : undefined;
    return typeof offset === "number" &&
      Number.isSafeInteger(offset) &&
      offset >= 0
      ? offset
      : undefined;
  } catch (error) {
    if (isFailureBeforeFetch(error)) throw new LedgerNotSentError(error);
    return undefined;
  }
}

/**
 * The earlier attempt of a deduplicated execute, when it succeeded: the completion of `submissionId`, submitted by
 * `userId` acting as `partyId`, after `beginExclusive` (`POST /v2/commands/completions`, a read, at most
 * {@link COMPLETIONS_MAX_PAGES} pages). Undefined when it is not found, failed, or the lookup itself fails: the caller
 * then answers that the outcome is unknown.
 */
async function findSucceededCompletion(
  ledgerApi: CantonLedgerApi,
  input: {
    readonly userId: string;
    readonly partyId: string;
    readonly submissionId: string;
    readonly beginExclusive: number;
  },
): Promise<{ updateId: string; completionOffset: number } | undefined> {
  let begin = input.beginExclusive;
  try {
    for (let page = 0; page < COMPLETIONS_MAX_PAGES; page += 1) {
      const answer = await ledgerRequest(
        ledgerApi,
        {
          requestMethod: "post",
          resource: "/v2/commands/completions",
          body: {
            userId: input.userId,
            parties: [input.partyId],
            beginExclusive: begin,
          },
          query: {
            limit: COMPLETIONS_PAGE_LIMIT,
            stream_idle_timeout_ms: COMPLETIONS_IDLE_TIMEOUT_MS,
          },
        },
        "read",
      );
      if (!Array.isArray(answer)) return undefined;
      let next = begin;
      for (const item of answer as unknown[]) {
        const response = isRecord(item)
          ? item["completionResponse"]
          : undefined;
        if (!isRecord(response)) continue;
        const holder = response["Completion"] ?? response["OffsetCheckpoint"];
        const value = isRecord(holder) ? holder["value"] : undefined;
        if (!isRecord(value)) continue;
        const offset = value["offset"];
        if (typeof offset === "number" && Number.isSafeInteger(offset)) {
          next = Math.max(next, offset);
        }
        if (
          !("Completion" in response) ||
          value["submissionId"] !== input.submissionId ||
          value["userId"] !== input.userId ||
          !Array.isArray(value["actAs"]) ||
          !value["actAs"].includes(input.partyId)
        ) {
          continue;
        }
        // The earlier attempt's completion: a success has no status or status code 0, and its update ID.
        const status = value["status"];
        const code = isRecord(status) ? status["code"] : undefined;
        const updateId = value["updateId"];
        if (
          (code === undefined || code === 0) &&
          typeof updateId === "string" &&
          updateId.length > 0 &&
          typeof offset === "number" &&
          Number.isSafeInteger(offset) &&
          offset >= 0
        ) {
          return { updateId, completionOffset: offset };
        }
        return undefined;
      }
      // Nothing more to read: an empty page, or one that did not move past the last offset.
      if (answer.length < COMPLETIONS_PAGE_LIMIT || next <= begin) {
        return undefined;
      }
      begin = next;
    }
  } catch {
    // The lookup failed: the outcome stays unknown.
  }
  return undefined;
}

/**
 * Whether a transport rejected with a bare answer body and nothing else: not an `Error` (a network failure, a timeout
 * or this SDK's own transport always throws one), not a record carrying an error `code`, and no status or Canton error
 * read from it. What DA's `LedgerProvider` rejects with for a non-2xx whose body is text, empty or not a Canton error.
 */
function isBareRejection(raw: unknown, portError: unknown): boolean {
  if (raw instanceof Error) return false;
  if (isRecord(raw) && "code" in raw) return false;
  return (
    isRecord(portError) &&
    portError["status"] === undefined &&
    portError["cantonError"] === undefined &&
    portError["outcomeUnknown"] === undefined
  );
}

/** A participant's base64 field as bytes; unreadable is empty (the caller refuses it as an invalid answer). */
function decodeBase64(value: string): Uint8Array {
  try {
    return base64ToBytes(value);
  } catch {
    return new Uint8Array();
  }
}
