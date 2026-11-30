/**
 * A ready ledger port over `@fairmint/canton-node-sdk`'s Ledger JSON API client. Server only; re-exported by
 * `@fairmint/canton-privy-sdk/node-sdk`. Structural: it imports nothing from node-sdk.
 */
import { base64ToBytes } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import { hasOnlyKeys, isRecord } from "../internal/cip103.js";
import { bytesToHex } from "../provider/seam.js";
import type {
  CantonHashingScheme,
  CantonLedgerPort,
} from "../server/backend/ports.js";
import {
  HASHING_SCHEMES,
  READ_REQUEST,
  UNSERVED_HTTP_STATUSES,
  validateRequiredString,
} from "../server/ledger-shared.js";

/** The request options the port passes to the ledger client. */
export interface CantonPrivyNodeSdkRequestConfig {
  readonly contentType?: "application/json";
  readonly includeBearerToken?: boolean;
}

/**
 * The part of `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient` the port uses, structurally, so this package needs no
 * dependency on it: the client's base URL and its authenticated JSON GET and POST (which throw node-sdk's `ApiError`,
 * with the participant's `status` and Canton error body, on a failure).
 */
export interface CantonPrivyNodeSdkLedgerClient {
  getApiUrl(): string;
  makeGetRequest<T>(
    url: string,
    config?: CantonPrivyNodeSdkRequestConfig,
    /** node-sdk's `HttpReadRequestOptions`: `signal` aborts the request. */
    options?: { readonly signal?: AbortSignal },
  ): Promise<T>;
  makePostRequest<T, Body = unknown>(
    url: string,
    data: Body,
    config?: CantonPrivyNodeSdkRequestConfig,
    /**
     * node-sdk's `HttpRequestOptions`. A POST is a mutation unless it says `requestSemantics: "read"`, and a mutation
     * is neither retried nor kept with its HTTP status on a 5xx.
     */
    options?: { readonly requestSemantics?: "read" | "mutation" },
  ): Promise<T>;
  /** node-sdk's configured party (it throws when none is configured); the default party for connected synchronizers. */
  getPartyId?(): string;
}

/** The options of {@link createNodeSdkLedgerPort}. */
export interface CantonPrivyNodeSdkLedgerPortOptions {
  readonly ledgerClient: CantonPrivyNodeSdkLedgerClient;
  readonly userId: string;
  /**
   * The party `/v2/state/connected-synchronizers` is asked about (the Ledger JSON API requires one), for a backend
   * given no `synchronizerId`. Defaults to `ledgerClient.getPartyId()`, node-sdk's configured party.
   */
  readonly synchronizerParty?: string;
}

/**
 * The backend's {@link CantonLedgerPort} over `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient`, ready to use:
 *
 * - `prepareSubmission` posts `/v2/interactive-submission/prepare` as `userId`, acting as the party only (`actAs:
 *   [partyId]`, `readAs: []`) under the backend's `hashingSchemeVersion`, forwards the required V3 `maxRecordTime` (the
 *   operation's expiry; V2 has none), and returns the prepared hash as hex (which the backend recomputes from the
 *   transaction and binds to the request, before anything is signed).
 * - `executeSubmissionAndWait` posts `/v2/interactive-submission/executeAndWait` as the same `userId` with the party's
 *   Ed25519 signature and the backend's deduplication period, so the participant refuses a replay of a signed operation
 *   on any instance. The client's errors pass through for the backend to classify.
 * - `read` forwards the backend's constant reads; once the participant answered the paged read with 404, 405 or 501
 *   (Canton 3.5 serves it as GET only), later paged reads answer 404 without a round trip, so node-sdk's wallet falls
 *   back to the unpaged read at once.
 *
 * `userId` is the participant user both calls run as, which must hold `actAs` rights for the parties the app hosts;
 * the same user for prepare and execute is what makes command deduplication apply.
 */
export function createNodeSdkLedgerPort(
  options: CantonPrivyNodeSdkLedgerPortOptions,
): Required<CantonLedgerPort> {
  // Unknown options are refused, not ignored: a caller who meant one (a hashing scheme, say) must not get a default.
  if (
    !isRecord(options) ||
    !hasOnlyKeys(options, ["ledgerClient", "userId", "synchronizerParty"])
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "createNodeSdkLedgerPort takes only ledgerClient, userId and synchronizerParty.",
    );
  }
  const { ledgerClient } = options;
  if (
    !isRecord(ledgerClient) ||
    typeof ledgerClient.getApiUrl !== "function" ||
    typeof ledgerClient.makeGetRequest !== "function" ||
    typeof ledgerClient.makePostRequest !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "ledgerClient must be @fairmint/canton-node-sdk's LedgerJsonApiClient.",
    );
  }
  const userId = validateRequiredString(options.userId, "userId");
  const synchronizerParty =
    options.synchronizerParty === undefined
      ? undefined
      : validateRequiredString(options.synchronizerParty, "synchronizerParty");
  const config: CantonPrivyNodeSdkRequestConfig = {
    contentType: "application/json",
    includeBearerToken: true,
  };
  const url = (path: string) => `${ledgerClient.getApiUrl()}${path}`;
  let pagedUnserved = false;

  return {
    async prepareSubmission(input) {
      const response = await ledgerClient.makePostRequest<unknown>(
        url("/v2/interactive-submission/prepare"),
        {
          userId,
          commandId: input.commandId,
          commands: [input.command],
          actAs: [input.partyId],
          readAs: [],
          synchronizerId: input.synchronizerId,
          disclosedContracts: input.disclosedContracts,
          packageIdSelectionPreference:
            input.packageIdSelectionPreference ?? [],
          verboseHashing: false,
          hashingSchemeVersion: input.hashingSchemeVersion,
          // The operation's expiry, required under V3, whose hash covers it: the synchronizer refuses the transaction
          // recorded after it.
          ...(input.hashingSchemeVersion === "HASHING_SCHEME_VERSION_V3"
            ? { maxRecordTime: input.maxRecordTime }
            : {}),
        },
        config,
        READ_REQUEST,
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
        throw new CantonPrivyError(
          "TRANSPORT_INVALID_RESPONSE",
          "transport",
          "The participant returned an invalid prepared transaction.",
        );
      }
      const hashBytes = base64ToBytes(hash);
      if (hashBytes.length === 0) {
        throw new CantonPrivyError(
          "TRANSPORT_INVALID_RESPONSE",
          "transport",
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
      const response = await ledgerClient.makePostRequest<unknown>(
        url("/v2/interactive-submission/executeAndWait"),
        {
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
        config,
      );
      const executed = isRecord(response) ? response : {};
      const updateId = executed["updateId"];
      const completionOffset = executed["completionOffset"];
      if (
        typeof updateId !== "string" ||
        typeof completionOffset !== "number"
      ) {
        // The participant accepted the submission but answered something unreadable: the outcome is unknown.
        throw new CantonPrivyError(
          "TRANSPORT_INVALID_RESPONSE",
          "transport",
          "The participant returned an invalid execution result.",
        );
      }
      return { updateId, completionOffset };
    },

    async read(input) {
      if (input.requestMethod === "get") {
        return ledgerClient.makeGetRequest<unknown>(
          url(input.resource),
          config,
        );
      }
      const paged = input.resource === "/v2/state/active-contracts-page";
      if (paged && pagedUnserved) throw { status: 404 };
      try {
        return await ledgerClient.makePostRequest<unknown>(
          url(input.resource),
          input.body,
          config,
          READ_REQUEST,
        );
      } catch (error) {
        if (
          paged &&
          isRecord(error) &&
          typeof error["status"] === "number" &&
          UNSERVED_HTTP_STATUSES.has(error["status"])
        ) {
          pagedUnserved = true;
        }
        throw error;
      }
    },

    async connectedSynchronizers() {
      let party = synchronizerParty;
      if (
        party === undefined &&
        typeof ledgerClient.getPartyId === "function"
      ) {
        try {
          party = ledgerClient.getPartyId();
        } catch {
          // node-sdk throws when no party is configured.
          party = undefined;
        }
      }
      if (typeof party !== "string" || party.length === 0) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "The connected synchronizers need a party: pass synchronizerId or synchronizerParty.",
        );
      }
      const response = await ledgerClient.makeGetRequest<unknown>(
        url(
          `/v2/state/connected-synchronizers?party=${encodeURIComponent(party)}`,
        ),
        config,
      );
      const list =
        isRecord(response) && Array.isArray(response["connectedSynchronizers"])
          ? (response["connectedSynchronizers"] as unknown[])
          : null;
      if (list === null) {
        throw new CantonPrivyError(
          "TRANSPORT_INVALID_RESPONSE",
          "transport",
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
