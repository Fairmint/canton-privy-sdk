/**
 * A ready party-onboarding port over `@fairmint/canton-node-sdk`'s Ledger JSON API client. Server only; re-exported by
 * `@fairmint/canton-privy-sdk/node-sdk`, the one module that imports `@fairmint/canton-node-sdk` at runtime.
 */
import { createExternalPartyDirectory } from "@fairmint/canton-node-sdk/external-parties";
import { isCantonProtocolError } from "@fairmint/canton-protocol/party";
import { isParticipantUid } from "@fairmint/canton-protocol/topology";
import { base64ToBytes } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import { isRecord } from "../internal/cip103.js";
import { classifyLedgerFailure } from "../internal/ledger-errors.js";
import { bytesToHex } from "../provider/seam.js";
import type { CantonPartyPort } from "../server/backend/ports.js";
import type {
  CantonPrivyNodeSdkLedgerClient,
  CantonPrivyNodeSdkRequestConfig,
} from "./cip103-ledger.js";

/** A POST that only reads (generate-topology): node-sdk may retry it. */
const READ_REQUEST = Object.freeze({ requestSemantics: "read" as const });
const CONFIG: CantonPrivyNodeSdkRequestConfig = Object.freeze({
  contentType: "application/json",
  includeBearerToken: true,
});

/** The options of {@link createNodeSdkPartyPort}. */
export interface CantonPrivyNodeSdkPartyPortOptions {
  readonly ledgerClient: CantonPrivyNodeSdkLedgerClient;
  /** The identity provider the party is allocated under. Defaults to "" (the participant's default). */
  readonly identityProviderId?: string;
  /**
   * The participant user that gets `CanActAs` on each newly allocated party: the user that prepares and executes its
   * transactions (`createCantonPrivyServer` passes its `userId`). Omitted or "" grants no rights, Canton's default.
   * Only a new allocation grants it: a party that already existed keeps the rights it has.
   */
  readonly userId?: string;
  /** Parties per `GET /v2/parties` page for `listParties`. Defaults to 1000; 1 to 10000. */
  readonly listPageSize?: number;
  /** Pages one `listParties` scan reads at most. Defaults to 10; 1 to 1000. */
  readonly listMaxPages?: number;
  /** How long one `listParties` scan may take, in milliseconds, a stalled page included. Defaults to 10 seconds; 100 to 120000. */
  readonly listTimeoutMs?: number;
  /**
   * How long one complete participant scan answers `listParties` for every key, in milliseconds. Defaults to 30 seconds;
   * 0 (no cache) to 600000. An incomplete scan is never cached.
   */
  readonly listCacheMs?: number;
  readonly now?: () => number;
}

/**
 * The backend's {@link CantonPartyPort} over `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient`, ready to use:
 *
 * - `participantId` reads `GET /v2/parties/participant-id` once (a failure is retried on the next call) and checks it
 *   is a participant's unique identifier, `name::1220…`.
 * - `generateTopology` posts `/v2/parties/external/generate-topology` for the party's Ed25519 key (DER SPKI) and
 *   checks the participant answered for the same party and key; the multi-hash comes back as hex. The backend then
 *   binds the transactions to the request and recomputes the multi-hash itself.
 * - `allocate` posts `/v2/parties/external/allocate` with the signed multi-hash, as a mutation (never retried). A 409
 *   `ALREADY_EXISTS` is confirmed with `findParty`: the party is then `already-existed`, else the error is rethrown.
 *   A non-empty `userId` is sent with it, so the participant grants that user `CanActAs` on the new party (Canton
 *   grants no rights when it is empty, its default).
 * - `findParty` and `listParties` are node-sdk's external-party directory (`createExternalPartyDirectory` from
 *   `@fairmint/canton-node-sdk/external-parties`), over the same client and identity provider:
 *   - `findParty` reads `/v2/parties/{party}`: 404 is not found; otherwise the party exists when the participant lists
 *     it, and `hostedHere` is its `isLocal`.
 *   - `listParties` pages through `GET /v2/parties` and keeps the parties whose namespace is the key's fingerprint
 *     (`::<fingerprint>` suffix). The participant API has no namespace filter, so this reads the participant's whole
 *     party store: one complete scan serves every key and caller for `listCacheMs` (30 s by default; concurrent calls
 *     share one scan), and parties this port allocates are added to it at once. Each scan is bounded: at most
 *     `listMaxPages` pages of `listPageSize` and `listTimeoutMs` overall, a stalled page included (its request is
 *     aborted at the deadline); when a bound stops it first, the answer is `complete: false` with what was read. An
 *     incomplete scan is never cached: the callers sharing it get it, and the next call scans again (so onboarding's
 *     rescan after an incomplete list reaches the participant). A caller's `signal` stops that caller's wait, not the
 *     shared scan; a scan a caller stopped waiting for is not reused either. At the defaults one scan is at most 10
 *     requests of 1000 parties. The backend looks up its hints exactly through `findParty`.
 *
 * The client's own errors pass through for the backend to classify. The directory refuses with canton-protocol's
 * `CantonProtocolError` (node-sdk >= 0.0.301): an unreadable answer becomes `TRANSPORT_INVALID_RESPONSE`, an abort
 * `TRANSPORT_FAILED`, and a failed scan request its client's error.
 */
export function createNodeSdkPartyPort(
  options: CantonPrivyNodeSdkPartyPortOptions,
): Required<CantonPartyPort> {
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
  const identityProviderId = options.identityProviderId ?? "";
  if (typeof identityProviderId !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "identityProviderId must be a string.",
    );
  }
  const rawUserId = options.userId ?? "";
  if (typeof rawUserId !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "userId must be a string.",
    );
  }
  // Normalized like createNodeSdkLedgerPort's userId, so CanActAs goes to the same user that prepares and executes.
  const userId = rawUserId.trim();
  if (userId.length > 512 || /[\r\n]/u.test(userId)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "userId is invalid.",
    );
  }
  type Directory = ReturnType<typeof createExternalPartyDirectory>;
  const openDirectory = (): Directory =>
    createExternalPartyDirectory({
      ledgerClient,
      identityProviderId,
      ...(options.listPageSize !== undefined
        ? { pageSize: options.listPageSize }
        : {}),
      ...(options.listMaxPages !== undefined
        ? { maxPages: options.listMaxPages }
        : {}),
      ...(options.listTimeoutMs !== undefined
        ? { timeoutMs: options.listTimeoutMs }
        : {}),
      ...(options.listCacheMs !== undefined
        ? { cacheMs: options.listCacheMs }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  let directory: Directory;
  try {
    directory = openDirectory();
  } catch (error) {
    // This port's option names: `pageSize` is `listPageSize`, and so on.
    if (isCantonProtocolError(error, "INVALID_INPUT")) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        error.message.replace(
          /^(pageSize|maxPages|timeoutMs|cacheMs)\b/u,
          (name) => `list${name[0]?.toUpperCase() ?? ""}${name.slice(1)}`,
        ),
        { cause: error },
      );
    }
    throw error;
  }
  /** A directory refusal as this port's error: an unreadable answer or an abort as a transport error, else as it is. */
  const asPortError = (error: unknown): unknown => {
    if (isCantonProtocolError(error, "INVALID_RESPONSE")) {
      return invalidResponse(error.message);
    }
    if (isCantonProtocolError(error, "ABORTED")) {
      return new CantonPrivyError(
        "TRANSPORT_FAILED",
        "transport",
        error.message,
      );
    }
    // The scan's own request failed: the client's error, for the backend to classify.
    if (isCantonProtocolError(error, "LIST_FAILED")) return error.cause;
    return error;
  };
  // node-sdk's directory caches every scan, an incomplete one included. This port never reuses an incomplete scan: the
  // directory that served one is replaced, so the next call scans again. The parties this port allocated are recorded
  // here too (with when), so a replacement still lists the ones within their window (it records them anew, so one may
  // be listed up to one window longer: it was allocated here).
  const now = options.now ?? Date.now;
  const allocationWindowMs =
    (options.listCacheMs ?? 30_000) + (options.listTimeoutMs ?? 10_000);
  const allocatedHere = new Map<string, number>();
  const pruneAllocations = () => {
    const horizon = now() - allocationWindowMs;
    for (const [partyId, at] of allocatedHere) {
      if (at < horizon) allocatedHere.delete(partyId);
    }
  };
  const noteAllocated = (partyId: string) => {
    directory.noteAllocated(partyId);
    pruneAllocations();
    allocatedHere.set(partyId, now());
  };
  /** Drops `used` (when it is still current) and its cached scan, for a fresh directory that knows this port's allocations. */
  const replaceDirectory = (used: Directory) => {
    if (directory !== used) return;
    const fresh = openDirectory();
    pruneAllocations();
    for (const partyId of allocatedHere.keys()) fresh.noteAllocated(partyId);
    directory = fresh;
  };
  const url = (path: string) => `${ledgerClient.getApiUrl()}${path}`;
  const invalidResponse = (message: string) =>
    new CantonPrivyError("TRANSPORT_INVALID_RESPONSE", "transport", message);

  let participant: Promise<string> | undefined;
  const port: Required<CantonPartyPort> = {
    participantId() {
      participant ??= (async () => {
        const response = await ledgerClient.makeGetRequest<unknown>(
          url("/v2/parties/participant-id"),
          CONFIG,
        );
        const participantId = isRecord(response)
          ? response["participantId"]
          : undefined;
        if (!isParticipantUid(participantId)) {
          throw invalidResponse(
            "The participant returned an invalid participant id.",
          );
        }
        return participantId;
      })();
      const pending = participant;
      // A failure is not cached: the next call asks again.
      pending.catch(() => {
        if (participant === pending) participant = undefined;
      });
      return pending;
    },

    async generateTopology(input) {
      const response = await ledgerClient.makePostRequest<unknown>(
        url("/v2/parties/external/generate-topology"),
        {
          synchronizer: input.synchronizerId,
          partyHint: input.partyHint,
          publicKey: {
            format: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
            keyData: input.publicKeyDer,
            keySpec: "SIGNING_KEY_SPEC_EC_CURVE25519",
          },
          localParticipantObservationOnly: false,
          confirmationThreshold: 0,
        },
        CONFIG,
        READ_REQUEST,
      );
      const topology = isRecord(response) ? response : {};
      const partyId = topology["partyId"];
      const multiHash = topology["multiHash"];
      const transactions = topology["topologyTransactions"];
      if (
        partyId !== `${input.partyHint}::${input.publicKeyFingerprint}` ||
        // The party id already carries the fingerprint; a participant may leave the redundant field out.
        (topology["publicKeyFingerprint"] !== undefined &&
          topology["publicKeyFingerprint"] !== input.publicKeyFingerprint)
      ) {
        throw invalidResponse(
          "The participant generated a topology for another party or key.",
        );
      }
      if (
        typeof multiHash !== "string" ||
        !Array.isArray(transactions) ||
        transactions.length === 0 ||
        !transactions.every(
          (transaction) =>
            typeof transaction === "string" && transaction.length > 0,
        )
      ) {
        throw invalidResponse("The participant returned an invalid topology.");
      }
      const hash = base64ToBytes(multiHash);
      if (hash.length === 0) {
        throw invalidResponse("The participant returned an empty multi-hash.");
      }
      return {
        partyId,
        multiHashHex: bytesToHex(hash),
        topologyTransactions: [...(transactions as string[])],
      };
    },

    async allocate(input) {
      let response: unknown;
      try {
        response = await ledgerClient.makePostRequest<unknown>(
          url("/v2/parties/external/allocate"),
          {
            synchronizer: input.synchronizerId,
            identityProviderId,
            onboardingTransactions: input.topologyTransactions.map(
              (transaction) => ({ transaction }),
            ),
            multiHashSignatures: [
              {
                format: "SIGNATURE_FORMAT_RAW",
                signature: input.signatureBase64,
                signedBy: input.publicKeyFingerprint,
                signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
              },
            ],
            ...(userId !== "" ? { userId } : {}),
          },
          CONFIG,
        );
      } catch (error) {
        const cause = classifyLedgerFailure(error);
        if (
          cause.status === 409 &&
          cause.cantonErrorId !== undefined &&
          /(?:^|_)ALREADY_EXISTS$/u.test(cause.cantonErrorId)
        ) {
          // A conflict alone proves nothing (an overloaded participant answers 409 too): the party must be there.
          let found: Awaited<ReturnType<typeof port.findParty>>;
          try {
            found = await port.findParty(input);
          } catch {
            throw error;
          }
          // Only a party this participant hosts counts, as in findParty recovery: never confirm one it does not host.
          if (found.exists && found.hostedHere !== false) {
            noteAllocated(input.partyId);
            return { outcome: "already-existed" };
          }
        }
        throw error;
      }
      if (!isRecord(response) || response["partyId"] !== input.partyId) {
        throw invalidResponse(
          "The participant allocated another party than the one signed.",
        );
      }
      noteAllocated(input.partyId);
      return { outcome: "created" };
    },

    async findParty(input) {
      try {
        return await directory.findParty({ partyId: input.partyId });
      } catch (error) {
        throw asPortError(error);
      }
    },

    async listParties(input) {
      const used = directory;
      try {
        const { parties, complete } = await used.listPartiesForKey({
          publicKeyFingerprint: input.publicKeyFingerprint,
          ...(input.signal ? { signal: input.signal } : {}),
        });
        // Never cached: the next call scans again (callers already sharing this scan still get it).
        if (!complete) replaceDirectory(used);
        return {
          parties: parties.map(({ partyId, hostedHere }) => ({
            partyId,
            hostedHere,
          })),
          complete,
        };
      } catch (error) {
        // A caller that stopped waiting cannot tell whether the scan it left will finish incomplete: scan afresh next.
        if (isCantonProtocolError(error, "ABORTED")) replaceDirectory(used);
        throw asPortError(error);
      }
    },
  };
  return port;
}
