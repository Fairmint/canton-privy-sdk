/**
 * The built-in party port: participant ID, external-party topology and allocation, and a bounded, cached directory of
 * the participant's parties, over a {@link CantonLedgerApi}. Server only.
 *
 * The directory (the paged `GET /v2/parties` scan, its cache and the allocations recorded here) is ported from
 * the Canton node SDK, `src/external-parties/directory.ts` (MIT; see THIRD_PARTY_NOTICES.md). The backend's `listParties`
 * runs it through `@fairmint/canton-protocol`'s `discoverExternalParties`, which adds the exact hint lookups.
 */
import {
  type ExternalPartyListAnswer,
  type ExternalPartyLookupAnswer,
  parsePartyId,
} from "@fairmint/canton-protocol/party";
import { isParticipantUid } from "@fairmint/canton-protocol/topology";
import { base64ToBytes } from "../../core/encoding.js";
import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPartyHosting } from "../../core/party.js";
import { isRecord } from "../../internal/cip103.js";
import { bytesToHex } from "../../provider/seam.js";
import type { CantonPartyPort } from "../backend/ports.js";
import { ledgerRequest } from "./ports.js";
import type { CantonLedgerApi } from "./transport.js";

/** What {@link createBuiltInPartyPort} takes. */
export interface BuiltInPartyPortOptions {
  readonly ledgerApi: CantonLedgerApi;
  /** The identity provider parties are allocated and read under. Defaults to "" (the participant's default). */
  readonly identityProviderId?: string;
  /**
   * The participant user granted `CanActAs` on each newly allocated party (the user that prepares and executes). "" or
   * absent grants no rights, Canton's default. A party that already existed keeps the rights it has.
   */
  readonly userId?: string;
  /** Parties per `GET /v2/parties` page. Defaults to 1000; 1 to 10000. */
  readonly listPageSize?: number;
  /** Pages one scan reads at most. Defaults to 10; 1 to 1000. */
  readonly listMaxPages?: number;
  /** How long one scan may take, in milliseconds, a stalled page included. Defaults to 10 seconds; 100 to 120000. */
  readonly listTimeoutMs?: number;
  /** How long one complete scan answers every key, in milliseconds. Defaults to 30 seconds; 0 (no cache) to 600000. */
  readonly listCacheMs?: number;
  /** The clock, for tests. */
  readonly now?: () => number;
}

/** Each bound of a party listing: its default, and the least and most it may be. */
export const PARTY_LISTING_BOUNDS = Object.freeze({
  pageSize: { fallback: 1_000, min: 1, max: 10_000 },
  maxPages: { fallback: 10, min: 1, max: 1_000 },
  timeoutMs: { fallback: 10_000, min: 100, max: 120_000 },
  cacheMs: { fallback: 30_000, min: 0, max: 600_000 },
});

/**
 * How long one participant-ID read may take: every caller of the port shares it, so a request that never settles would
 * otherwise block each later onboarding. No caller's signal stops it.
 */
const PARTICIPANT_ID_TIMEOUT_MS = 10_000;

/** One read of the participant's party store: every `hint::namespace` party (hosted here or not), by namespace. */
interface PartyScan {
  readonly startedAt: number;
  readonly byNamespace: ReadonlyMap<string, ReadonlyMap<string, boolean>>;
  readonly complete: boolean;
}

/**
 * The backend's {@link CantonPartyPort} over the transport:
 *
 * - `participantId` reads `GET /v2/parties/participant-id` once and checks it is a participant's unique identifier,
 *   `name::1220…`. A failure, or no answer within {@link PARTICIPANT_ID_TIMEOUT_MS}, is asked again on the next call.
 * - `generateTopology` posts `/v2/parties/external/generate-topology` for the party's Ed25519 key (DER SPKI), as a read,
 *   and checks the participant answered for the same party and key. With `hosting` it names the other hosts, this
 *   participant's own role and the threshold. The backend then reads the transactions and
 *   recomputes the multi-hash itself.
 * - `allocate` posts `/v2/parties/external/allocate` with the signed multi-hash (`SIGNATURE_FORMAT_RAW`), as a
 *   mutation, with `userId` when set (so the participant grants it `CanActAs`). A party that exists comes back as a 400
 *   `INVALID_ARGUMENT` (the participant rewrites its `EXTERNAL_PARTY_ALREADY_EXISTS`) or a 409 `…ALREADY_EXISTS`;
 *   neither is trusted alone (both have other causes): `findParty` must find the party hosted here, else the error is
 *   rethrown. With several hosts it then looks the party up once: `created` when it is hosted here, else `pending`.
 * - `findParty` reads `GET /v2/parties/{party}`: 404 (or Canton's `PARTY_NOT_FOUND`) is not found; else the party exists when the participant lists it,
 *   and `hostedHere` is its `isLocal`.
 * - `listParties` pages through `GET /v2/parties` and keeps the parties whose namespace is the key's fingerprint. The
 *   participant API has no namespace filter, so this reads the whole party store: one complete scan serves every key
 *   and caller for `listCacheMs` (concurrent calls share one scan), and parties this port allocated are added at once.
 *   Each scan is bounded: at most `listMaxPages` pages of `listPageSize` and `listTimeoutMs` overall, a stalled page
 *   included (its request is aborted at the deadline); when a bound stops it first the answer is `complete: false`,
 *   and an incomplete scan is never cached. A caller's `signal` stops that caller's wait, not the shared scan.
 */
export function createBuiltInPartyPort(
  options: BuiltInPartyPortOptions,
): Required<CantonPartyPort> {
  const invalidInput = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { ledgerApi } = options;
  const identityProviderId = options.identityProviderId ?? "";
  if (typeof identityProviderId !== "string") {
    throw invalidInput("identityProviderId must be a string.");
  }
  const rawUserId = options.userId ?? "";
  if (typeof rawUserId !== "string")
    throw invalidInput("userId must be a string.");
  const userId = rawUserId.trim();
  if (userId.length > 512 || /[\r\n]/u.test(userId)) {
    throw invalidInput("userId is invalid.");
  }
  const pageSize = boundedListing(
    options.listPageSize,
    "pageSize",
    "listPageSize",
  );
  const maxPages = boundedListing(
    options.listMaxPages,
    "maxPages",
    "listMaxPages",
  );
  const timeoutMs = boundedListing(
    options.listTimeoutMs,
    "timeoutMs",
    "listTimeoutMs",
  );
  const cacheMs = boundedListing(options.listCacheMs, "cacheMs", "listCacheMs");
  const now = options.now ?? Date.now;
  const invalidResponse = (message: string) =>
    new CantonPrivyError("TRANSPORT_INVALID_RESPONSE", "transport", message);
  const identityQuery =
    identityProviderId.length > 0
      ? { "identity-provider-id": identityProviderId }
      : {};

  let cachedScan: PartyScan | undefined;
  let scanInFlight: Promise<PartyScan> | undefined;
  /** Parties allocated (or confirmed) here, with when: a scan that started earlier may not hold them. */
  const allocatedHere = new Map<string, number>();
  /** Entries older than any scan that could still answer: a scan read after them holds those parties. */
  const allocationHorizon = (): number => now() - cacheMs - timeoutMs;
  const noteAllocated = (partyId: string) => {
    if (listablePartyId(partyId) === null) return;
    const horizon = allocationHorizon();
    for (const [id, at] of allocatedHere) {
      if (at < horizon) allocatedHere.delete(id);
    }
    allocatedHere.set(partyId, now());
  };

  async function scanParties(): Promise<PartyScan> {
    const startedAt = now();
    const deadline = startedAt + timeoutMs;
    const byNamespace = new Map<string, Map<string, boolean>>();
    const controller = new AbortController();
    let expire: () => void = () => undefined;
    const expired = new Promise<"expired">((resolve) => {
      expire = () => resolve("expired");
    });
    const timer = setTimeout(() => {
      expire();
      controller.abort();
    }, timeoutMs);
    const finish = (complete: boolean): PartyScan => ({
      startedAt,
      byNamespace,
      complete,
    });
    try {
      let pageToken = "";
      for (let page = 0; page < maxPages; page += 1) {
        if (page > 0 && now() >= deadline) break;
        const request = ledgerRequest(
          ledgerApi,
          {
            requestMethod: "get",
            resource: "/v2/parties",
            query: {
              pageSize,
              ...(pageToken !== "" ? { pageToken } : {}),
              ...identityQuery,
            },
          },
          "read",
          controller.signal,
        );
        // Read below when it wins; once the deadline wins, its (abort) failure is not ours to report.
        request.catch(() => undefined);
        const response = await Promise.race([request, expired]);
        if (response === "expired") break;
        const record = isRecord(response) ? response : undefined;
        const details = Array.isArray(record?.["partyDetails"])
          ? (record["partyDetails"] as unknown[])
          : null;
        const next = record?.["nextPageToken"];
        if (
          details === null ||
          (next !== undefined && typeof next !== "string")
        ) {
          throw invalidResponse(
            "The participant returned an invalid party list.",
          );
        }
        for (const detail of details) {
          if (!isRecord(detail)) continue;
          const party = detail["party"];
          // A listable party ID only, so one odd party in the store never fails every key's listing.
          if (typeof party !== "string") continue;
          const parsed = listablePartyId(party);
          if (parsed === null) continue;
          let parties = byNamespace.get(parsed.namespace);
          if (parties === undefined) {
            parties = new Map();
            byNamespace.set(parsed.namespace, parties);
          }
          parties.set(
            party,
            (parties.get(party) ?? false) || detail["isLocal"] === true,
          );
        }
        if (next === undefined || next === "") return finish(true);
        if (next === pageToken) break;
        pageToken = next;
      }
      return finish(false);
    } finally {
      clearTimeout(timer);
    }
  }

  /** The cached complete scan while it is fresh, else the scan in flight, else a new one. */
  function currentScan(): Promise<PartyScan> {
    if (cachedScan !== undefined && now() - cachedScan.startedAt < cacheMs) {
      return Promise.resolve(cachedScan);
    }
    if (scanInFlight === undefined) {
      const scan = scanParties().then((result) => {
        // An incomplete scan is never cached: the next call scans again.
        if (cacheMs > 0 && result.complete) cachedScan = result;
        return result;
      });
      scanInFlight = scan;
      const clear = (): void => {
        if (scanInFlight === scan) scanInFlight = undefined;
      };
      scan.then(clear, clear);
    }
    return scanInFlight;
  }

  async function readParticipantId(): Promise<string> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const expired = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(
          new CantonPrivyError(
            "TRANSPORT_FAILED",
            "transport",
            "The participant did not answer its id in time.",
          ),
        );
        controller.abort();
      }, PARTICIPANT_ID_TIMEOUT_MS);
    });
    try {
      // Raced, not only aborted: a transport may ignore the signal.
      const request = ledgerRequest(
        ledgerApi,
        { requestMethod: "get", resource: "/v2/parties/participant-id" },
        "read",
        controller.signal,
      );
      request.catch(() => undefined);
      const response = await Promise.race([request, expired]);
      const participantId = isRecord(response)
        ? response["participantId"]
        : undefined;
      if (!isParticipantUid(participantId)) {
        throw invalidResponse(
          "The participant returned an invalid participant id.",
        );
      }
      return participantId;
    } finally {
      clearTimeout(timer);
    }
  }

  let participant: Promise<string> | undefined;
  /** The hosting fields of generate-topology: this participant's own role, and the other hosts. */
  const topologyHosting = async (hosting: CantonPartyHosting | undefined) => {
    if (hosting === undefined) {
      return {
        localParticipantObservationOnly: false,
        confirmationThreshold: 0,
      };
    }
    const own = await port.participantId();
    const local = hosting.participants.find(
      ({ participantUid }) => participantUid === own,
    );
    if (local === undefined) {
      throw invalidInput("The hosting does not list this participant.");
    }
    const others = (permission: "CONFIRMATION" | "OBSERVATION") =>
      hosting.participants
        .filter((host) => host !== local && host.permission === permission)
        .map(({ participantUid }) => participantUid);
    return {
      localParticipantObservationOnly: local.permission === "OBSERVATION",
      otherConfirmingParticipantUids: others("CONFIRMATION"),
      observingParticipantUids: others("OBSERVATION"),
      // Always the number itself: Canton reads 0 as every confirming host.
      confirmationThreshold: hosting.confirmationThreshold,
    };
  };
  const port: Required<CantonPartyPort> = {
    participantId() {
      participant ??= readParticipantId();
      const pending = participant;
      // A failure is not kept: the next call asks again.
      pending.catch(() => {
        if (participant === pending) participant = undefined;
      });
      return pending;
    },

    async generateTopology(input) {
      const response = await ledgerRequest(
        ledgerApi,
        {
          requestMethod: "post",
          resource: "/v2/parties/external/generate-topology",
          body: {
            synchronizer: input.synchronizerId,
            partyHint: input.partyHint,
            publicKey: {
              format: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
              keyData: input.publicKeyDer,
              keySpec: "SIGNING_KEY_SPEC_EC_CURVE25519",
            },
            ...(await topologyHosting(input.hosting)),
          },
        },
        "read",
        input.signal,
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
      const hash = decodeBase64(multiHash);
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
        response = await ledgerRequest(
          ledgerApi,
          {
            requestMethod: "post",
            resource: "/v2/parties/external/allocate",
            body: {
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
          },
          "mutation",
        );
      } catch (error) {
        if (mayAlreadyExist(error)) {
          // The answer alone proves nothing: the party must be there, hosted here.
          let found: ExternalPartyLookupAnswer;
          try {
            found = await port.findParty(input);
          } catch {
            throw error;
          }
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
      if (
        input.hosting !== undefined &&
        input.hosting.participants.length > 1
      ) {
        // The participant answers as soon as it submitted the topology: the party exists only once every other host
        // accepted it. Asked once; anything but "hosted here" (a failed lookup too) is not reported as created.
        const found = await port
          .findParty(input)
          .catch((): ExternalPartyLookupAnswer => ({ exists: false }));
        if (!found.exists || found.hostedHere !== true) {
          return { outcome: "pending" };
        }
      }
      noteAllocated(input.partyId);
      return { outcome: "created" };
    },

    async findParty(input) {
      const { partyId } = input;
      if (typeof partyId !== "string" || partyId.trim() === "") {
        throw invalidInput("partyId is required.");
      }
      let response: unknown;
      try {
        response = await ledgerRequest(
          ledgerApi,
          {
            requestMethod: "get",
            resource: "/v2/parties/{party}",
            path: { party: partyId },
            query: identityQuery,
          },
          "read",
          input.signal,
        );
      } catch (error) {
        // 404, or Canton's PARTY_NOT_FOUND from a transport that gives no status (DA's `LedgerProvider`).
        if (
          isRecord(error) &&
          (error["status"] === 404 ||
            (isRecord(error["cantonError"]) &&
              error["cantonError"]["code"] === "PARTY_NOT_FOUND"))
        ) {
          return { exists: false };
        }
        throw error;
      }
      const record = isRecord(response) ? response : undefined;
      const details = Array.isArray(record?.["partyDetails"])
        ? (record["partyDetails"] as unknown[])
        : null;
      if (details === null) {
        throw invalidResponse(
          "The participant returned invalid party details.",
        );
      }
      const entry = details.find(
        (detail) => isRecord(detail) && detail["party"] === partyId,
      );
      if (!isRecord(entry)) return { exists: false };
      return { exists: true, hostedHere: entry["isLocal"] === true };
    },

    async listParties(input): Promise<ExternalPartyListAnswer> {
      const { publicKeyFingerprint, signal } = input;
      signal?.throwIfAborted();
      const scanned = currentScan().then((scan) => {
        const parties = new Map(
          scan.byNamespace.get(publicKeyFingerprint) ?? [],
        );
        const suffix = `::${publicKeyFingerprint}`;
        const horizon = allocationHorizon();
        for (const [partyId, at] of allocatedHere) {
          if (at < horizon) {
            allocatedHere.delete(partyId);
          } else if (partyId.endsWith(suffix)) {
            // Allocated here, so hosted here, whether or not this scan reached it yet.
            parties.set(partyId, true);
          }
        }
        return {
          // Sorted, so an answer never depends on the participant's page order.
          parties: [...parties]
            .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
            .map(([partyId, hostedHere]) => ({ partyId, hostedHere })),
          complete: scan.complete,
        };
      });
      if (signal === undefined) return scanned;
      // The caller's signal stops its own wait, never the shared scan.
      return new Promise<ExternalPartyListAnswer>((resolve, reject) => {
        const onAbort = () =>
          reject(
            new CantonPrivyError(
              "TRANSPORT_FAILED",
              "transport",
              "The party listing was aborted.",
            ),
          );
        signal.addEventListener("abort", onAbort, { once: true });
        // An abort raised while the scan was starting fired before the listener existed.
        if (signal.aborted) onAbort();
        scanned.then(
          (answer) => {
            signal.removeEventListener("abort", onAbort);
            resolve(answer);
          },
          (error: unknown) => {
            signal.removeEventListener("abort", onAbort);
            reject(error);
          },
        );
      });
    },
  };
  return port;
}

/**
 * An allocation failure that may mean the party already exists, to be confirmed by a lookup: a Canton
 * `…ALREADY_EXISTS` error (HTTP 409), or `INVALID_ARGUMENT` (HTTP 400), which is what the participant answers for an
 * external party that exists (Canton's `ApiPartyManagementService.allocateExternalParty` turns the topology manager's
 * `EXTERNAL_PARTY_ALREADY_EXISTS` into `INVALID_ARGUMENT`, and the built-in transport keeps no cause text to tell it
 * apart). No status is accepted too, from a transport that keeps none.
 */
function mayAlreadyExist(error: unknown): boolean {
  if (!isRecord(error)) return false;
  const status = error["status"];
  const cantonError = error["cantonError"];
  const code = isRecord(cantonError) ? cantonError["code"] : undefined;
  if (typeof code !== "string") return false;
  if (/(?:^|_)ALREADY_EXISTS$/u.test(code)) {
    return status === 409 || status === undefined;
  }
  return (
    code === "INVALID_ARGUMENT" && (status === 400 || status === undefined)
  );
}

/**
 * `value` parsed as a party ID a listing may answer: a Daml-LF party `hint::namespace` (canton-protocol's
 * `parsePartyId`) without surrounding whitespace. Null for anything else.
 */
function listablePartyId(value: unknown): ReturnType<typeof parsePartyId> {
  if (typeof value !== "string" || value.trim() !== value) return null;
  return parsePartyId(value);
}

/** A party listing's bound: `value`, else its default. Out of range is refused, named as `label`. */
export function boundedListing(
  value: number | undefined,
  bound: keyof typeof PARTY_LISTING_BOUNDS,
  label: string,
): number {
  const { fallback, min, max } = PARTY_LISTING_BOUNDS[bound];
  const resolved = value ?? fallback;
  if (!Number.isSafeInteger(resolved) || resolved < min || resolved > max) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} must be an integer from ${String(min)} to ${String(max)}.`,
    );
  }
  return resolved;
}

/** A participant's base64 field as bytes; unreadable is empty (the caller refuses it as an invalid answer). */
function decodeBase64(value: string): Uint8Array {
  try {
    return base64ToBytes(value);
  } catch {
    return new Uint8Array();
  }
}
