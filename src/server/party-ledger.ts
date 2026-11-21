/**
 * A ready party-onboarding port over `@fairmint/canton-node-sdk`'s Ledger JSON API client. Server only; re-exported by
 * `@fairmint/canton-privy-sdk/server`.
 */
import { CantonPrivyError, base64ToBytes } from "../index.js";
import { isRecord } from "../internal/cip103.js";
import { classifyLedgerFailure } from "../internal/ledger-errors.js";
import { bytesToHex } from "../internal/provider.js";
import type {
  CantonPrivyNodeSdkLedgerClient,
  CantonPrivyNodeSdkRequestConfig,
  CantonPrivyPartyLedger,
} from "../server.js";

/** A POST that only reads (generate-topology): node-sdk may retry it. */
const READ_REQUEST = Object.freeze({ requestSemantics: "read" as const });
const CONFIG: CantonPrivyNodeSdkRequestConfig = Object.freeze({
  contentType: "application/json",
  includeBearerToken: true,
});

/**
 * The backend's {@link CantonPrivyPartyLedger} over `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient`, ready to use:
 *
 * - `generateTopology` posts `/v2/parties/external/generate-topology` for the party's Ed25519 key (DER SPKI) and
 *   checks the participant answered for the same party and key; the multi-hash comes back as hex.
 * - `allocate` posts `/v2/parties/external/allocate` with the signed multi-hash, as a mutation (never retried). A 409
 *   `ALREADY_EXISTS` is confirmed with `findParty`: the party is then `already-existed`, else the error is rethrown.
 *   A non-empty `userId` is sent with it, so the participant grants that user `CanActAs` on the new party (Canton
 *   grants no rights when it is empty, its default).
 * - `findParty` reads `/v2/parties/{party}`: 404 is not found; otherwise the party exists when the participant lists it,
 *   and `hostedHere` is its `isLocal`.
 *
 * The client's own errors pass through for the backend to classify.
 */
export function createNodeSdkPartyLedger(options: {
  readonly ledgerClient: CantonPrivyNodeSdkLedgerClient;
  /** The identity provider the party is allocated under. Defaults to "" (the participant's default). */
  readonly identityProviderId?: string;
  /**
   * The participant user that gets `CanActAs` on each newly allocated party: the user that prepares and executes its
   * transactions (`createCantonPrivyServer` passes its `userId`). Omitted or "" grants no rights, Canton's default.
   * Only a new allocation grants it: a party that already existed keeps the rights it has.
   */
  readonly userId?: string;
}): Required<CantonPrivyPartyLedger> {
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
  // Normalized like createNodeSdkCip103Ledger's userId, so CanActAs goes to the same user that prepares and executes.
  const userId = rawUserId.trim();
  if (userId.length > 512 || /[\r\n]/u.test(userId)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "userId is invalid.",
    );
  }
  const url = (path: string) => `${ledgerClient.getApiUrl()}${path}`;
  const invalidResponse = (message: string) =>
    new CantonPrivyError("TRANSPORT_INVALID_RESPONSE", "transport", message);

  const port: Required<CantonPrivyPartyLedger> = {
    async generateTopology(input) {
      const response = await ledgerClient.makePostRequest<unknown>(
        url("/v2/parties/external/generate-topology"),
        {
          synchronizer: input.synchronizerId,
          partyHint: input.partyHint,
          publicKey: {
            format: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
            keyData: input.publicKeyBase64,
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
      return { outcome: "created" };
    },

    async findParty(input) {
      let response: unknown;
      try {
        // Same identity provider as allocate, as node-sdk's GetPartyDetails sends it.
        const query =
          identityProviderId.length > 0
            ? `?${new URLSearchParams({ "identity-provider-id": identityProviderId }).toString()}`
            : "";
        response = await ledgerClient.makeGetRequest<unknown>(
          url(`/v2/parties/${encodeURIComponent(input.partyId)}${query}`),
          CONFIG,
        );
      } catch (error) {
        if (classifyLedgerFailure(error).status === 404) {
          return { exists: false };
        }
        throw error;
      }
      const details =
        isRecord(response) && Array.isArray(response["partyDetails"])
          ? (response["partyDetails"] as unknown[])
          : null;
      if (details === null) {
        throw invalidResponse(
          "The participant returned invalid party details.",
        );
      }
      const entry = details.find(
        (detail) => isRecord(detail) && detail["party"] === input.partyId,
      );
      if (!isRecord(entry)) return { exists: false };
      return { exists: true, hostedHere: entry["isLocal"] === true };
    },
  };
  return port;
}
