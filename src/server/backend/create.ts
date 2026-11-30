/** The CIP-0103 backend: what the browser provider's `prepare`, `execute` and `ledgerApi` calls reach. */

import { CantonPrivyError } from "../../core/errors.js";
import { deriveCantonPrivyStableId } from "../../core/privy-keys.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
} from "../../internal/cip103.js";
import {
  type CantonPrivyOperationIssuer,
  createCantonPrivyOperationIssuer,
} from "../../internal/issuer.js";
import { DEFAULT_PREPARED_TTL_MS } from "../../internal/lifetime.js";
import { tokenStandardPolicy } from "../../internal/rules.js";
import { HASHING_SCHEMES } from "../ledger-shared.js";
import type { BackendContext } from "./context.js";
import { createHandle } from "./dispatch.js";
import { DEFAULT_MAX_PAGE_SIZE, MIN_MAX_PAGE_SIZE } from "./ledger-api.js";
import {
  type CantonPrivyBackendOptions,
  DEDUPLICATION_MARGIN_MS,
  ORGANIZATION_MAX_TTL_MS,
  ORGANIZATION_PARTY_MAX_TTL_MS,
  type CantonPrivyBackend,
} from "./options.js";
import type { CantonHashingScheme } from "./ports.js";
import { createInMemoryCantonPrivyReplayStore } from "./replay-store.js";

/**
 * The server half of every provider, for both wallet kinds: mount `handle` on one POST route, after authenticating
 * the caller (a `user` provider reaches it over HTTP); a `server` provider calls it in-process with its
 * own `auth`, so both kinds pass the same checks.
 *
 * Every call is pinned to the account the caller claimed and `resolveAccount` confirmed: `prepare` acts as that party
 * only, `execute` accepts only that party's own prepared operations (once, through the replay store), `ledgerApi`
 * forwards only ledger-end and active-contract reads filtered to that party, and `prepareParty` / `allocateParty`
 * (with `onboarding`) create only that party. `allocateParty` is not claimed in the replay store: a repeat of the same
 * signed topology reaches `allocate` again, which must report the existing party as `already-existed`. The exception
 * is an organization's party proposal (`organization: true`), claimed once per proposal, so a rejected or expired
 * proposal is never allocated and an approved one is allocated at most once.
 *
 * Prepared operations are bound with an HMAC-SHA256 token over `secret`, so any instance holding it can verify a
 * submission.
 */
export async function createCantonPrivyBackend<TAuth>(
  options: CantonPrivyBackendOptions<TAuth>,
): Promise<CantonPrivyBackend<TAuth>> {
  const invalidOption = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const replayStore =
    options.replayStore ?? createInMemoryCantonPrivyReplayStore();
  if (
    !isRecord(replayStore) ||
    typeof replayStore.claim !== "function" ||
    (replayStore.isClaimed !== undefined &&
      typeof replayStore.isClaimed !== "function")
  ) {
    throw invalidOption("replayStore must be a CantonPrivyReplayStore.");
  }
  if (
    !isRecord(options.ledger) ||
    typeof options.ledger.prepareSubmission !== "function" ||
    typeof options.ledger.executeSubmissionAndWait !== "function" ||
    typeof options.ledger.read !== "function"
  ) {
    throw invalidOption("ledger must implement CantonLedgerPort.");
  }
  if (typeof options.resolveAccount !== "function") {
    throw invalidOption("resolveAccount is required.");
  }
  // Only an absent option takes the default: null (or any other non-scheme) is refused, never read as V2.
  const hashingSchemeVersion: CantonHashingScheme =
    options.hashingSchemeVersion === undefined
      ? "HASHING_SCHEME_VERSION_V2"
      : options.hashingSchemeVersion;
  if (!HASHING_SCHEMES.includes(hashingSchemeVersion)) {
    throw invalidOption(
      "hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2 or HASHING_SCHEME_VERSION_V3.",
    );
  }
  if (
    options.authorizeCommand !== undefined &&
    typeof options.authorizeCommand !== "function"
  ) {
    throw invalidOption("authorizeCommand must be a function.");
  }
  if (options.tokenWallet !== undefined) {
    // `tokenWallet` configures the default policy only: with `authorizeCommand` it would be silently unused, so an
    // app that set both to narrow burns would get the wider rule without knowing.
    if (options.authorizeCommand !== undefined) {
      throw invalidOption(
        "tokenWallet configures the default token-wallet policy and cannot be combined with authorizeCommand.",
      );
    }
    if (
      !isRecord(options.tokenWallet) ||
      !hasOnlyKeys(options.tokenWallet, ["burn"])
    ) {
      throw invalidOption("tokenWallet must be an object with only burn.");
    }
  }
  if (
    options.authorize !== undefined &&
    typeof options.authorize !== "function"
  ) {
    throw invalidOption("authorize must be a function.");
  }
  if (options.onError !== undefined && typeof options.onError !== "function") {
    throw invalidOption("onError must be a function.");
  }
  if (
    options.subjectOf !== undefined &&
    typeof options.subjectOf !== "function"
  ) {
    throw invalidOption("subjectOf must be a function.");
  }
  if (options.synchronizerId === undefined) {
    if (typeof options.ledger.connectedSynchronizers !== "function") {
      throw invalidOption(
        "synchronizerId is required unless the ledger implements connectedSynchronizers.",
      );
    }
  } else if (
    typeof options.synchronizerId !== "function" &&
    !isBoundedIdentifier(options.synchronizerId)
  ) {
    throw invalidOption("synchronizerId is invalid.");
  }
  const onboarding = options.onboarding;
  if (
    onboarding !== undefined &&
    (!isRecord(onboarding) ||
      !isRecord(onboarding.ledger) ||
      typeof onboarding.ledger.participantId !== "function" ||
      typeof onboarding.ledger.generateTopology !== "function" ||
      typeof onboarding.ledger.allocate !== "function" ||
      typeof onboarding.ledger.findParty !== "function" ||
      typeof onboarding.ledger.listParties !== "function" ||
      typeof onboarding.authorizeParty !== "function" ||
      (onboarding.allocate !== undefined &&
        typeof onboarding.allocate !== "function") ||
      (onboarding.onAllocated !== undefined &&
        typeof onboarding.onAllocated !== "function"))
  ) {
    throw invalidOption(
      "onboarding must be { ledger: CantonPartyPort, authorizeParty, allocate?, onAllocated? }.",
    );
  }
  const organization = options.organization;
  if (
    organization !== undefined &&
    (!isRecord(organization) ||
      !hasOnlyKeys(organization, [
        "authorizeActor",
        "keyQuorum",
        "maxTtlMs",
        "maxPartyTtlMs",
      ]) ||
      typeof organization.authorizeActor !== "function" ||
      typeof organization.keyQuorum !== "function")
  ) {
    throw invalidOption(
      "organization must be { authorizeActor, keyQuorum, maxTtlMs?, maxPartyTtlMs? }.",
    );
  }
  if (organization !== undefined && options.replayStore === undefined) {
    // An organization's unsigned outcomes rest on the replay claim, so the store must be the one every instance uses.
    throw invalidOption(
      "organization needs replayStore: one durable store shared by every instance (createInMemoryCantonPrivyReplayStore() for a single long-lived instance only).",
    );
  }
  const organizationMaxTtlMs =
    organization?.maxTtlMs ?? ORGANIZATION_MAX_TTL_MS;
  if (
    !Number.isSafeInteger(organizationMaxTtlMs) ||
    organizationMaxTtlMs < 15 * 60_000 ||
    organizationMaxTtlMs > ORGANIZATION_MAX_TTL_MS
  ) {
    throw invalidOption(
      "organization.maxTtlMs must be between 15 minutes and 24 hours.",
    );
  }
  const organizationPartyMaxTtlMs =
    organization?.maxPartyTtlMs ?? ORGANIZATION_PARTY_MAX_TTL_MS;
  if (
    !Number.isSafeInteger(organizationPartyMaxTtlMs) ||
    organizationPartyMaxTtlMs < 15 * 60_000 ||
    organizationPartyMaxTtlMs > ORGANIZATION_PARTY_MAX_TTL_MS
  ) {
    throw invalidOption(
      "organization.maxPartyTtlMs must be between 15 minutes and 7 days.",
    );
  }
  const maxPageSize = options.maxPageSize ?? DEFAULT_MAX_PAGE_SIZE;
  if (
    !Number.isSafeInteger(maxPageSize) ||
    maxPageSize < MIN_MAX_PAGE_SIZE ||
    maxPageSize > 100_000
  ) {
    throw invalidOption("maxPageSize must be an integer from 200 to 100000.");
  }
  const issuer: CantonPrivyOperationIssuer =
    await createCantonPrivyOperationIssuer({
      audience: options.audience,
      secret: options.secret,
      replayStore,
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      // An organization operation may ask for up to organization.maxTtlMs; any other lives exactly `ttlMs`.
      ...(organization !== undefined
        ? {
            maxTtlMs: Math.max(
              options.ttlMs ?? DEFAULT_PREPARED_TTL_MS,
              organizationMaxTtlMs,
            ),
          }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  // Verifies `allocateParty` submissions with every check but the permanent replay claim. A repeated party topology is
  // harmless: the ledger's allocation of the same party is idempotent (`allocate` reports `already-existed`), and the
  // same topology may well get the same multi-hash, so the same operation ID. A claim would refuse that retry
  // (-32002 again) before it reached the ledger, so a client could never learn its lost allocation's outcome.
  // Transactions keep their claim: `execute` verifies with `issuer`.
  const topologyIssuer: CantonPrivyOperationIssuer =
    await createCantonPrivyOperationIssuer({
      audience: options.audience,
      secret: options.secret,
      replayStore: { claim: async () => true },
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  // An organization's party proposal: verified with every check and claimed in the replay store, like a transaction,
  // so a closed (rejected or expired) proposal can never be allocated and a proposal is allocated at most once. Its claim
  // key is the proposal's own (operation, request and issuance), because every proposal of the same party has the same
  // topology, so the same operation ID: closing one proposal must not stop the organization from proposing again.
  const organizationPartyIssuer: CantonPrivyOperationIssuer =
    await createCantonPrivyOperationIssuer({
      audience: options.audience,
      secret: options.secret,
      replayStore,
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      // A party proposal may ask for up to organization.maxPartyTtlMs (and never less than the backend's `ttlMs`).
      maxTtlMs: Math.max(
        options.ttlMs ?? DEFAULT_PREPARED_TTL_MS,
        organizationPartyMaxTtlMs,
      ),
      claimKey: (operation) =>
        deriveCantonPrivyStableId("organization_party_proposal", [
          operation.operationId,
          operation.requestId,
          operation.issuedAt,
        ]),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  const { ledger } = options;
  const now = options.now ?? Date.now;
  const ttlMs = options.ttlMs ?? DEFAULT_PREPARED_TTL_MS;
  /**
   * The deduplication period of one execute: the longer of this instance's `ttlMs` and the verified operation's own
   * lifetime (`expiresAt - issuedAt`, at most 24 hours: another instance with a longer TTL may have prepared it, and
   * an organization operation may ask for up to `organization.maxTtlMs`), plus the skew margin. A replay anywhere
   * inside the operation's life is therefore always inside the window.
   */
  const deduplicationPeriodFor = (operation: {
    readonly issuedAt: string;
    readonly expiresAt: string;
  }): number => {
    const lifetime =
      Date.parse(operation.expiresAt) - Date.parse(operation.issuedAt);
    return (
      Math.max(ttlMs, Number.isFinite(lifetime) ? lifetime : 0) +
      DEDUPLICATION_MARGIN_MS
    );
  };
  const authorizeCommand =
    options.authorizeCommand ??
    tokenStandardPolicy({
      ledger,
      ...(options.tokenWallet?.burn !== undefined
        ? { burn: options.tokenWallet.burn }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  /** What threw behind an error the backend answers, for `onError`. */
  const causes = new WeakMap<CantonProviderError, unknown>();
  const fail = (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
    cause?: unknown,
  ) => {
    const error = new CantonProviderError(code, message, data);
    if (cause !== undefined) causes.set(error, cause);
    return error;
  };
  const badParams = (message: string) => fail(CODES.invalidParams, message);
  const unauthorized = (
    message = "The caller does not own this account.",
    cause?: unknown,
  ) => fail(CODES.unauthorized, message, undefined, cause);
  const ctx: BackendContext<TAuth> = {
    replayStore,
    hashingSchemeVersion,
    onboarding,
    organization,
    organizationMaxTtlMs,
    organizationPartyMaxTtlMs,
    maxPageSize,
    issuer,
    topologyIssuer,
    organizationPartyIssuer,
    ledger,
    now,
    ttlMs,
    deduplicationPeriodFor,
    authorizeCommand,
    causes,
    fail,
    badParams,
    unauthorized,
    options,
    synchronizerCache: { connected: undefined },
  };
  return { handle: createHandle(ctx) };
}
