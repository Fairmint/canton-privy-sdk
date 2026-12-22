/**
 * `createCantonPrivyServer`: the one server constructor. It validates the options, builds the backend context, and
 * returns the RPC (`handle`, `call`) and the server-side wallet facades.
 */

import { CantonPrivyError } from "../../core/errors.js";
import { MAX_EXTERNAL_CALL_ID_LENGTH } from "../../core/wire.js";
import type { CantonPrivyPolicy } from "../../core/policy-types.js";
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
import { readPartyHosting } from "../../internal/party-hosting.js";
import { tokenStandardPolicy } from "../../internal/rules.js";
import {
  type BuiltInPartyPortOptions,
  PARTY_LISTING_BOUNDS,
  boundedListing,
  createBuiltInPartyPort,
} from "../ledger/party-directory.js";
import { createBuiltInLedgerPort } from "../ledger/ports.js";
import { HASHING_SCHEMES, validateRequiredString } from "../ledger-shared.js";
import { createServerWalletFacade } from "../managed/facade.js";
import { createOrganizationFacade } from "../organization/facade.js";
import { createServerRpc } from "../handler.js";
import type {
  BackendContext,
  OrganizationSupport,
  PartyOnboarding,
} from "./context.js";
import { DEFAULT_MAX_PAGE_SIZE, MIN_MAX_PAGE_SIZE } from "./ledger-api.js";
import {
  type CantonPrivyServer,
  type CantonPrivyServerErrorEvent,
  type CantonPrivyServerOptions,
  DEDUPLICATION_MARGIN_MS,
  ORGANIZATION_MAX_TTL_MS,
  ORGANIZATION_PARTY_MAX_TTL_MS,
} from "./options.js";
import type {
  CantonHashingScheme,
  CantonLedgerPort,
  CantonPartyPort,
} from "./ports.js";
import { createInMemoryCantonPrivyReplayStore } from "./replay-store.js";

const NETWORK_ID_PATTERN = /^canton:[A-Za-z0-9_-]{1,32}$/u;

/**
 * The app's server: the CIP-0103 backend every provider reaches, party onboarding, and the server-side wallets, behind
 * one policy (`policy`: writes → account → party / organization → commands, deny by default).
 *
 * It reaches the participant through `ledgerApi` as `userId`: DA's `LedgerProvider`, `createLedgerApiFetch`, or any
 * client with the same `request` method, over which it builds its ledger and party ports (`ledger` and `parties`
 * replace them).
 *
 * - `handle(request, { caller? })` serves one route: `GET` answers the configuration a browser needs (`protocol`,
 *   `version`, `audience`, `networkId`, `onboarding`) to an authenticated caller; `POST` takes one wire call, checked
 *   in this order: body size (413), JSON content type (415), JSON (400), a known operation (404, before
 *   authentication), `authenticate` or the given `caller` (401), the caller's rate limit (429), `policy.writes`, then
 *   the backend. Every refusal it answers itself carries `data.submitted: false`.
 * - `call(body, caller)` is the same RPC for an app that runs its own transport: `policy.writes` and the rest of the
 *   policy apply; the HTTP checks and the rate limit do not.
 * - `serverWallet(spec)` and `organization(spec)` act in process for the app's own code (the server's `privy` option
 *   supplies Privy's API); `policy.writes` is not asked, the rest of the policy is.
 *
 * Every call is pinned to the account the caller claimed and `policy.account` confirmed: `prepare` acts as that party
 * only, `execute` accepts only that party's own prepared operations (once, through the replay store), `ledgerApi`
 * forwards only the ledger-end, active-contract and `/v2/updates` reads, filtered to that party, and `prepareParty` /
 * `allocateParty` (with `parties`) create only that party. Prepared operations are bound with an HMAC-SHA256 token over `secret`, so
 * any instance holding it can verify a submission. The SDK never logs: `onError` gets the op, party, subject, code,
 * message, category, Canton error ID, status and cause, never the request, a binding token, a signature or the secret.
 *
 * The defaults are per instance: the replay store and the rate limiter live in this process's memory. On several
 * instances, pass a shared `replayStore` (or rely on the ledger's deduplication, which the ledger port forwards) and a
 * shared `limits.limiter`.
 */
export async function createCantonPrivyServer<TCaller>(
  options: CantonPrivyServerOptions<TCaller>,
): Promise<CantonPrivyServer<TCaller>> {
  const invalidOption = (message: string): CantonPrivyError =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(options)) {
    throw invalidOption(
      "createCantonPrivyServer takes an options object: audience, networkId, secret, policy and ledgerApi (or ledger).",
    );
  }
  const replayStore =
    options.replayStore ?? createInMemoryCantonPrivyReplayStore();
  if (
    !isRecord(replayStore) ||
    typeof replayStore.claim !== "function" ||
    (replayStore.isClaimed !== undefined &&
      typeof replayStore.isClaimed !== "function") ||
    (replayStore.shared !== undefined && replayStore.shared !== true)
  ) {
    throw invalidOption("replayStore must be a CantonPrivyReplayStore.");
  }
  const { ledger, parties } = resolvePorts(options, invalidOption);
  if (options.partyHosting !== undefined && parties === undefined) {
    throw invalidOption(
      "partyHosting is for the parties the server creates, and party onboarding is off.",
    );
  }
  const partyHosting =
    options.partyHosting === undefined
      ? undefined
      : readPartyHosting(options.partyHosting);
  const policy = validatePolicy(options.policy, invalidOption);
  const networkId = options.networkId;
  if (typeof networkId !== "string" || !NETWORK_ID_PATTERN.test(networkId)) {
    throw invalidOption(
      "networkId must be canton:<name>, for example canton:devnet.",
    );
  }
  if (
    options.authenticate !== undefined &&
    typeof options.authenticate !== "function"
  ) {
    throw invalidOption("authenticate must be a function.");
  }
  if (options.privy !== undefined && !isRecord(options.privy)) {
    throw invalidOption("privy must be a CantonPrivyServerWalletAdapter.");
  }
  // Only an absent option takes the default: null (or any other non-scheme) is refused, never read as the default.
  const hashingSchemeVersion: CantonHashingScheme =
    options.hashingSchemeVersion === undefined
      ? "HASHING_SCHEME_VERSION_V3"
      : options.hashingSchemeVersion;
  if (!HASHING_SCHEMES.includes(hashingSchemeVersion)) {
    throw invalidOption(
      "hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2, HASHING_SCHEME_VERSION_V3 or HASHING_SCHEME_VERSION_V4.",
    );
  }
  const externalCallExtensions = readExternalCallsOption(
    options.externalCalls,
    invalidOption,
  );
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
    if (typeof ledger.connectedSynchronizers !== "function") {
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
  const partyPolicy = policy.party;
  const onboarding: PartyOnboarding<TCaller> | undefined =
    parties === undefined
      ? undefined
      : {
          ledger: parties,
          // The backend already holds the party to the caller's own key (its namespace is the key's fingerprint, and
          // policy.account tied the key to the caller), so by default any caller may create its own party.
          allow: (input) =>
            partyPolicy?.allow === undefined ? true : partyPolicy.allow(input),
          ...(partyPolicy?.allocate !== undefined
            ? {
                allocate: (
                  input: Parameters<
                    NonNullable<PartyOnboarding<TCaller>["allocate"]>
                  >[0],
                ) => partyPolicy.allocate?.(input),
              }
            : {}),
          ...(partyPolicy?.onAllocated !== undefined
            ? {
                onAllocated: (
                  event: Parameters<
                    NonNullable<PartyOnboarding<TCaller>["onAllocated"]>
                  >[0],
                ) => partyPolicy.onAllocated?.(event),
              }
            : {}),
        };
  const organizationOptions = options.organization;
  if (
    organizationOptions !== undefined &&
    (!isRecord(organizationOptions) ||
      !hasOnlyKeys(organizationOptions, [
        "keyQuorum",
        "maxTtlMs",
        "maxPartyTtlMs",
      ]) ||
      typeof organizationOptions.keyQuorum !== "function")
  ) {
    throw invalidOption(
      "organization must be { keyQuorum, maxTtlMs?, maxPartyTtlMs? }.",
    );
  }
  const organizationPolicy = policy.organization;
  if (
    organizationOptions !== undefined &&
    typeof organizationPolicy?.actor !== "function"
  ) {
    throw invalidOption(
      "organization needs policy.organization.actor: who may act for an organization.",
    );
  }
  const organization: OrganizationSupport<TCaller> | undefined =
    organizationOptions === undefined
      ? undefined
      : {
          ...organizationOptions,
          keyQuorum: (input) => organizationOptions.keyQuorum(input),
          actor: (input) =>
            organizationPolicy?.actor === undefined
              ? false
              : organizationPolicy.actor(input),
        };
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
      "organization.maxPartyTtlMs must be between 15 minutes and 72 hours (Privy's longest intent expiry).",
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
  // One set for all three issuers: `secret` signs, `previousSecrets` only verify.
  const secrets = {
    secret: options.secret,
    ...(options.previousSecrets !== undefined
      ? { previousSecrets: options.previousSecrets }
      : {}),
  };
  const issuer: CantonPrivyOperationIssuer =
    await createCantonPrivyOperationIssuer({
      audience: options.audience,
      ...secrets,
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
      ...secrets,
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
      ...secrets,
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
  const commandPolicy =
    policy.commands ??
    tokenStandardPolicy<TCaller>(
      options.now !== undefined ? { now: options.now } : {},
    );
  const subjectOf = (caller: TCaller): string | undefined => {
    let value: unknown;
    try {
      value =
        options.subjectOf !== undefined
          ? options.subjectOf(caller)
          : isRecord(caller)
            ? caller["subject"]
            : undefined;
    } catch {
      value = undefined;
    }
    return typeof value === "string" ? value : undefined;
  };
  const emit = (event: CantonPrivyServerErrorEvent): void => {
    const { onError } = options;
    if (!onError) return;
    try {
      const returned: unknown = onError(Object.freeze({ ...event }));
      // An async hook's rejection must not become an unhandled rejection, and the answer does not wait for it.
      if (isRecord(returned) || typeof returned === "function") {
        const then = (returned as { then?: unknown }).then;
        if (typeof then === "function") {
          try {
            (
              then as (a: unknown, b: (reason: unknown) => void) => unknown
            ).call(returned, undefined, () => undefined);
          } catch {
            // A thenable that throws is the app's problem, not the answer's.
          }
        }
      }
    } catch {
      // The app's logging must not change the answer.
    }
  };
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
  const ctx: BackendContext<TCaller> = {
    replayStore,
    hashingSchemeVersion,
    externalCallExtensions,
    onboarding,
    partyHosting,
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
    commandPolicy,
    subjectOf,
    emit,
    causes,
    fail,
    badParams,
    unauthorized,
    options,
    synchronizerCache: new Map(),
  };
  const rpc = createServerRpc(ctx);
  const server: CantonPrivyServer<TCaller> = {
    handle: rpc.handle,
    call: rpc.call,
    serverWallet: (spec) => createServerWalletFacade(ctx, spec),
    organization: (spec) => createOrganizationFacade(ctx, spec),
  };
  const frozen = Object.freeze(server);
  serverContexts.set(frozen, ctx);
  return frozen;
}

/** Each server's context, for the SDK's own in-process helpers and the test suites. */
const serverContexts = new WeakMap<object, object>();

/** The context of a server `createCantonPrivyServer` made, or `INVALID_SIGNING_REQUEST`. */
export function serverContextOf<TCaller>(
  server: CantonPrivyServer<TCaller>,
): BackendContext<TCaller> {
  const ctx =
    typeof server === "object" && server !== null
      ? serverContexts.get(server)
      : undefined;
  if (ctx === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "server must be a server createCantonPrivyServer made.",
    );
  }
  return ctx as BackendContext<TCaller>;
}

/** `policy`, checked: `writes` and `account` functions, and the optional groups with only their own hooks. */
function validatePolicy<TCaller>(
  policy: CantonPrivyPolicy<TCaller>,
  invalid: (message: string) => CantonPrivyError,
): CantonPrivyPolicy<TCaller> {
  if (
    !isRecord(policy) ||
    !hasOnlyKeys(policy, [
      "writes",
      "account",
      "commands",
      "party",
      "organization",
    ])
  ) {
    throw invalid(
      "policy must be { writes, account, commands?, party?, organization? }.",
    );
  }
  if (typeof policy.writes !== "function") {
    throw invalid("policy.writes must be a function (deny by default).");
  }
  if (typeof policy.account !== "function") {
    throw invalid("policy.account must be a function.");
  }
  if (
    policy.commands !== undefined &&
    (!isRecord(policy.commands) || typeof policy.commands.check !== "function")
  ) {
    throw invalid("policy.commands must be a CantonPrivyCommandPolicy.");
  }
  const hooks = (
    group: unknown,
    keys: readonly string[],
    label: string,
  ): void => {
    if (group === undefined) return;
    if (
      !isRecord(group) ||
      !hasOnlyKeys(group, keys) ||
      keys.some(
        (key) => group[key] !== undefined && typeof group[key] !== "function",
      )
    ) {
      throw invalid(`${label} takes only the functions ${keys.join(", ")}.`);
    }
  };
  hooks(policy.party, ["allow", "allocate", "onAllocated"], "policy.party");
  hooks(policy.organization, ["actor"], "policy.organization");
  return policy;
}

/**
 * The ledger and party ports: each given one, else the built-in one over `ledgerApi` as `userId`. `ledgerApi` is
 * required unless `ledger` is given, and refused when both ports are given (it would serve nothing). `parties: false`
 * turns onboarding off; without `ledgerApi` and `parties` it is off too.
 */
function resolvePorts<TCaller>(
  options: CantonPrivyServerOptions<TCaller>,
  invalidOption: (message: string) => CantonPrivyError,
): { readonly ledger: CantonLedgerPort; readonly parties?: CantonPartyPort } {
  const given = options.ledger;
  if (
    given !== undefined &&
    (!isRecord(given) ||
      typeof given.prepareSubmission !== "function" ||
      typeof given.executeSubmissionAndWait !== "function" ||
      typeof given.read !== "function")
  ) {
    throw invalidOption("ledger must implement CantonLedgerPort.");
  }
  const givenParties = options.parties;
  if (
    givenParties !== undefined &&
    givenParties !== false &&
    (!isRecord(givenParties) ||
      typeof givenParties.participantId !== "function" ||
      typeof givenParties.generateTopology !== "function" ||
      typeof givenParties.allocate !== "function" ||
      typeof givenParties.findParty !== "function" ||
      typeof givenParties.listParties !== "function")
  ) {
    throw invalidOption("parties must implement CantonPartyPort.");
  }
  const { ledgerApi } = options;
  if (ledgerApi === undefined) {
    if (
      options.userId !== undefined ||
      options.identityProviderId !== undefined ||
      options.partyListing !== undefined
    ) {
      throw invalidOption(
        "userId, identityProviderId and partyListing go with ledgerApi.",
      );
    }
    if (given === undefined) {
      throw invalidOption(
        "ledgerApi is required (DA's LedgerProvider, createLedgerApiFetch, or any client with its request method).",
      );
    }
    return givenParties === undefined || givenParties === false
      ? { ledger: given }
      : { ledger: given, parties: givenParties };
  }
  if (!isRecord(ledgerApi) || typeof ledgerApi.request !== "function") {
    throw invalidOption(
      "ledgerApi must have a request method (CantonLedgerApi).",
    );
  }
  if (given !== undefined && givenParties !== undefined) {
    throw invalidOption(
      "ledgerApi is not used when both ledger and parties are given: leave it out.",
    );
  }
  if (options.partyListing !== undefined && givenParties !== undefined) {
    throw invalidOption(
      "partyListing bounds the built-in party port: leave it out when parties is given.",
    );
  }
  const partyListing = readPartyListingOption(
    options.partyListing,
    invalidOption,
  );
  const userId = validateRequiredString(options.userId, "userId");
  const identityProviderId = options.identityProviderId ?? "";
  if (
    typeof identityProviderId !== "string" ||
    identityProviderId.length > 512 ||
    identityProviderId.trim() !== identityProviderId ||
    /[\r\n]/u.test(identityProviderId)
  ) {
    throw invalidOption("identityProviderId is invalid.");
  }
  const ledger =
    given ??
    createBuiltInLedgerPort({
      ledgerApi,
      userId,
      ...(identityProviderId !== "" ? { identityProviderId } : {}),
    });
  if (givenParties === false) return { ledger };
  return {
    ledger,
    parties:
      givenParties ??
      createBuiltInPartyPort({
        ledgerApi,
        userId,
        ...(identityProviderId !== "" ? { identityProviderId } : {}),
        ...partyListing,
      }),
  };
}

/** `partyListing`, checked, as the built-in party port's own options. */
function readPartyListingOption(
  given: unknown,
  invalidOption: (message: string) => CantonPrivyError,
): Pick<
  BuiltInPartyPortOptions,
  "listPageSize" | "listMaxPages" | "listTimeoutMs" | "listCacheMs"
> {
  if (given === undefined) return {};
  if (
    !isRecord(given) ||
    !hasOnlyKeys(given, ["pageSize", "maxPages", "timeoutMs", "cacheMs"])
  ) {
    throw invalidOption(
      "partyListing takes { pageSize?, maxPages?, timeoutMs?, cacheMs? }.",
    );
  }
  const bound = (key: keyof typeof PARTY_LISTING_BOUNDS) =>
    boundedListing(
      given[key] as number | undefined,
      key,
      `partyListing.${key}`,
    );
  return {
    listPageSize: bound("pageSize"),
    listMaxPages: bound("maxPages"),
    listTimeoutMs: bound("timeoutMs"),
    listCacheMs: bound("cacheMs"),
  };
}

/**
 * `externalCalls` as the extensions a transaction may call: undefined (omitted) allows every call, `"refuse"` none,
 * `{ allowExtensions }` the extension IDs it lists. Anything else is an invalid option.
 */
function readExternalCallsOption(
  given: unknown,
  invalidOption: (message: string) => CantonPrivyError,
): ReadonlySet<string> | undefined {
  if (given === undefined) return undefined;
  if (given === "refuse") return new Set();
  const allowed = isRecord(given) ? given["allowExtensions"] : undefined;
  if (
    !isRecord(given) ||
    Object.keys(given).some((key) => key !== "allowExtensions") ||
    !Array.isArray(allowed) ||
    !allowed.every(
      (id) =>
        typeof id === "string" &&
        id.length > 0 &&
        id.length <= MAX_EXTERNAL_CALL_ID_LENGTH,
    )
  ) {
    throw invalidOption(
      `externalCalls must be "refuse" or { allowExtensions }, a list of extension IDs of 1 to ${String(MAX_EXTERNAL_CALL_ID_LENGTH)} characters.`,
    );
  }
  return new Set(allowed as readonly string[]);
}
