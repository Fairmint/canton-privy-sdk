/** `createCantonPrivyServer`'s options, the server it returns, and the types they take. */

import { PRIVY_INTENT_MAX_TTL_MS } from "../../core/privy-limits.js";
import type { Cip103Account } from "../../core/cip103-types.js";
import type { CantonPrivyErrorCategory } from "../../core/errors.js";
import type { CantonPartyHosting } from "../../core/party.js";
import type {
  CantonPrivyOperation,
  CantonPrivyOrganizationOperationKind,
  CantonPrivyPolicy,
  CantonPrivyPolicyDecision,
} from "../../core/policy-types.js";
import type { CantonPrivyRpcRequest } from "../../core/wire.js";
import { MAX_PREPARED_TTL_MS } from "../../internal/lifetime.js";
import type { CantonPrivyServerWallet } from "../managed/facade.js";
import type {
  CantonPrivyServerWalletAdapter,
  CantonPrivyServerWalletSpec,
  PrivyKeyQuorumOwner,
} from "../managed/types.js";
import type {
  CantonPrivyOrganization,
  CantonPrivyOrganizationSpec,
} from "../organization/facade.js";
import type { CantonPrivyRateLimiter } from "../rate-limit.js";
import type {
  CantonHashingScheme,
  CantonLedgerPort,
  CantonPartyPort,
} from "./ports.js";
import type { CantonLedgerApi } from "../ledger/transport.js";
import type { CantonPrivyReplayStore } from "./replay-store.js";

/** One answer of the server's RPC: the HTTP status and the JSON body (`handle` sends exactly these). */
export interface CantonPrivyRpcResponse {
  /** The HTTP status to answer with. */
  readonly status: number;
  /** The JSON body: `{ result }`, or `{ error }` with a CIP-0103 code. */
  readonly body:
    | { readonly result: unknown }
    | {
        readonly error: {
          /** The CIP-0103 (or JSON-RPC) numeric code. */
          readonly code: number;
          readonly message: string;
          readonly data?: unknown;
        };
      };
}

/**
 * The server's RPC without the `writes` gate or the HTTP checks: what the server-wallet and organization facades call
 * in process. Internal.
 */
export interface CantonPrivyBackend<TAuth> {
  /**
   * Handle one JSON body for the caller `auth`. `signal` (optional) is the caller's request: the ledger ports get it for
   * reads, `prepare`, `prepareParty`, `findParty` and the party listing, so they can stop once it aborts. `execute`
   * never gets it, and `allocateParty` hands it to the `allocate` hook alone.
   */
  readonly handle: (
    body: unknown,
    auth: TAuth,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyRpcResponse>;
}

/**
 * The longest an organization operation may wait for approval: Canton's default `preparationTimeRecordTimeTolerance`,
 * 24 hours, past which the synchronizer refuses a prepared transaction however it was signed.
 */
export const ORGANIZATION_MAX_TTL_MS = MAX_PREPARED_TTL_MS;

/**
 * The longest an organization's party proposal may wait for approval: 72 hours, the backend's default and maximum
 * `organization.maxPartyTtlMs`. Canton sets no deadline between generating an external party's topology and allocating
 * it (the topology is a serial-1 `Replace` transaction with no timestamp; `allocateExternalParty` checks only that
 * serial and the synchronizer's protocol version), so the bound is how long Privy's intent may stay open: Privy refused
 * a 7-day `request_expiry` on DevNet and honoured 72 hours ({@link PRIVY_INTENT_MAX_TTL_MS}).
 */
export const ORGANIZATION_PARTY_MAX_TTL_MS = PRIVY_INTENT_MAX_TTL_MS;

/** What the server's `onError` receives for each error it answers. */
export interface CantonPrivyServerErrorEvent {
  /** The operation, once the request named a known one. */
  readonly op?: CantonPrivyOperation;
  /** The claimed account's party, once the request named one. */
  readonly partyId?: string;
  /** The CIP-0103 code and message the response carries. */
  readonly code: number;
  /** The message the response carries: safe to show. */
  readonly message: string;
  /** The HTTP status `handle` answers with (`call` answers the same `status`). */
  readonly status: number;
  /** What kind of failure it was, across codes, when the response carries one. */
  readonly category?: CantonPrivyErrorCategory;
  /**
   * The refusal's finer name, when the response carries one in `data.backendCode`: `HASHING_SCHEME_CHANGED` (the
   * operation was prepared before `hashingSchemeVersion` changed), `EXTERNAL_CALL_REFUSED`, `PRIVY_UNAVAILABLE`,
   * `PRIVY_RATE_LIMITED`, `POLICY_DENIED` or `DISCLOSED_CONTRACT_REFUSED`. The list only grows.
   */
  readonly backendCode?: string;
  /** The Canton error ID the ledger answered, when it named one. */
  readonly cantonErrorId?: string;
  /** The caller, as `subjectOf` names it, when it names one. */
  readonly subject?: string;
  /**
   * What threw, when something did (the ledger port, a policy hook, `authenticate`). On a 401 from `verifyPrivyRequest`,
   * an `Error` that says which check refused the request. Server logs only.
   */
  readonly cause?: unknown;
  /**
   * Set when a policy step refused the request: every step asked, in evaluation order (`writes`, `account`,
   * `organization.actor`, `party.allow` or `party.allocate`, `commands`), the last one the refusal. Holds no caller,
   * account, command, token or hook error; a refusal's `reason` is the one the caller is sent.
   */
  readonly decisions?: readonly CantonPrivyPolicyDecision[];
}

/**
 * Added to the backend's `ttlMs` for the ledger's command deduplication period: allowance for clock skew between the
 * instances that issue and verify a binding token and the participant. The participant's maximum deduplication
 * duration (Canton's default is 7 days) must stay above `ttlMs` plus this.
 */
export const DEDUPLICATION_MARGIN_MS = 5 * 60_000;

/**
 * How far a prepared transaction's `preparationTime` may lie outside the backend's prepare call (before the request,
 * after the answer): the allowance for clock skew between the backend and the participant.
 */
export const CLOCK_SKEW_MS = 5 * 60_000;

/** The server's organization (key-quorum wallet) support. */
export interface CantonPrivyServerOrganizationOptions<TCaller> {
  /**
   * The organization's signers as the app declares them now: the same key quorum the wallet spec's `keyQuorum` carries
   * for `account` (the organization's party; for a party proposal, the party to create). The server's own record of
   * whose approval an operation needs: an organization `prepare` or `prepareParty` keeps a digest of it in the binding
   * token, and `execute` and `allocateParty` ask again before the replay claim. An operation prepared under other
   * signers is then closed (claimed, so it can never execute) and refused with `submitted: false` (-32000,
   * `data.superseded: true`); one already claimed is -32002. A throw or an answer that is not a valid key quorum
   * refuses the call (-32603, `submitted: false`) and leaves the operation unclaimed. A throw of `PRIVY_UNAVAILABLE` or
   * `PRIVY_RATE_LIMITED` (Privy could not be asked) is answered 503 instead, as for the hooks of `policy`.
   */
  readonly keyQuorum: (input: {
    readonly caller: TCaller;
    readonly account: Cip103Account;
    readonly kind: CantonPrivyOrganizationOperationKind;
  }) => PrivyKeyQuorumOwner | Promise<PrivyKeyQuorumOwner>;
  /**
   * The longest lifetime an organization `prepare` may ask for, so that several people can approve one prepared
   * operation. Defaults to and at most 24 hours; at least 15 minutes. A token-wallet
   * command's own `executeBefore` and (under hashing scheme V3 or V4) the prepared transaction's `maxRecordTime` shorten it.
   * Every execute deduplicates for the operation's whole lifetime, so the participant's maximum deduplication duration
   * (7 days by default) must stay above it plus 5 minutes.
   */
  readonly maxTtlMs?: number;
  /**
   * The longest lifetime an organization's party proposal may ask for. Defaults to and at most
   * 72 hours (Privy's longest verified intent expiry); at least 15 minutes. A party proposal needs `parties` too.
   */
  readonly maxPartyTtlMs?: number;
}

/**
 * The bounds of one party listing by the built-in party port. The participant cannot list one key's parties: a listing
 * reads its whole party store, page by page, and keeps the key's own. When a bound stops it first, the listing is
 * incomplete: it answers `complete: false` and is not cached.
 */
export interface CantonPrivyPartyListingOptions {
  /** Parties per page. Defaults to 1000; 1 to 10000. The participant may cap it lower. */
  readonly pageSize?: number;
  /** Pages one listing reads at most. Defaults to 10; 1 to 1000. */
  readonly maxPages?: number;
  /** How long one listing may take, in milliseconds. Defaults to 10 seconds; 100 to 120000. The browser waits for it. */
  readonly timeoutMs?: number;
  /** How long one complete listing answers every caller, in milliseconds. Defaults to 30 seconds; 0 (none) to 600000. */
  readonly cacheMs?: number;
}

/**
 * How {@link createCantonPrivyServer} reaches the participant, the first way: through `ledgerApi` as `userId`. The
 * server builds its ledger and party ports over the transport; one of them (not both) may be replaced by an app port.
 */
export type CantonPrivyServerLedgerApiOptions = {
  /**
   * The participant's Ledger JSON API transport: DA's `LedgerProvider` (`@canton-network/wallet-sdk`),
   * `createLedgerApiFetch`, or any client with the same `request` method. The server builds its ledger and party ports
   * over it.
   */
  readonly ledgerApi: CantonLedgerApi;
  /**
   * The participant user that prepares and executes (it needs `actAs` for the parties the app hosts; one user for both
   * is what makes command deduplication apply), and that each newly allocated party grants `CanActAs`.
   */
  readonly userId: string;
  /** The identity provider parties are allocated and read under. Defaults to "" (the participant's). */
  readonly identityProviderId?: string;
  /**
   * The bounds of the built-in party listing. The defaults cover a participant with up to 10,000 parties that answers
   * within 10 seconds. Past them a listing is incomplete, and an `onboard` that names no `partyHint` may refuse to
   * create a party (one with a `partyHint` does not list): raise them for a larger participant. Refused with `parties`.
   */
  readonly partyListing?: CantonPrivyPartyListingOptions;
} & (
  | {
      readonly ledger?: never;
      /**
       * Replaces the built-in party port. `false` turns party onboarding off (`listParties`, `findParty`,
       * `prepareParty` and `allocateParty` are then -32601).
       */
      readonly parties?: CantonPartyPort | false;
    }
  | {
      /** Replaces the built-in ledger port (prepare, execute and the reads of `CantonLedgerRead`). */
      readonly ledger: CantonLedgerPort;
      readonly parties?: never;
    }
);

/**
 * How {@link createCantonPrivyServer} reaches the participant, the second way: through the app's own ledger port, with
 * no transport. Party onboarding is offered only with a party port in `parties`.
 */
export interface CantonPrivyServerLedgerPortOptions {
  /** The ledger port (prepare, execute and the reads of `CantonLedgerRead`). */
  readonly ledger: CantonLedgerPort;
  /**
   * The party port. Without one (or with `false`) party onboarding is off (`listParties`, `findParty`, `prepareParty`
   * and `allocateParty` are then -32601).
   */
  readonly parties?: CantonPartyPort | false;
  readonly ledgerApi?: never;
  readonly userId?: never;
  readonly identityProviderId?: never;
  readonly partyListing?: never;
}

/**
 * {@link createCantonPrivyServer}'s options: the common options and one of the two ways to reach the participant,
 * {@link CantonPrivyServerLedgerApiOptions} (`ledgerApi` and `userId`) or {@link CantonPrivyServerLedgerPortOptions}
 * (`ledger`). There is no default transport. The server checks the same rules at runtime for callers without types.
 */
export type CantonPrivyServerOptions<TCaller> =
  CantonPrivyServerCommonOptions<TCaller> &
    (CantonPrivyServerLedgerApiOptions | CantonPrivyServerLedgerPortOptions);

/** {@link createCantonPrivyServer}'s options other than how it reaches the participant. */
export interface CantonPrivyServerCommonOptions<TCaller> {
  /** The binding audience; the browser's providers pass the same value. */
  readonly audience: string;
  /** `canton:<name>`, for example `canton:devnet`: the browser provider's `networkId`, which `GET` answers. */
  readonly networkId: string;
  /**
   * At least 32 random bytes of secret key material, the same on every instance: it signs every prepared operation's
   * binding token.
   */
  readonly secret: string | Uint8Array;
  /**
   * Secrets that `secret` replaced: operations prepared under them can still be approved, executed and closed. They only
   * verify; `secret` alone signs. Defaults to none; at most 3, each at least 32 bytes and different from `secret` and
   * from each other.
   *
   * To rotate without refusing operations in flight: deploy the new secret here on every instance, then make it `secret`
   * and list the old one here, then remove the old one once the longest lifetime in use has passed (`ttlMs`, or
   * `organization.maxTtlMs` and `organization.maxPartyTtlMs`: up to 24 and 72 hours). Anyone holding a listed secret can
   * forge a binding token, so never list a leaked one: drop it at once. Once a secret is gone, every operation prepared
   * under it is refused with `submitted: false`, one that already ran included, so look its outcome up before preparing
   * it again.
   */
  readonly previousSecrets?: readonly (string | Uint8Array)[];
  /**
   * Authenticates an HTTP request (for example the Privy access token in its `authorization` header) and returns the
   * caller, or null to refuse it (401). The body is already read when it is called: read headers only. What it throws
   * reaches `onError` as `cause`, so it must never throw an error that quotes the token. A throw answers 401, except a
   * `CantonPrivyError` with code `PRIVY_UNAVAILABLE` or `PRIVY_RATE_LIMITED` (Privy could not be asked, as
   * `verifyPrivyRequest` throws), which answers 503 with category `unavailable` or `rate-limited` (and `retry-after`
   * when the error has `retryAfterMs`): a Privy outage is not a signed-out caller. The hooks of `policy` may throw the
   * same. Not asked when `handle` is given a
   * `caller`; without it, `handle` answers 401 unless it is.
   */
  readonly authenticate?: (request: Request) => Promise<TCaller | null>;
  /**
   * Names the caller: the rate-limit key and `onError`'s `subject`. Return a stable ID (for example
   * `verifyPrivyRequest`'s `subject`, the Privy user ID without `did:privy:`), never a token. Defaults to
   * `caller.subject` when the caller is an object with a string `subject`. `handle` refuses a caller it cannot name
   * (401).
   */
  readonly subjectOf?: (caller: TCaller) => string;
  /** Every decision about a caller: who may write, which account it is, and what it may create and submit. */
  readonly policy: CantonPrivyPolicy<TCaller>;
  /** Privy's server-wallet API, for `serverWallet` and `organization` (`privyServerWallets(...)` or an adapter). */
  readonly privy?: CantonPrivyServerWalletAdapter;
  /**
   * Organization (key-quorum) wallets: needs `policy.organization.actor` and a shared `replayStore`. Without it, a
   * `prepare` that names `organization` is refused (-32602) and `organizationAction` is -32601.
   */
  readonly organization?: CantonPrivyServerOrganizationOptions<TCaller>;
  /**
   * Defaults to an in-memory store, which covers this process only. Across instances the replay guard is the ledger's
   * command deduplication, which the ledger port forwards; a port that cannot forward it needs a shared store here.
   * Required with `organization`: one durable store shared by every instance. A command policy's refusal at `execute` is
   * `submitted: false` only with a store that declares `shared: true`; with any other (the in-memory default
   * included) it is -32002, since another instance or an earlier process may have executed the operation.
   */
  readonly replayStore?: CantonPrivyReplayStore;
  /** `handle`'s limits; `call` and the facades are not limited. */
  readonly limits?: {
    /** Reads (`ledgerApi`, `listParties`, and `findParty` without `onAllocated`) per caller per minute. Defaults to 120. */
    readonly readsPerMinute?: number;
    /**
     * Writes per caller per minute. Defaults to 10. Counted twice, apart: once for the operations that prepare
     * (`prepare`, `prepareParty`, and `findParty` with `onAllocated`), and once for those that submit what the user
     * signed (`execute`, `allocateParty`). A transaction is one of each, so the default allows 10 transactions a minute.
     */
    readonly writesPerMinute?: number;
    /** The largest body accepted. Defaults to 4 MiB; at most 16 MiB. */
    readonly maxBodyBytes?: number;
    /** Defaults to an in-memory limiter (one instance). */
    readonly limiter?: CantonPrivyRateLimiter;
  };
  /**
   * Called for every error the server answers, with the real cause. For the app's server logs only: the cause may name
   * contracts, parties or URLs, so never send it to the browser. A throwing or async hook is ignored. The event never
   * holds the caller, the request, its headers or body, a binding token, a signature or the secret.
   */
  readonly onError?: (event: CantonPrivyServerErrorEvent) => void;
  /**
   * Used when neither the request nor its disclosed contracts name a synchronizer, and for onboarding. Defaults to the
   * ledger's one connected synchronizer for the acting party (`/v2/state/connected-synchronizers`, through
   * `ledger.connectedSynchronizers`), cached for 60 seconds.
   */
  readonly synchronizerId?: string | (() => Promise<string>);
  /**
   * How long a prepared operation stays signable (approval included). Defaults to 5 minutes (`DEFAULT_PREPARED_TTL_MS`);
   * at least 1 second and at most 24 hours (`MAX_PREPARED_TTL_MS`). A transaction's expiry is clamped to a transfer's or
   * burn request's `executeBefore` and to the `maxRecordTime` the prepared transaction carries. Every execute asks the
   * ledger to deduplicate the command for the longer of `ttlMs` and the operation's own lifetime, plus
   * 5 minutes.
   *
   * A browser refuses an operation that lives longer than its own `maxPreparedTtlMs`, also 5 minutes by default: when
   * you raise `ttlMs`, set `maxPreparedTtlMs` there to at least the same. `server.serverWallet` follows `ttlMs`.
   */
  readonly ttlMs?: number;
  /**
   * The hashing scheme every transaction is prepared and signed under. Defaults to `HASHING_SCHEME_VERSION_V3`, which
   * needs protocol version 35 (Canton 3.5) or later, as every current Canton Network synchronizer runs. Under V3 or
   * `HASHING_SCHEME_VERSION_V4` the server sends the operation's expiry as `maxRecordTime` and requires the transaction
   * to carry it, so the synchronizer refuses it after its expiry. `HASHING_SCHEME_VERSION_V2` is for a synchronizer on
   * an older protocol version: under V2 the ledger does not bound the operation, the binding token alone does. V4
   * (Canton 3.6, protocol version 36) also hashes the transaction's external calls: the backend reads them from the
   * bytes it hashed and returns them with the operation (`externalCalls`), so the approval shows every one, and refuses
   * one too large to show.
   */
  readonly hashingSchemeVersion?: CantonHashingScheme;
  /**
   * Which external calls a prepared transaction may make (hashing scheme V4 only; under V2 or V3 a transaction makes
   * none). A command policy runs before the participant prepares, so it cannot see them: the backend reads them from the
   * prepared transaction and checks them here. Omitted, every call is allowed and shown before signing. `"refuse"`
   * refuses a transaction that makes any; `{ allowExtensions }` allows only calls to the extensions it names (by
   * `extensionId`, exactly; an empty list refuses every call). A refused transaction is never signed: `prepare` answers
   * -32000 with `category: "not-allowed"`, `backendCode: "EXTERNAL_CALL_REFUSED"` and `submitted: false`, and
   * `execute` checks again before the replay claim, under the option in force then.
   */
  readonly externalCalls?:
    "refuse" | { readonly allowExtensions: readonly string[] };
  /**
   * Every participant that hosts the parties this server creates, its own included, and how many must confirm. Omitted,
   * a party is hosted on the server's own participant alone. The generated topology must state exactly this; the user
   * is shown every host and the threshold before signing.
   *
   * The other hosts accept the party with their own operators' tools: the SDK never contacts them. Until they have,
   * `allocateParty` answers -32002 with `data.partyPending: true`; connecting again with the same `partyHint` after
   * that recovers the party. Do not change the option while a party is pending. Not yet tested on a live network with
   * several hosts.
   */
  readonly partyHosting?: CantonPartyHosting;
  /** The largest `maxPageSize` of a paged read. Defaults to 1000; at least 200. */
  readonly maxPageSize?: number;
  readonly now?: () => number;
}

/**
 * The app's server: one RPC (`handle` over HTTP, `call` in process) and the server-side wallets.
 *
 * - `handle(request, { caller? })`: mount it on one route for GET and POST. With `caller`, `authenticate` is skipped
 *   (for an app that authenticated the request itself).
 * - `call(body, caller)`: the same RPC without HTTP: the `writes` gate and the policy apply, the limits do not.
 * - `serverWallet(spec)`, `organization(spec)`: server wallets and organization wallets, acting in process.
 */
export interface CantonPrivyServer<TCaller> {
  /**
   * Serves one HTTP request of the app's route: `GET` answers the public config, `POST` one RPC call. A refused request
   * resolves with the refusal; only something that is not a Fetch `Request` rejects (`INVALID_SIGNING_REQUEST`).
   */
  handle(
    request: Request,
    options?: { readonly caller?: TCaller },
  ): Promise<Response>;
  /** Runs one RPC call for `caller` in process. `signal` stops reads and prepares, never an `execute`. */
  call(
    body: CantonPrivyRpcRequest,
    caller: TCaller,
    options?: { readonly signal?: AbortSignal },
  ): Promise<CantonPrivyRpcResponse>;
  /** The server wallet `spec` names. Nothing is asked of Privy until a method of it is called. */
  serverWallet(
    spec: CantonPrivyServerWalletSpec<TCaller>,
  ): CantonPrivyServerWallet<TCaller>;
  /** The organization `spec` names. Nothing is asked of Privy until a method of it is called. */
  organization(
    spec: CantonPrivyOrganizationSpec<TCaller>,
  ): CantonPrivyOrganization<TCaller>;
}
