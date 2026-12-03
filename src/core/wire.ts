/** The browser→server wire protocol (`canton-privy-rpc` v1): the envelope, every op, and the prepared operation. */

import type {
  Cip103Account,
  Cip103Command,
  Cip103DisclosedContract,
} from "./cip103-types.js";
import type { OrganizationActionWire } from "./wire-organization.js";

export type CantonSigningPurpose =
  "external-party-topology" | "interactive-submission";

/** A value of a prepared operation's `context`. */
type ContextValue = string | number | boolean | null;

export interface CantonPrivyPreparedOperation {
  readonly protocol: typeof RPC_PROTOCOL;
  readonly version: typeof PROTOCOL_VERSION;
  readonly audience: string;
  readonly operationId: string;
  readonly requestId: string;
  readonly purpose: CantonSigningPurpose;
  readonly partyId: string;
  readonly publicKeyDer: string;
  readonly publicKeyFingerprint: string;
  readonly synchronizerId: string;
  readonly payloadHex: string;
  readonly payloadBase64: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly bindingToken: string;
  readonly context?: Readonly<Record<string, ContextValue>>;
  /**
   * The external calls the prepared transaction makes (hashing scheme V4, Canton 3.6), every one in the transaction's
   * node order, read by the backend from the bytes it hashed. Present only when there is at least one, so never under
   * V2 or V3. Signed with the operation; the approval shows each one in full (`describeCantonPrivySigningIntent`).
   */
  readonly externalCalls?: readonly CantonPrivyExternalCall[];
}

/**
 * An external call a prepared transaction makes (hashing scheme V4, Canton 3.6): an exercise's call to an extension
 * service of the participant, whose result the transaction carries so validators replay it, and the hash covers. Read
 * from the transaction as it states it, never interpreted: the bytes are lowercase hex, as Daml passes them to and from
 * the call, and may be empty.
 */
export interface CantonPrivyExternalCall {
  /** The extension service, never empty. */
  readonly extensionId: string;
  /** The function within the extension, never empty. */
  readonly functionId: string;
  /** The hash of the extension's configuration, lowercase hex. */
  readonly config: string;
  /** What was sent to the extension, lowercase hex. */
  readonly input: string;
  /** What the extension returned, lowercase hex. */
  readonly output: string;
}

/** The most external calls one prepared transaction may make and still be shown (and signed). */
export const MAX_EXTERNAL_CALLS = 32;

/** The longest extension or function ID shown. */
export const MAX_EXTERNAL_CALL_ID_LENGTH = 256;

/** The longest `config`, `input` or `output` shown, in hex characters (8 KiB): a larger one is refused, never cut. */
export const MAX_EXTERNAL_CALL_HEX_LENGTH = 16_384;

export interface CantonPrivyOperationReceipt {
  readonly operationId: string;
  readonly requestId: string;
  readonly partyId: string;
  readonly outcome: "created" | "already-existed";
  readonly completedAt: string;
  readonly result?: unknown;
}

/** What the browser posts to finish a prepared operation: the binding token and the signature over its payload. */
export interface CantonPrivySignedSubmission {
  readonly operationId: string;
  readonly requestId: string;
  readonly bindingToken: string;
  readonly publicKeyDer: string;
  readonly signatureBase64: string;
}

/** The wire protocol's name, in every request envelope and every prepared operation. */
export const RPC_PROTOCOL = "canton-privy-rpc";

/** The wire protocol's version, in every request envelope and every prepared operation. */
export const PROTOCOL_VERSION = 1;

/**
 * The wire protocol between the browser provider and the app's backend: one JSON POST route.
 *
 * Request: `{ protocol: "canton-privy-rpc", version: 1, op, account, params }` ({@link CantonPrivyRpcRequest}). Response: `200 { result }`, or
 * `{ error: { code, message, data? } }` with a CIP-0103 `code`.
 */
export interface CantonPrivyRpcOps {
  readonly prepare: {
    readonly params: {
      readonly commandId: string;
      /**
       * 1 to `MAX_COMMANDS_PER_SUBMISSION` (8) Ledger API commands, in order, prepared as one transaction, for an
       * organization operation too: an organization's action proposal carries exactly one, its raw submission 1 to 8.
       */
      readonly commands: readonly Cip103Command[];
      readonly disclosedContracts?: readonly Cip103DisclosedContract[];
      readonly synchronizerId?: string;
      readonly packageIdSelectionPreference?: readonly string[];
      /**
       * An organization (key-quorum) wallet's operation: the backend asks its `policy.organization.actor` hook
       * (`propose`, and `execute` later), and `ttlMs` (for approval that waits on several people) may be longer than the
       * backend's own `ttlMs`, up to its `organization.maxTtlMs`. Refused by a backend without `organization`, and
       * required for an account the backend's `policy.account` marks an organization's.
       */
      readonly organization?: { readonly ttlMs?: number };
    };
    /**
     * Purpose `interactive-submission`, `requestId` = `commandId`, context `{ commandId, hashingSchemeVersion }`, and
     * `externalCalls` when the transaction makes any (V4).
     */
    readonly result: CantonPrivyPreparedOperation;
  };
  readonly execute: {
    readonly params: CantonPrivySignedSubmission & {
      /**
       * Set (true) by the organization functions: the binding token must be an organization operation's (prepared with
       * `organization`), so the backend's `policy.organization.actor` hook is asked for `execute`. Refused (-32602,
       * `submitted: false`) otherwise, before the replay claim.
       */
      readonly organization?: true;
    };
    readonly result: {
      readonly commandId: string;
      readonly updateId: string;
      readonly completionOffset: number;
    };
  };
  /**
   * A Ledger JSON API read, pinned to the account's party: `GET /v2/state/ledger-end`, and `POST`
   * `/v2/state/active-contracts-page`, `/v2/state/active-contracts` and `/v2/updates`, whose event filters the backend
   * rebuilds for the account's party alone. `query` carries the read's known keys only (`limit` and
   * `stream_idle_timeout_ms` for the active-contracts and updates reads).
   */
  readonly ledgerApi: {
    readonly params: {
      readonly requestMethod: "get" | "post";
      readonly resource: string;
      readonly body?: unknown;
      readonly query?: Readonly<Record<string, number>>;
    };
    readonly result: unknown;
  };
  /**
   * Party onboarding (external-party topology, outside CIP-0103). The account is the party to create: `partyHint` and
   * the key's fingerprint. Purpose `external-party-topology`, `requestId` as given, payload the topology multi-hash.
   */
  readonly prepareParty: {
    readonly params: {
      readonly requestId: string;
      readonly partyHint: string;
      /**
       * An organization's party proposal (a key-quorum wallet's party, approved over time): the backend asks its
       * `policy.organization.actor` hook (`propose`, kind `party`), and `ttlMs` may be up to its
       * `organization.maxPartyTtlMs` (72 hours at most). Refused by a backend without `organization`, and required for
       * an account the backend's `policy.account` marks an organization's.
       */
      readonly organization?: { readonly ttlMs?: number };
    };
    readonly result: CantonPrivyPreparedOperation;
  };
  /** Allocates the party once its topology multi-hash is signed. */
  readonly allocateParty: {
    readonly params: CantonPrivySignedSubmission & {
      /**
       * Set (true) by the organization party functions: the binding token must be an organization's party proposal, so
       * the backend asks `policy.organization.actor` (`execute`, kind `party`) and claims the proposal in its replay
       * store, allocating it at most once. An organization's proposal sent without it is refused (-32602), and so is
       * any allocation without it for an account the backend's `policy.account` marks an organization's.
       */
      readonly organization?: true;
    };
    readonly result: CantonPrivyOperationReceipt;
  };
  /**
   * Looks up the exact party `partyHint::fingerprint` of the account's key on the participant, so onboarding can
   * recover an existing party without signing anything. The account is `{ partyId: partyHint::fingerprint,
   * publicKeyDer }`. A read: it creates nothing.
   */
  readonly findParty: {
    readonly params: { readonly partyHint: string };
    readonly result: { readonly partyId: string; readonly exists: boolean };
  };
  /**
   * Asks the backend whether the caller may approve, reject or close an organization operation it prepared: it checks the
   * binding token (this backend's, this account's, unexpired, an organization operation) and then its
   * `policy.organization.actor` hook. Nothing is signed or submitted. Server only: the organization functions call it
   * in-process, and `createCantonPrivyServer` does not serve it. The result carries the operation as the binding token
   * authenticates it, so the caller acts only on that operation's payload, never on fields it was handed alongside.
   */
  readonly organizationAction: OrganizationActionWire;
  /**
   * Every party of the account's key that this participant knows: the parties whose namespace is the key's
   * fingerprint (parties of the key on other participants are not visible). The account is any party ID in that
   * namespace (the browser sends its first requested hint's party ID, `hints[0]::fingerprint`); only its key counts,
   * so `policy.account` must not require the app's own party record for it. `hints` (at most 8) are looked up exactly
   * as well when the participant's list does not show them, so a hint the app is about to suggest or recover is never
   * missed. A read: it creates and records nothing.
   */
  readonly listParties: {
    readonly params: { readonly hints?: readonly string[] };
    readonly result: CantonPrivyPartyList;
  };
}

/**
 * One request envelope of the wire protocol: what the browser POSTs to the app's backend route (and what the server
 * functions send in-process), for one op of {@link CantonPrivyRpcOps}.
 */
export type CantonPrivyRpcRequest = {
  readonly [K in keyof CantonPrivyRpcOps]: {
    readonly protocol: typeof RPC_PROTOCOL;
    readonly version: typeof PROTOCOL_VERSION;
    readonly op: K;
    readonly account: Cip103Account;
    readonly params: CantonPrivyRpcOps[K]["params"];
  };
}[keyof CantonPrivyRpcOps];

/** One party of a key, as `listParties` found it. */
export interface CantonPrivyKnownParty {
  /** `partyHint::fingerprint`. */
  readonly partyId: string;
  readonly partyHint: string;
  /** Whether this participant hosts the party. Only a hosted party can be recovered and used here. */
  readonly hostedHere: boolean;
}

/** What `listParties` answers: the key's parties, sorted by hint. */
export interface CantonPrivyPartyList {
  readonly parties: readonly CantonPrivyKnownParty[];
  /**
   * True when the participant's whole party list was read. False when its pages or time ran out: `parties` then holds
   * what was read plus the exact lookups of the requested hints.
   */
  readonly complete: boolean;
}

/** How a provider reaches the app's backend (see {@link CantonPrivyRpcOps}). */
export interface CantonPrivyTransport {
  readonly call: <K extends keyof CantonPrivyRpcOps>(
    op: K,
    account: Cip103Account,
    params: CantonPrivyRpcOps[K]["params"],
    options: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyRpcOps[K]["result"]>;
}
