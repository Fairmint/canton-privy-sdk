/** The browser→server wire protocol (`canton-privy-cip103` v1): the envelope, every op, and the prepared operation. */

import type {
  CantonPrivyCip103Account,
  CantonPrivyCip103Command,
  CantonPrivyCip103DisclosedContract,
} from "./cip103-types.js";

export type CantonSigningPurpose =
  "external-party-topology" | "interactive-submission";

/** A value of a prepared operation's `context`. */
type ContextValue = string | number | boolean | null;

export interface CantonPrivyPreparedOperation {
  readonly protocol: "canton-privy";
  readonly version: 1;
  readonly audience: string;
  readonly operationId: string;
  readonly requestId: string;
  readonly purpose: CantonSigningPurpose;
  readonly partyId: string;
  readonly publicKeyBase64: string;
  readonly publicKeyFingerprint: string;
  readonly synchronizerId: string;
  readonly payloadHex: string;
  readonly payloadBase64: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly bindingToken: string;
  readonly context?: Readonly<Record<string, ContextValue>>;
}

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
  readonly publicKeyBase64: string;
  readonly signatureBase64: string;
}

export const CANTON_PRIVY_CIP103_PROTOCOL = "canton-privy-cip103";

export const CANTON_PRIVY_CIP103_PROTOCOL_VERSION = 1;

/**
 * The wire protocol between the browser provider and the app's backend: one JSON POST route.
 *
 * Request: `{ protocol: "canton-privy-cip103", version: 1, op, account, params }`. Response: `200 { result }`, or
 * `{ error: { code, message, data? } }` with a CIP-0103 `code`.
 */
export interface CantonPrivyCip103Wire {
  readonly prepare: {
    readonly params: {
      readonly commandId: string;
      readonly command: CantonPrivyCip103Command;
      readonly disclosedContracts?: readonly CantonPrivyCip103DisclosedContract[];
      readonly synchronizerId?: string;
      readonly packageIdSelectionPreference?: readonly string[];
      /**
       * An organization (key-quorum) wallet's operation: the backend asks its `organization.authorizeActor` hook
       * (`propose`, and `execute` later), and `ttlMs` (for approval that waits on several people) may be longer than the
       * backend's own `ttlMs`, up to its `organization.maxTtlMs`. Refused by a backend without `organization`, and
       * required for an account the backend's `resolveAccount` marks an organization's.
       */
      readonly organization?: { readonly ttlMs?: number };
    };
    /** Purpose `interactive-submission`, `requestId` = `commandId`, context `{ commandId, hashingSchemeVersion }`. */
    readonly result: CantonPrivyPreparedOperation;
  };
  readonly execute: {
    readonly params: CantonPrivySignedSubmission & {
      /**
       * Set (true) by the organization functions: the binding token must be an organization operation's (prepared with
       * `organization`), so the backend's `organization.authorizeActor` hook is asked for `execute`. Refused (-32602,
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
  readonly ledgerApi: {
    readonly params: {
      readonly requestMethod: "get" | "post";
      readonly resource: string;
      readonly body?: unknown;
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
       * `organization.authorizeActor` hook (`propose`, kind `party`), and `ttlMs` may be up to its
       * `organization.maxPartyTtlMs` (7 days at most). Refused by a backend without `organization`, and required for
       * an account the backend's `resolveAccount` marks an organization's.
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
       * the backend asks `organization.authorizeActor` (`execute`, kind `party`) and claims the proposal in its replay
       * store, allocating it at most once. An organization's proposal sent without it is refused (-32602), and so is
       * any allocation without it for an account the backend's `resolveAccount` marks an organization's.
       */
      readonly organization?: true;
    };
    readonly result: CantonPrivyOperationReceipt;
  };
  /**
   * Looks up the exact party `partyHint::fingerprint` of the account's key on the participant, so onboarding can
   * recover an existing party without signing anything. The account is `{ partyId: partyHint::fingerprint,
   * publicKeyBase64 }`. A read: it creates nothing.
   */
  readonly findParty: {
    readonly params: { readonly partyHint: string };
    readonly result: { readonly partyId: string; readonly exists: boolean };
  };
  /**
   * Asks the backend whether the caller may approve, reject or close an organization operation it prepared: it checks the
   * binding token (this backend's, this account's, unexpired, an organization operation) and then its
   * `organization.authorizeActor` hook. Nothing is signed or submitted. Server only: the organization functions call it
   * in-process, and `createCantonPrivyServer` does not serve it. The result carries the operation as the binding token
   * authenticates it, so the caller acts only on that operation's payload, never on fields it was handed alongside.
   */
  readonly organizationAction: {
    readonly params: {
      /**
       * `close`: the operation's Privy intent ended unsigned, so the backend claims the operation in its replay store.
       * Before it claims an operation that has not expired by its clock, it asks `organization.authorizeActor` for
       * `close` (the backend cannot see Privy's end, only the caller's word); an expired operation closes without
       * asking. Answered only when that claim was the first; -32002 when the operation was already claimed.
       * `inspect`: returns the authenticated operation, expired or not (no hook asked, nothing decided), for a resume.
       */
      readonly action: "approve" | "reject" | "inspect" | "close";
      /** `party` for an organization's party proposal (a prepared topology); absent for a transaction. */
      readonly kind?: "party";
      readonly operationId: string;
      readonly requestId: string;
      readonly bindingToken: string;
      /** For `close` only: the hash Privy's intent was over, which must be the operation's payload. */
      readonly payloadHex?: string;
      /**
       * For `close` only: the intent's status. A `pending` or `processing` one closes the operation only once the
       * authenticated operation expired by the backend's clock. An `executed` one is a signed intent the SDK refused to
       * submit (the wallet's current signers did not approve it): it closes without asking `authorizeActor` once the
       * organization's signers (`organization.keyQuorum`) changed since the operation was prepared, and otherwise as
       * any live close.
       */
      readonly intentStatus?:
        | "pending"
        | "processing"
        | "rejected"
        | "expired"
        | "failed"
        | "dismissed"
        | "executed";
    };
    readonly result: {
      readonly operationId: string;
      readonly action: "approve" | "reject" | "inspect" | "close";
      /** The prepared operation the binding token authenticates (its payload is what Privy's intent must sign). */
      readonly operation: CantonPrivyPreparedOperation;
      /**
       * For `approve`, `reject` and `inspect`: true when the replay store's read-only `isClaimed` reports the operation already
       * claimed (closed or submitted). Absent otherwise, including when the store cannot tell.
       */
      readonly claimed?: true;
    };
  };
  /**
   * Every party of the account's key that this participant knows: the parties whose namespace is the key's
   * fingerprint (parties of the key on other participants are not visible). The account is any party ID in that
   * namespace (the browser sends its first requested hint's party ID, `hints[0]::fingerprint`); only its key counts,
   * so `resolveAccount` must not require the app's own party record for it. `hints` (at most 8) are looked up exactly
   * as well when the participant's list does not show them, so a hint the app is about to suggest or recover is never
   * missed. A read: it creates and records nothing.
   */
  readonly listParties: {
    readonly params: { readonly hints?: readonly string[] };
    readonly result: CantonPrivyPartyList;
  };
}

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

/** How a provider reaches the app's backend (see {@link CantonPrivyCip103Wire}). */
export interface CantonPrivyCip103Client {
  readonly call: <K extends keyof CantonPrivyCip103Wire>(
    op: K,
    account: CantonPrivyCip103Account,
    params: CantonPrivyCip103Wire[K]["params"],
    options: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyCip103Wire[K]["result"]>;
}
