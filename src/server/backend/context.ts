/** What one backend's operations share. */

import type {
  CantonPrivyCommandPolicy,
  CantonPrivyOperation,
  CantonPrivyOrganizationActorInput,
  CantonPrivyPartyAllocatedEvent,
  CantonPrivyPartyAllocateInput,
  CantonPrivyPartyAllowInput,
  CantonPrivyPolicyDecision,
} from "../../core/policy-types.js";
import { CantonProviderError } from "../../core/rpc-errors.js";
import type { CantonPrivyTopologyHosting } from "../../core/wire.js";
import type {
  CantonPrivyJsonValue,
  CantonPrivyOperationIssuer,
} from "../../internal/issuer.js";
import type {
  CantonPrivyServerErrorEvent,
  CantonPrivyServerOptions,
  CantonPrivyServerOrganizationOptions,
} from "./options.js";
import type {
  CantonHashingScheme,
  CantonLedgerPort,
  CantonPartyPort,
} from "./ports.js";
import type { CantonPrivyReplayStore } from "./replay-store.js";

export interface Cip103SubmissionState {
  readonly preparedTransaction: string;
  readonly hashingSchemeVersion: CantonHashingScheme;
  readonly commandId: string;
  /**
   * `commands` and `disclosedContracts`, and the caller's `requestedSynchronizerId` and `packageIdSelectionPreference`
   * when it named them, which execute asks the command policy about again. An organization (key-quorum) wallet's
   * operation also carries `organization: true` (its execute asks `policy.organization.actor`) and `signers`.
   */
  readonly [key: string]: CantonPrivyJsonValue;
}

/** Party onboarding as the backend runs it: the party port and the `policy.party` hooks (allow defaults to true). */
export interface PartyOnboarding<TAuth> {
  readonly ledger: CantonPartyPort;
  readonly allow: (
    input: CantonPrivyPartyAllowInput<TAuth>,
  ) => boolean | Promise<boolean>;
  readonly allocate?: (
    input: CantonPrivyPartyAllocateInput<TAuth>,
  ) => Promise<void> | void;
  readonly onAllocated?: (
    event: CantonPrivyPartyAllocatedEvent<TAuth>,
  ) => void | Promise<void>;
}

/** Organization support as the backend runs it: the server's `organization` option and `policy.organization.actor`. */
export interface OrganizationSupport<
  TAuth,
> extends CantonPrivyServerOrganizationOptions<TAuth> {
  readonly actor: (
    input: CantonPrivyOrganizationActorInput<TAuth>,
  ) => boolean | Promise<boolean>;
}

/**
 * Everything one server's operations share, built once by {@link createCantonPrivyServer} from its options: the
 * validated options and their defaults, the operation issuers, the error helpers and the synchronizer cache.
 */
export interface BackendContext<TAuth> {
  readonly options: CantonPrivyServerOptions<TAuth>;
  readonly replayStore: CantonPrivyReplayStore;
  readonly hashingSchemeVersion: CantonHashingScheme;
  /** The extensions a prepared transaction may call (`options.externalCalls`), or undefined to allow every call. */
  readonly externalCallExtensions: ReadonlySet<string> | undefined;
  readonly onboarding: PartyOnboarding<TAuth> | undefined;
  /** `options.partyHosting`, checked, or undefined to host each party on this participant alone. */
  readonly partyHosting: CantonPrivyTopologyHosting | undefined;
  readonly organization: OrganizationSupport<TAuth> | undefined;
  readonly organizationMaxTtlMs: number;
  readonly organizationPartyMaxTtlMs: number;
  readonly maxPageSize: number;
  readonly issuer: CantonPrivyOperationIssuer;
  readonly topologyIssuer: CantonPrivyOperationIssuer;
  readonly organizationPartyIssuer: CantonPrivyOperationIssuer;
  readonly ledger: CantonLedgerPort;
  readonly now: () => number;
  readonly ttlMs: number;
  /** The deduplication period of one execute (see `createCantonPrivyServer`). */
  readonly deduplicationPeriodFor: (operation: {
    readonly issuedAt: string;
    readonly expiresAt: string;
  }) => number;
  /** `policy.commands`, else the default `tokenStandardPolicy()`. */
  readonly commandPolicy: CantonPrivyCommandPolicy<TAuth>;
  /** The caller's name for the rate limiter and `onError`: `subjectOf`, else `caller.subject`; undefined when neither. */
  readonly subjectOf: (caller: TAuth) => string | undefined;
  /** Hands one event to the app's `onError`, ignoring its throw or rejection. */
  readonly emit: (event: CantonPrivyServerErrorEvent) => void;
  /** What threw behind an error the backend answers, for `onError`. */
  readonly causes: WeakMap<CantonProviderError, unknown>;
  readonly fail: (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
    cause?: unknown,
  ) => CantonProviderError;
  readonly badParams: (message: string) => CantonProviderError;
  readonly unauthorized: (
    message?: string,
    cause?: unknown,
  ) => CantonProviderError;
  /**
   * The ledger's one connected synchronizer for each party asked about ("" for the participant's own, as onboarding asks
   * before the party exists); a success is cached for 60 seconds.
   */
  readonly synchronizerCache: Map<
    string,
    { readonly id: string; readonly at: number }
  >;
  /** The request being served, in a request's own context (`createHandle` sets it); absent in the server's. */
  readonly trace?: Trace;
}

/** What one request's `onError` report carries: its op and party once known, and the policy decisions so far. */
export interface Trace {
  op?: CantonPrivyOperation;
  partyId?: string;
  /** Every policy step asked, in order (see `recordDecision`). */
  readonly decisions: CantonPrivyPolicyDecision[];
}
