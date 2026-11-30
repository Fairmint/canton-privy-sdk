/** What one backend's operations share. */

import { CantonProviderError } from "../../core/rpc-errors.js";
import type {
  CantonPrivyJsonValue,
  CantonPrivyOperationIssuer,
} from "../../internal/issuer.js";
import type {
  CantonPrivyBackendOptions,
  CantonPrivyOperation,
} from "./options.js";
import type { CantonHashingScheme, CantonLedgerPort } from "./ports.js";
import type { CantonPrivyReplayStore } from "./replay-store.js";

export interface Cip103SubmissionState {
  readonly preparedTransaction: string;
  readonly hashingSchemeVersion: CantonHashingScheme;
  readonly commandId: string;
  /**
   * Set for an organization (key-quorum) wallet's operation: `organization: true` (its execute asks
   * `organization.authorizeActor`), and `command`, `disclosedContracts`, and the caller's `requestedSynchronizerId` and
   * `packageIdSelectionPreference` when it named them, which its execute asks the command policy about again. Absent
   * otherwise.
   */
  readonly [key: string]: CantonPrivyJsonValue;
}

/**
 * Everything one backend's operations share, built once by {@link createCantonPrivyBackend} from its options: the
 * validated options and their defaults, the operation issuers, the error helpers and the synchronizer cache.
 */
export interface BackendContext<TAuth> {
  readonly options: CantonPrivyBackendOptions<TAuth>;
  readonly replayStore: CantonPrivyReplayStore;
  readonly hashingSchemeVersion: CantonHashingScheme;
  readonly onboarding: CantonPrivyBackendOptions<TAuth>["onboarding"];
  readonly organization: CantonPrivyBackendOptions<TAuth>["organization"];
  readonly organizationMaxTtlMs: number;
  readonly organizationPartyMaxTtlMs: number;
  readonly maxPageSize: number;
  readonly issuer: CantonPrivyOperationIssuer;
  readonly topologyIssuer: CantonPrivyOperationIssuer;
  readonly organizationPartyIssuer: CantonPrivyOperationIssuer;
  readonly ledger: CantonLedgerPort;
  readonly now: () => number;
  readonly ttlMs: number;
  /** The deduplication period of one execute (see `createCantonPrivyBackend`). */
  readonly deduplicationPeriodFor: (operation: {
    readonly issuedAt: string;
    readonly expiresAt: string;
  }) => number;
  readonly authorizeCommand: NonNullable<
    CantonPrivyBackendOptions<TAuth>["authorizeCommand"]
  >;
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
  /** The configured synchronizer, else the ledger's one connected synchronizer (a success is cached for 60 seconds). */
  readonly synchronizerCache: {
    connected: { readonly id: string; readonly at: number } | undefined;
  };
}

export interface Trace {
  op?: CantonPrivyOperation;
  partyId?: string;
}
