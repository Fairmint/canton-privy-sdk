/** What one backend's operations share. */

import { CantonPrivyCip103Error } from "../../core/rpc-errors.js";
import type {
  CantonPrivyJsonValue,
  CantonPrivyOperationIssuer,
} from "../../internal/issuer.js";
import type { BackendOptions, CantonPrivyCip103Op } from "./options.js";
import type {
  CantonPrivyCip103HashingScheme,
  CantonPrivyCip103Ledger,
} from "./ports.js";
import type { CantonPrivyReplayStore } from "./replay-store.js";

export interface Cip103SubmissionState {
  readonly preparedTransaction: string;
  readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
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
 * Everything one backend's operations share, built once by {@link createCantonPrivyCip103Backend} from its options: the
 * validated options and their defaults, the operation issuers, the error helpers and the synchronizer cache.
 */
export interface BackendContext<TAuth> {
  readonly options: BackendOptions<TAuth>;
  readonly replayStore: CantonPrivyReplayStore;
  readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
  readonly onboarding: BackendOptions<TAuth>["onboarding"];
  readonly organization: BackendOptions<TAuth>["organization"];
  readonly organizationMaxTtlMs: number;
  readonly organizationPartyMaxTtlMs: number;
  readonly maxPageSize: number;
  readonly issuer: CantonPrivyOperationIssuer;
  readonly topologyIssuer: CantonPrivyOperationIssuer;
  readonly organizationPartyIssuer: CantonPrivyOperationIssuer;
  readonly ledger: CantonPrivyCip103Ledger;
  readonly now: () => number;
  readonly ttlMs: number;
  /** The deduplication period of one execute (see `createCantonPrivyCip103Backend`). */
  readonly deduplicationPeriodFor: (operation: {
    readonly issuedAt: string;
    readonly expiresAt: string;
  }) => number;
  readonly authorizeCommand: NonNullable<
    BackendOptions<TAuth>["authorizeCommand"]
  >;
  /** What threw behind an error the backend answers, for `onError`. */
  readonly causes: WeakMap<CantonPrivyCip103Error, unknown>;
  readonly fail: (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
    cause?: unknown,
  ) => CantonPrivyCip103Error;
  readonly badParams: (message: string) => CantonPrivyCip103Error;
  readonly unauthorized: (
    message?: string,
    cause?: unknown,
  ) => CantonPrivyCip103Error;
  /** The configured synchronizer, else the ledger's one connected synchronizer (a success is cached for 60 seconds). */
  readonly synchronizerCache: {
    connected: { readonly id: string; readonly at: number } | undefined;
  };
}

export interface Trace {
  op?: CantonPrivyCip103Op;
  partyId?: string;
}
