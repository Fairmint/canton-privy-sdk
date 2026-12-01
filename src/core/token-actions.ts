/**
 * The token actions the SDK understands and the command each one is, read back from a CIP-0103 command. Pure types and
 * constants; browser-safe. Exported from the root entry.
 *
 * Frozen at Phase 0: action names never change. Fields and variants are append-only.
 */

/**
 * A token action: `<object>.<verb>`, one per CIP-56 token-standard, DA Utility Registry (CNTN) or Splice Amulet choice
 * the SDK reads.
 */
export type CantonTokenAction =
  // CIP-56 token standard, V1 and V2 (TransferFactory / TransferInstruction).
  | "transfer"
  | "transfer.accept"
  | "transfer.reject"
  | "transfer.withdraw"
  // DA Utility Registry (CNTN): MintOffer, BurnRequest via AllocationFactory, TransferPreapproval. Not Amulet.
  | "mintOffer.accept"
  | "mintOffer.reject"
  | "burn.request"
  | "burn.cancel"
  | "preapproval.create"
  | "preapproval.remove"
  // Splice Amulet: the owner's release of its own expired lock (LockedAmulet_OwnerExpireLockV2).
  | "lock.release"
  // CIP-56 allocations (opt-in, never in a default list).
  | "allocation.allocate"
  | "allocation.withdraw"
  | "allocation.execute";

/** Every CNTN action: the organization default, and part of the backend default. */
export const CNTN_TOKEN_ACTIONS = Object.freeze([
  "transfer",
  "transfer.accept",
  "transfer.reject",
  "transfer.withdraw",
  "mintOffer.accept",
  "mintOffer.reject",
  "burn.request",
  "burn.cancel",
  "preapproval.create",
  "preapproval.remove",
] as const satisfies readonly CantonTokenAction[]);

/** The backend's default command policy: every CNTN action and `lock.release`. */
export const DEFAULT_TOKEN_ACTIONS = Object.freeze([
  ...CNTN_TOKEN_ACTIONS,
  "lock.release",
] as const satisfies readonly CantonTokenAction[]);

/** A token-standard instrument: its admin party and its id. */
export interface CantonInstrumentId {
  readonly admin: string;
  readonly id: string;
}

/** An action on one contract with the registry's choice context (`extraArgs.context.values`), as signed. */
interface CantonChoiceContextCommand<A extends CantonTokenAction> {
  readonly action: A;
  readonly contractId: string;
  /** The registry's choice context (`extraArgs.context.values`), as signed. */
  readonly choiceContext: Readonly<Record<string, unknown>>;
}

/** A token command, read back: what it does, with the fields an approval or a rule needs. One variant per action. */
export type CantonTokenCommand =
  | {
      readonly action: "transfer";
      /** The token-standard version the command is written in. */
      readonly standard: "v1" | "v2";
      readonly factoryId: string;
      /** The instrument admin the sender expects (V1 only). */
      readonly expectedAdmin?: string;
      /** The parties acting (V2 only). */
      readonly actors?: readonly string[];
      readonly sender: string;
      readonly receiver: string;
      readonly amount: string;
      readonly instrumentId: CantonInstrumentId;
      readonly requestedAt: string;
      readonly executeBefore: string;
      readonly inputHoldingCids: readonly string[];
      /** The registry's choice context (`extraArgs.context.values`), as signed. */
      readonly choiceContext: Readonly<Record<string, unknown>>;
      /** The memo (`meta` reason), when the transfer carries one. */
      readonly memo?: string;
      readonly meta: Readonly<Record<string, string>>;
    }
  | CantonChoiceContextCommand<"transfer.accept">
  | CantonChoiceContextCommand<"transfer.reject">
  | CantonChoiceContextCommand<"transfer.withdraw">
  | CantonChoiceContextCommand<"mintOffer.accept">
  | {
      readonly action: "mintOffer.reject";
      readonly contractId: string;
      /** The holder's reason: bounded text an approval shows exactly as signed. */
      readonly reason: string;
    }
  | {
      readonly action: "burn.request";
      readonly factoryId: string;
      readonly expectedAdmin: string;
      readonly holder: string;
      readonly amount: string;
      readonly instrumentId: CantonInstrumentId;
      readonly reference: string;
      readonly requestedAt: string;
      readonly executeBefore: string;
      readonly holdingCids: readonly string[];
      /** The registry's choice context (`extraArgs.context.values`), as signed. */
      readonly choiceContext: Readonly<Record<string, unknown>>;
    }
  | {
      readonly action: "burn.cancel";
      readonly contractId: string;
    }
  | {
      readonly action: "preapproval.create";
      readonly operator: string;
      readonly receiver: string;
      readonly instrumentAdmin: string;
      /** Empty: every instrument of the admin. */
      readonly instrumentIds: readonly string[];
    }
  | {
      readonly action: "preapproval.remove";
      readonly contractId: string;
      readonly actor: string;
    }
  | {
      /** The owner releases its own expired Canton Coin lock (`LockedAmulet_OwnerExpireLockV2`). */
      readonly action: "lock.release";
      /** The `LockedAmulet`. */
      readonly contractId: string;
    }
  | {
      readonly action: "allocation.allocate";
      /** The allocation factory. */
      readonly factoryId: string;
    }
  | {
      readonly action: "allocation.withdraw";
      /** The allocation. */
      readonly contractId: string;
    }
  | {
      readonly action: "allocation.execute";
      /** The allocation. */
      readonly contractId: string;
    };

/** The command of one action (or of each action of a union), narrowed from {@link CantonTokenCommand}. */
export type CantonTokenCommandOf<A extends CantonTokenAction> = Extract<
  CantonTokenCommand,
  { readonly action: A }
>;

/**
 * What an organization's token action means, as the app proposes it with its client-built submission (frozen
 * "Organization action proposal"): no template IDs, only what the SDK checks the one command against. `contractId`
 * names the offer, burn request or preapproval acted on. A transfer's or burn's `executeBefore`, when given, must be
 * the one the submission was built with (`server.organization(spec).deadline()` gives it, and
 * `buildCntnRegistryCommand` builds with it); left out, the command's own
 * is used, and it must still leave `CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS` (60 minutes) after the approval window.
 */
export type CantonTokenActionRequest =
  | {
      readonly type: "transfer";
      readonly receiver: string;
      readonly amount: string;
      readonly instrumentId: CantonInstrumentId;
      readonly executeBefore?: Date;
      /** The transfer's reason, shown to the receiver: the command must carry exactly it (or none, when left out). */
      readonly memo?: string;
    }
  | {
      readonly type:
        "transfer.accept" | "transfer.reject" | "transfer.withdraw";
      readonly contractId: string;
    }
  | { readonly type: "mintOffer.accept"; readonly contractId: string }
  | {
      readonly type: "mintOffer.reject";
      readonly contractId: string;
      /** The rejection's reason: when given, the command must carry exactly it. */
      readonly reason?: string;
    }
  | {
      readonly type: "burn.request";
      readonly amount: string;
      readonly instrumentId: CantonInstrumentId;
      readonly executeBefore?: Date;
      /** When given, the command's burn reference must be exactly it. */
      readonly reference?: string;
    }
  | { readonly type: "burn.cancel"; readonly contractId: string }
  | {
      readonly type: "preapproval.create";
      readonly instrumentAdmin: string;
      /** Empty: every instrument of the admin. */
      readonly instrumentIds: readonly string[];
    }
  | { readonly type: "preapproval.remove"; readonly contractId: string };
