/**
 * The token actions the SDK understands and the command each one is, read back from a CIP-0103 command. The actions,
 * the commands and the CNTN list are `@fairmint/canton-protocol/token-standard`'s (frozen there: action names never
 * change, fields and variants are append-only); the backend's default list and the organization's request are this
 * SDK's. Pure types and constants; browser-safe. Exported from the root entry.
 */
import {
  CNTN_TOKEN_ACTIONS,
  buildCntnRegistryCommand as buildProtocolCntnRegistryCommand,
  isCantonProtocolError,
  type BuildCntnRegistryCommandOptions,
  type CantonInstrumentId,
  type CantonTokenAction,
  type CntnRegistrySubmission,
} from "@fairmint/canton-protocol/token-standard";

import { CantonPrivyError } from "./errors.js";

export {
  CNTN_TOKEN_ACTIONS,
  parseCantonTokenCommand,
  type BuildCntnRegistryCommandOptions,
  type CantonInstrumentId,
  type CantonRegistryChoiceContext,
  type CantonTokenAction,
  type CantonTokenCommand,
  type CantonTokenCommandOf,
  type CntnRegistrySubmission,
} from "@fairmint/canton-protocol/token-standard";

/** The backend's default command policy: every CNTN action and `lock.release`. */
export const DEFAULT_TOKEN_ACTIONS = Object.freeze([
  ...CNTN_TOKEN_ACTIONS,
  "lock.release",
] as const satisfies readonly CantonTokenAction[]);

/**
 * Builds the one command of a CNTN token action, as node-sdk 0.0.301 builds it, ready to pass as an organization
 * proposal's `submission` (or to any CIP-0103 `prepareExecute`): `@fairmint/canton-protocol/token-standard`'s
 * builder. Pure: the app fetches the registry's choice context and passes the time (`requestedAt`) itself. A malformed
 * option, or a command the SDK's token reader would not accept (another party format, an amount with more than 10
 * places, a burn reference with personal data), is `INVALID_SIGNING_REQUEST`; the message never echoes the input.
 *
 * ```ts
 * const submission = buildCntnRegistryCommand({ type: "mintOffer.accept", contractId, choiceContext });
 * ```
 */
export function buildCntnRegistryCommand(
  options: BuildCntnRegistryCommandOptions,
): CntnRegistrySubmission {
  try {
    return buildProtocolCntnRegistryCommand(options);
  } catch (error) {
    if (!isCantonProtocolError(error, "INVALID_INPUT")) throw error;
    // canton-protocol's message names no input value; its cause (an error the caller's own getter threw) is not kept.
    const message =
      error.message.charAt(0).toUpperCase() + error.message.slice(1);
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${message}.`,
    );
  }
}

/**
 * What an organization's token action means, as the app proposes it with its client-built submission (frozen
 * "Organization action proposal"): no template IDs, only what the SDK checks the one command against. `contractId`
 * names the offer, burn request, preapproval or locked holding acted on. A transfer's or burn's `executeBefore`, when given, must be
 * the one the submission was built with (`server.organization(spec).deadline()` gives it, and
 * `buildCntnRegistryCommand` builds with it); left out, the command's own
 * is used, and it must still leave `CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS` (60 minutes) after the approval window.
 */
export type CantonTokenActionRequest =
  | {
      readonly type: "transfer";
      /** The receiving party's ID. */
      readonly receiver: string;
      /** A decimal string. */
      readonly amount: string;
      /** The instrument: its admin party and ID. */
      readonly instrumentId: CantonInstrumentId;
      /** The transfer's deadline; the command must carry exactly it when given. */
      readonly executeBefore?: Date;
      /**
       * The transfer's reason, shown to the receiver: the command must carry exactly it. Left out, the command must
       * carry none (an empty one counts as none).
       */
      readonly memo?: string;
      /**
       * CIP-56 V2 only: the organization's account the tokens leave. Left out, the command must name the default
       * account (`{ provider: null, id: "" }`). Refused with a V1 command, which has no accounts.
       */
      readonly senderAccount?: {
        readonly provider: string | null;
        readonly id: string;
      };
      /** CIP-56 V2 only: the receiver's account, as `senderAccount`. */
      readonly receiverAccount?: {
        readonly provider: string | null;
        readonly id: string;
      };
    }
  | {
      readonly type:
        "transfer.accept" | "transfer.reject" | "transfer.withdraw";
      /** The transfer instruction's contract ID. */
      readonly contractId: string;
    }
  | { readonly type: "mintOffer.accept"; readonly contractId: string }
  | {
      readonly type: "mintOffer.reject";
      /** The mint offer's contract ID. */
      readonly contractId: string;
      /** The rejection's reason: when given, the command must carry exactly it. */
      readonly reason?: string;
    }
  | {
      readonly type: "burn.request";
      /** A decimal string. */
      readonly amount: string;
      /** The instrument: its admin party and ID. */
      readonly instrumentId: CantonInstrumentId;
      /** The burn request's deadline; the command must carry exactly it when given. */
      readonly executeBefore?: Date;
      /** When given, the command's burn reference must be exactly it. */
      readonly reference?: string;
    }
  | { readonly type: "burn.cancel"; readonly contractId: string }
  | {
      readonly type: "preapproval.create";
      /** The registry's admin party. */
      readonly instrumentAdmin: string;
      /** Empty: every instrument of the admin. */
      readonly instrumentIds: readonly string[];
    }
  | { readonly type: "preapproval.remove"; readonly contractId: string }
  /** The release of the organization's own expired Canton Coin lock. */
  | { readonly type: "lock.release"; readonly contractId: string };
