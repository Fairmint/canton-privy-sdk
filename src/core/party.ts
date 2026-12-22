/** Wallet kinds, onboarding results, and party hints and IDs. */

import { buildExternalPartyId } from "@fairmint/canton-protocol/party";
import {
  hasSurroundingWhitespace,
  normalizeIdentifier,
  PARTY_HINT_WHITESPACE_MESSAGE,
} from "../internal/identifier.js";
import { asInputError, cantonPublicKeyFingerprint } from "../internal/keys.js";
import { suggestPartyHint } from "../internal/party-hints.js";
import { CantonPrivyError } from "./errors.js";
import type {
  CantonPrivyOperationReceipt,
  CantonPrivyPartyList,
} from "./wire.js";

/**
 * Which Privy wallet holds the party's key. Required, and checked, everywhere a provider or a party is created.
 *
 * - `user`: the user's Privy embedded wallet in the browser; the user approves every signature.
 * - `server`: a wallet Privy holds and signs with for the app's server, under an application policy and
 *   authorization key, with no user in the loop. Server only. An organization's wallet is a `server` wallet whose
 *   owner is a key quorum.
 * - `delegated`: the user's own Privy `canton` wallet, signed with on the server by the app's key quorum, which the user
 *   added as the wallet's additional signer (`grantCantonPrivyServerSigner` in `/browser`), under the app's policy.
 *   Server only (`server.serverWallet({ kind: "delegated", ... })`).
 */
export type CantonPrivyWalletKind = "user" | "server" | "delegated";

/**
 * Every participant that hosts the parties an app creates, and how many of them must confirm: the server's
 * `partyHosting` option, and what a member's browser pins for `verifyCantonPrivyOrganizationTicket`.
 */
export interface CantonPartyHosting {
  /** The complete list, the server's own participant included, each once. At least one must confirm. */
  readonly participants: readonly {
    /** The participant's unique identifier, `name::1220…`, without a `PAR::` prefix. */
    readonly participantUid: string;
    /** `CONFIRMATION`: it confirms the party's transactions. `OBSERVATION`: it only sees them. */
    readonly permission: "CONFIRMATION" | "OBSERVATION";
  }[];
  /**
   * How many hosts with `CONFIRMATION` must confirm each of the party's transactions, from 1 to all of them. Required:
   * at 1, any one of them can confirm for the party alone.
   */
  readonly confirmationThreshold: number;
}

/**
 * What onboarding a party returns, for either wallet kind. A party found on the ledger is `recovered`: nothing was
 * signed or submitted, so there is no receipt. Check `recovered` (or `outcome === "recovered"`) before reading
 * `receipt`.
 */
export type CantonPrivyPartyResult =
  | {
      readonly walletKind: CantonPrivyWalletKind;
      /** The created party's ID: store it. */
      readonly partyId: string;
      /** The party's key, base64 DER. */
      readonly publicKeyDer: string;
      /** `created` is reported at most once per party, as the backend observed it; a repeat is `already-existed`. */
      readonly outcome: "created" | "already-existed";
      readonly recovered: false;
      /** The server's receipt for the allocation. */
      readonly receipt: CantonPrivyOperationReceipt;
    }
  | {
      readonly walletKind: CantonPrivyWalletKind;
      /** The recovered party's ID: store it. */
      readonly partyId: string;
      /** The party's key, base64 DER. */
      readonly publicKeyDer: string;
      readonly outcome: "recovered";
      readonly recovered: true;
    };

/**
 * What `listCantonPrivyParties` answers before onboarding: the key's parties on the participant (show them as "found"),
 * and a short hint for creating another one.
 */
export interface CantonPrivyPartyDiscovery extends CantonPrivyPartyList {
  /** A hint unique among `parties`: pass it (or the user's own) to `onboardCantonPrivyParty` to create another party. */
  readonly suggestedHint: string;
}

/** The options of {@link suggestCantonPrivyPartyHint}. */
export interface SuggestCantonPrivyPartyHintOptions {
  /**
   * What the hint starts from, reduced to lowercase letters, digits and dashes. Defaults to `wallet`. Never personal
   * data.
   */
  readonly base?: string;
  /** The hints the key already uses, which the answer avoids. */
  readonly taken?: Iterable<string>;
}

/**
 * A short, readable party hint, unique among the key's parties: `base` reduced to lowercase letters, digits and dashes
 * (at most 24 characters), or `wallet`, then `-2`, `-3`, ... until it is not one of `taken` (the hints `listParties`
 * found). A party ID already carries the key's fingerprint, so the hint only has to be unique within that key's own
 * parties. The hint is public and permanent on the Canton ledger (every
 * counterparty, Scan and explorers see the party ID): pass an app label or a nickname the user picks as `base`, never a
 * name, email or other personal data.
 */
export function suggestCantonPrivyPartyHint(
  options: SuggestCantonPrivyPartyHintOptions = {},
): string {
  return suggestPartyHint({
    ...(typeof options.base === "string" ? { base: options.base } : {}),
    ...(options.taken !== undefined ? { taken: options.taken } : {}),
  });
}

/**
 * The party ID `partyHint::fingerprint` of a key. The hint is required (a party ID is not derivable from the key alone),
 * and is checked exactly as onboarding checks it (a hint with leading or trailing whitespace is refused, never trimmed),
 * so the ID is the one onboarding with the same hint allocates.
 */
export function deriveCantonPrivyPartyId(
  publicKeyDer: string,
  partyHint: string,
): string {
  if (hasSurroundingWhitespace(partyHint)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      PARTY_HINT_WHITESPACE_MESSAGE,
    );
  }
  const hint = normalizeIdentifier(partyHint);
  if (hint === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint is invalid.",
    );
  }
  if (hint.includes("::")) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint must not contain the Canton party separator (::).",
    );
  }
  try {
    return buildExternalPartyId(hint, cantonPublicKeyFingerprint(publicKeyDer));
  } catch (error) {
    throw asInputError(error);
  }
}
