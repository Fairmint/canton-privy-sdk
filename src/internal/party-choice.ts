/**
 * Pure party-step helpers for an app's own party picker: checking a new party's hint, and turning `listParties`'
 * answer plus the app's own party policy into rows and a returning visit's pick. No I/O, no UI copy: codes only.
 * Browser-safe; re-exported from the `/browser` entry.
 */
import {
  parsePartyId,
  readPartyNamespace,
} from "@fairmint/canton-protocol/party";
import {
  validateNewPartyHint,
  type CantonPrivyPartyHintError,
} from "./party-hints.js";
import type { CantonPrivyKnownParty } from "../core/wire.js";

export type { CantonPrivyPartyHintError } from "./party-hints.js";

/**
 * Checks a hint the user typed for a **new** party, exactly as given (never trimmed: a stray space is `charset`, so
 * trim the input in your form first): null when it is fine, else why not. `taken` is
 * the hints the key's parties already have (`listParties`' `partyHint`s, or {@link cantonPrivyPartyChoices}' rows).
 *
 * Only for new names: an existing party keeps its hint, which may be longer or use other characters (for example one
 * made by another tool), so check `taken` first and recover an existing
 * party by its own hint without validating it. The rule is deliberately narrower than what the participant accepts,
 * so a hint is short, readable and safe in a URL. The hint is public and permanent on the ledger: never personal data.
 */
export function validateCantonPrivyPartyHint(
  hint: string,
  taken: readonly string[] = [],
): CantonPrivyPartyHintError | null {
  return validateNewPartyHint(hint, taken);
}

/**
 * The app's own facts about the user's party, which the SDK never derives: pass what the app's server answered.
 */
export interface CantonPrivyPartyPolicy {
  /**
   * The party the app stored for this user, or null. One of another key (its namespace is not `publicKeyFingerprint`)
   * is ignored. When a list cut short left it out, it is still offered: the participant that stored it hosts it, so it
   * is recovered by its hint.
   */
  readonly storedPartyId?: string | null;
  /**
   * Why the app refuses to take a new or chosen party as the user's party right now (an app code or sentence), or
   * null. The SDK does not interpret it; {@link cantonPrivyCreatePartyBlocker} answers `policy` while it is set.
   */
  readonly choiceBlocker?: string | null;
}

/** A row of the party step: one of the key's parties, and what the app knows about it. */
export interface CantonPrivyPartyChoice extends CantonPrivyKnownParty {
  /** The party in use now. */
  readonly current: boolean;
  /** The app's stored party ({@link CantonPrivyPartyPolicy.storedPartyId}). */
  readonly stored: boolean;
  /** False for the stored party when the list left it out (a list cut short): it is recovered by its hint. */
  readonly listed: boolean;
  /** Why it cannot be used here: `not-hosted` (this participant does not host it, so it cannot sign here), or null. */
  readonly blocker: "not-hosted" | null;
}

/** The stored party when it is this key's, else null. */
function storedPartyOfKey(
  partyPolicy: CantonPrivyPartyPolicy | undefined,
  publicKeyFingerprint: string,
): string | null {
  const stored = partyPolicy?.storedPartyId;
  if (typeof stored !== "string" || publicKeyFingerprint === "") return null;
  return readPartyNamespace(stored) === publicKeyFingerprint ? stored : null;
}

/** The stored party as a known party when the list left it out, else null. */
function unlistedStoredParty(
  parties: readonly CantonPrivyKnownParty[],
  storedPartyId: string | null,
): CantonPrivyKnownParty | null {
  if (
    !storedPartyId ||
    parties.some((party) => party.partyId === storedPartyId)
  ) {
    return null;
  }
  const parsed = parsePartyId(storedPartyId);
  if (parsed === null) return null;
  return {
    partyId: storedPartyId,
    partyHint: parsed.partyHint,
    hostedHere: true,
  };
}

/** The options of {@link cantonPrivyPartyChoices}. */
export interface CantonPrivyPartyChoicesOptions {
  /** The key's parties, as `listParties` answers them. */
  readonly parties: readonly CantonPrivyKnownParty[];
  /** The wallet key's Canton fingerprint. */
  readonly publicKeyFingerprint: string;
  /** The party in use, when there is one. */
  readonly currentPartyId?: string | null;
  /** The app's stored party and its own refusal to choose, when it has any. */
  readonly partyPolicy?: CantonPrivyPartyPolicy;
}

/**
 * The party step's rows: `parties` in the order given (`listParties` sorts by hint), then the app's stored party when
 * the list left it out. `publicKeyFingerprint` is the wallet key's fingerprint (`fingerprintEd25519PublicKey`),
 * which keeps another key's stored party out.
 */
export function cantonPrivyPartyChoices(
  input: CantonPrivyPartyChoicesOptions,
): CantonPrivyPartyChoice[] {
  const storedPartyId = storedPartyOfKey(
    input.partyPolicy,
    input.publicKeyFingerprint,
  );
  const current = input.currentPartyId ?? null;
  const rows: CantonPrivyPartyChoice[] = input.parties.map((party) => ({
    partyId: party.partyId,
    partyHint: party.partyHint,
    hostedHere: party.hostedHere,
    current: party.partyId === current,
    stored: party.partyId === storedPartyId,
    listed: true,
    blocker: party.hostedHere ? null : "not-hosted",
  }));
  const unlisted = unlistedStoredParty(input.parties, storedPartyId);
  if (unlisted) {
    rows.push({
      ...unlisted,
      current: unlisted.partyId === current,
      stored: true,
      listed: false,
      blocker: null,
    });
  }
  return rows;
}

/** The options of {@link preferredCantonPrivyParty}. */
export interface PreferredCantonPrivyPartyOptions {
  /** The key's parties, as `listParties` answers them. */
  readonly parties: readonly CantonPrivyKnownParty[];
  /** The wallet key's Canton fingerprint. */
  readonly publicKeyFingerprint: string;
  /** The hint this wallet used last, when the app remembered it. */
  readonly rememberedHint?: string | null;
  /** The app's stored party, when it has one. */
  readonly partyPolicy?: CantonPrivyPartyPolicy;
}

/**
 * The party a returning visit can recover on its own (recovery only reads: no approval, no signature), or null to wait
 * for the user's choice: the app's stored party first (listed and hosted here, or left out of a list cut short), so the
 * app and its record agree; else the hint this wallet used last time (`rememberedHint`), when it is listed and hosted
 * here.
 */
export function preferredCantonPrivyParty(
  input: PreferredCantonPrivyPartyOptions,
): CantonPrivyKnownParty | null {
  const storedPartyId = storedPartyOfKey(
    input.partyPolicy,
    input.publicKeyFingerprint,
  );
  const hosted = input.parties.filter((party) => party.hostedHere);
  const remembered = input.rememberedHint ?? null;
  return (
    hosted.find((party) => party.partyId === storedPartyId) ??
    unlistedStoredParty(input.parties, storedPartyId) ??
    (remembered === null
      ? undefined
      : hosted.find((party) => party.partyHint === remembered)) ??
    null
  );
}

/** The options of {@link cantonPrivyCreatePartyBlocker}. */
export interface CantonPrivyCreatePartyBlockerOptions {
  /** The hint the user typed. */
  readonly hint: string;
  /** The party step's rows, whose hints are taken. */
  readonly choices: readonly Pick<CantonPrivyKnownParty, "partyHint">[];
  /** The app's own refusal to create, when it has one. */
  readonly partyPolicy?: CantonPrivyPartyPolicy;
}

/**
 * Why "create party" with `hint` waits, or null: `policy` while the app's `choiceBlocker` is set (show it), else
 * {@link validateCantonPrivyPartyHint} against every row's hint (`taken` when the key already has it: use that row).
 */
export function cantonPrivyCreatePartyBlocker(
  input: CantonPrivyCreatePartyBlockerOptions,
): CantonPrivyPartyHintError | "policy" | null {
  const blocker = input.partyPolicy?.choiceBlocker;
  if (typeof blocker === "string" && blocker !== "") return "policy";
  return validateCantonPrivyPartyHint(
    input.hint,
    input.choices.map((choice) => choice.partyHint),
  );
}
