/**
 * Pure party-step helpers for an app's own party picker: checking a new party's hint, and turning `listParties`'
 * answer plus the app's own party policy into rows and a returning visit's pick. No I/O, no UI copy: codes only.
 * Browser-safe; re-exported from the root entry.
 */
import type { CantonPrivyKnownParty } from "../index.js";

/** The longest new party hint {@link validateCantonPrivyPartyHint} accepts. */
export const CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH = 40;

const NEW_PARTY_HINT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]*$/u;

/**
 * Why a new party hint is refused:
 *
 * - `empty`: nothing but whitespace.
 * - `too-long`: more than {@link CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH} characters.
 * - `charset`: not a letter or digit followed by letters, digits, `-` and `_`.
 * - `taken`: one of the key's parties already has it (use that party instead).
 */
export type CantonPrivyPartyHintError =
  "empty" | "too-long" | "charset" | "taken";

/**
 * Checks a hint the user typed for a **new** party, after trimming it: null when it is fine, else why not. `taken` is
 * the hints the key's parties already have (`listParties`' `partyHint`s, or {@link cantonPrivyPartyChoices}' rows).
 *
 * Only for new names: an existing party keeps its hint, which may be an older, longer one (rc.6's
 * `privy-<16 hex>` passes, but parties made by other tools may not), so check `taken` first and recover an existing
 * party by its own hint without validating it. The rule is deliberately narrower than what the participant accepts,
 * so a hint is short, readable and safe in a URL. The hint is public and permanent on the ledger: never personal data.
 */
export function validateCantonPrivyPartyHint(
  hint: string,
  taken: readonly string[] = [],
): CantonPrivyPartyHintError | null {
  const trimmed = typeof hint === "string" ? hint.trim() : "";
  if (trimmed === "") return "empty";
  if (trimmed.length > CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH)
    return "too-long";
  if (!NEW_PARTY_HINT_PATTERN.test(trimmed)) return "charset";
  if (taken.includes(trimmed)) return "taken";
  return null;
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
  const separator = stored.indexOf("::");
  if (separator <= 0) return null;
  return stored.slice(separator + 2) === publicKeyFingerprint ? stored : null;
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
  const separator = storedPartyId.indexOf("::");
  return {
    partyId: storedPartyId,
    partyHint: storedPartyId.slice(0, separator),
    hostedHere: true,
  };
}

/**
 * The party step's rows: `parties` in the order given (`listParties` sorts by hint), then the app's stored party when
 * the list left it out. `publicKeyFingerprint` is the wallet key's fingerprint (`deriveCantonEd25519PublicKeyFingerprint`),
 * which keeps another key's stored party out.
 */
export function cantonPrivyPartyChoices(input: {
  readonly parties: readonly CantonPrivyKnownParty[];
  readonly publicKeyFingerprint: string;
  readonly currentPartyId?: string | null;
  readonly partyPolicy?: CantonPrivyPartyPolicy;
}): CantonPrivyPartyChoice[] {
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

/**
 * The party a returning visit can recover on its own (recovery only reads: no approval, no signature), or null to wait
 * for the user's choice: the app's stored party first (listed and hosted here, or left out of a list cut short), so the
 * app and its record agree; else the hint this wallet used last time (`rememberedHint`), when it is listed and hosted
 * here.
 */
export function preferredCantonPrivyParty(input: {
  readonly parties: readonly CantonPrivyKnownParty[];
  readonly publicKeyFingerprint: string;
  readonly rememberedHint?: string | null;
  readonly partyPolicy?: CantonPrivyPartyPolicy;
}): CantonPrivyKnownParty | null {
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

/**
 * Why "create party" with `hint` waits, or null: `policy` while the app's `choiceBlocker` is set (show it), else
 * {@link validateCantonPrivyPartyHint} against every row's hint (`taken` when the key already has it: use that row).
 */
export function cantonPrivyCreatePartyBlocker(input: {
  readonly hint: string;
  readonly choices: readonly Pick<CantonPrivyKnownParty, "partyHint">[];
  readonly partyPolicy?: CantonPrivyPartyPolicy;
}): CantonPrivyPartyHintError | "policy" | null {
  const blocker = input.partyPolicy?.choiceBlocker;
  if (typeof blocker === "string" && blocker !== "") return "policy";
  return validateCantonPrivyPartyHint(
    input.hint,
    input.choices.map((choice) => choice.partyHint),
  );
}
