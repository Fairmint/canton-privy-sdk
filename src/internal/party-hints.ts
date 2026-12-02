/**
 * Fairmint's naming policy for new party hints: a short, readable suggestion, and the check of a hint a user typed.
 * Pure and browser-safe. Canton's own rules for a hint (Daml-LF Party characters, at most 185, no `::`) are
 * `@fairmint/canton-protocol`'s `isPartyHint`; this policy is deliberately narrower (40 characters, URL-safe), and is
 * this package's, not Canton's. A party ID already carries its key's fingerprint, so a hint only has to be unique among
 * that key's own parties. The hint is public and permanent on the ledger (every counterparty, Scan and explorers see
 * the party ID): never a name, email or other personal data. Internal: the root re-exports it under its own names.
 *
 * Ported from @fairmint/canton-node-sdk 0.0.297 src/external-parties/hints.ts (MIT), with the same answers; its
 * copyright and permission notice ship in this package's LICENSE ("Third-party notice").
 */

/** The hint {@link suggestPartyHint} uses when given no base name. */
export const DEFAULT_PARTY_HINT = "wallet";

/** The longest base {@link suggestPartyHint} keeps, before any `-2`, `-3`, ... suffix. */
const MAX_SUGGESTED_PARTY_HINT_BASE_LENGTH = 24;

/** The longest new party hint {@link validateNewPartyHint} accepts. */
export const MAX_NEW_PARTY_HINT_LENGTH = 40;

/** The most characters of `base` {@link suggestPartyHint} reads: far more than it keeps. */
const MAX_BASE_INPUT_LENGTH = 1_000;

const NEW_PARTY_HINT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]*$/u;

/**
 * Why a new party hint is refused:
 *
 * - `empty`: nothing but whitespace.
 * - `too-long`: more than {@link MAX_NEW_PARTY_HINT_LENGTH} characters.
 * - `charset`: not a letter or digit followed by letters, digits, `-` and `_`.
 * - `taken`: one of the key's parties already has it (use that party instead).
 */
export type NewPartyHintError = "empty" | "too-long" | "charset" | "taken";

/**
 * A short, readable party hint, unique among the key's parties: `base` reduced to lowercase letters, digits and dashes
 * (at most {@link MAX_SUGGESTED_PARTY_HINT_BASE_LENGTH} characters), else {@link DEFAULT_PARTY_HINT}, then `-2`, `-3`,
 * ... until it is not one of `taken` (the hints of the key's parties).
 */
export function suggestPartyHint(
  options: { readonly base?: string; readonly taken?: Iterable<string> } = {},
): string {
  const base = reduceHintBase(options.base) || DEFAULT_PARTY_HINT;
  const taken = new Set(options.taken ?? []);
  if (!taken.has(base)) return base;
  for (let suffix = 2; ; suffix += 1) {
    const hint = `${base}-${suffix}`;
    if (!taken.has(hint)) return hint;
  }
}

/**
 * Checks a hint the user typed for a **new** party, after trimming it: null when it is fine, else why not. `taken` is
 * the hints the key's parties already have.
 */
export function validateNewPartyHint(
  hint: string,
  taken: readonly string[] = [],
): NewPartyHintError | null {
  // Not trimmed: the SDK refuses a hint with surrounding whitespace rather than trimming it, so a typed hint with a
  // stray space fails here ("charset") and the app's form trims it. Whitespace alone is "empty".
  const value = typeof hint === "string" ? hint : "";
  if (value.trim() === "") return "empty";
  if (value.length > MAX_NEW_PARTY_HINT_LENGTH) return "too-long";
  if (!NEW_PARTY_HINT_PATTERN.test(value)) return "charset";
  if (taken.includes(value)) return "taken";
  return null;
}

/** `value` without leading and trailing dashes. */
function trimDashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === "-") start += 1;
  while (end > start && value[end - 1] === "-") end -= 1;
  return value.slice(start, end);
}

/**
 * `value` reduced to a suggestion base: lowercase letters, digits and dashes, at most
 * {@link MAX_SUGGESTED_PARTY_HINT_BASE_LENGTH} characters, no leading or trailing dash; '' when nothing is left. Linear
 * time: the input is bounded first, and dashes are trimmed without a backtracking pattern.
 */
function reduceHintBase(value: unknown): string {
  const reduced = (typeof value === "string" ? value : "")
    .slice(0, MAX_BASE_INPUT_LENGTH)
    .normalize("NFKD")
    .replace(/[̀-ͯ]/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "-");
  return trimDashes(
    trimDashes(reduced).slice(0, MAX_SUGGESTED_PARTY_HINT_BASE_LENGTH),
  );
}
