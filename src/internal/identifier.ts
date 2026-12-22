/**
 * The one rule for caller-supplied identifiers (audience, party hint, request ID, URL): trimmed, non-empty, at most 256
 * characters, no line break. Keep this module free of runtime imports: the root entry and the provider core share it.
 */
export function normalizeIdentifier(value: unknown): string | undefined {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized || normalized.length > 256 || /[\r\n]/u.test(normalized)) {
    return undefined;
  }
  return normalized;
}

/**
 * Whether `value` is a string with leading or trailing whitespace. A party hint is refused then, never trimmed: the hint
 * is permanent on the ledger, and every layer must derive the same party ID from it.
 */
export function hasSurroundingWhitespace(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  // Whitespace alone is an empty hint (refused as invalid), not a hint with surrounding whitespace.
  return trimmed !== "" && trimmed !== value;
}

/** The refusal message for a party hint with surrounding whitespace. */
export const PARTY_HINT_WHITESPACE_MESSAGE =
  "partyHint must not start or end with whitespace: trim it before passing it (a hint is never trimmed for you).";
