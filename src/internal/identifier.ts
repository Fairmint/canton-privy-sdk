/**
 * The one rule for caller-supplied identifiers (audience, party hint, request ID, URL): trimmed, non-empty, at most
 * 256 characters, no line break. A module of its own with no runtime imports, so the root entry (which derives party
 * IDs) and the provider core (which imports the root) share it. Not a package entry point.
 */
export function normalizeIdentifier(value: unknown): string | undefined {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized || normalized.length > 256 || /[\r\n]/u.test(normalized)) {
    return undefined;
  }
  return normalized;
}
