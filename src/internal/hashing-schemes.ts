/**
 * The prepared-transaction hashing schemes this SDK accepts: V2 and V3. canton-protocol also hashes V4 (Canton 3.6),
 * whose transactions can carry external calls the SDK does not yet read back or show, so it is refused until it does:
 * a scheme is accepted only when every effect it can carry is shown before signing.
 */
export const PRIVY_HASHING_SCHEMES = Object.freeze([
  "HASHING_SCHEME_VERSION_V2",
  "HASHING_SCHEME_VERSION_V3",
] as const);

export type PrivyHashingScheme = (typeof PRIVY_HASHING_SCHEMES)[number];

/** Whether `value` is one of {@link PRIVY_HASHING_SCHEMES}. */
export function isPrivyHashingScheme(
  value: unknown,
): value is PrivyHashingScheme {
  return PRIVY_HASHING_SCHEMES.some((scheme) => scheme === value);
}
