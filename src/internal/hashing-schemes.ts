/** A Canton hashing scheme a transaction is prepared under. V3 and V4 bound the transaction's record time; V2 does not. */
export type CantonHashingScheme =
  | "HASHING_SCHEME_VERSION_V2"
  | "HASHING_SCHEME_VERSION_V3"
  | "HASHING_SCHEME_VERSION_V4";

/**
 * The prepared-transaction hashing schemes this SDK accepts: V2, V3 and V4, each one canton-protocol hashes. V4 (Canton
 * 3.6) transactions can carry external calls; the SDK reads them from the transaction and shows every one before the
 * party signs (`CantonPrivyPreparedOperation.externalCalls`, `describeCantonPrivySigningIntent`). A scheme is accepted
 * only when every effect it can carry is shown before signing.
 */
export const PRIVY_HASHING_SCHEMES: readonly CantonHashingScheme[] =
  Object.freeze([
    "HASHING_SCHEME_VERSION_V2",
    "HASHING_SCHEME_VERSION_V3",
    "HASHING_SCHEME_VERSION_V4",
  ]);

/** Whether `value` is one of {@link PRIVY_HASHING_SCHEMES}. */
export function isPrivyHashingScheme(
  value: unknown,
): value is CantonHashingScheme {
  return PRIVY_HASHING_SCHEMES.some((scheme) => scheme === value);
}

/**
 * Whether the scheme's hash covers the transaction's `maxRecordTime` (V3 and V4, whose metadata hashes alike), so the
 * backend sends the operation's expiry as `maxRecordTime` and requires it in the transaction. V2's hash cannot cover
 * one (`FIELD_NOT_COVERED_BY_SCHEME`).
 */
export function signsMaxRecordTime(scheme: CantonHashingScheme): boolean {
  return scheme !== "HASHING_SCHEME_VERSION_V2";
}
