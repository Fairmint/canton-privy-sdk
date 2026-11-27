/**
 * External-party identity and discovery, browser-safe (Uint8Array and `@noble/hashes`, no `Buffer`, no `node:`).
 *
 * Ported from @fairmint/canton-node-sdk 0.0.297 src/external-parties (MIT, errors.ts, keys.ts, hints.ts and
 * discovery.ts; directory.ts, the scan over a Ledger JSON API client, stays in node-sdk and is used only by the
 * `@fairmint/canton-privy-sdk/node-sdk` entry), kept identical by test/external-parties.test.ts, so the core needs no
 * Canton client. Every message, code and the error brand are node-sdk's, so an {@link ExternalPartyError} from either
 * copy is recognised by both. Internal: not part of the public API.
 *
 * The ported code is Copyright (c) 2024 Fairmint, under the MIT License; its copyright and permission notice ship in
 * this package's LICENSE ("Third-party notice").
 */
import { sha256 } from "@noble/hashes/sha2.js";

// --- errors.ts ---

/**
 * The external-party module's one error type. Browser-safe: no Node or SDK dependency, and matched by a brand rather
 * than `instanceof`, so it is recognised across copies of this module.
 */

/**
 * Why an external-party call failed:
 *
 * - `INVALID_INPUT`: a key, fingerprint, hint, option or argument the caller passed is not valid.
 * - `INVALID_RESPONSE`: the participant (or a `listParties` / `findParty` callback) answered something unreadable.
 * - `ABORTED`: the caller's `signal` aborted the call.
 * - `LIST_FAILED`: reading the participant's party list failed; `cause` is the ledger client's error.
 * - `LOOKUP_FAILED`: an exact party lookup failed; `cause` is the ledger client's error.
 */
export type ExternalPartyErrorCode =
  | "INVALID_INPUT"
  | "INVALID_RESPONSE"
  | "ABORTED"
  | "LIST_FAILED"
  | "LOOKUP_FAILED";

const BRAND = Symbol.for("@fairmint/canton-node-sdk/ExternalPartyError");

export class ExternalPartyError extends Error {
  public override readonly name = "ExternalPartyError";
  public readonly code: ExternalPartyErrorCode;
  /** For `LOOKUP_FAILED`, and `ABORTED` or `INVALID_RESPONSE` of a lookup: the party ID that was looked up. */
  public readonly partyId: string | undefined;

  constructor(
    code: ExternalPartyErrorCode,
    message: string,
    options: { readonly cause?: unknown; readonly partyId?: string } = {},
  ) {
    super(message);
    this.code = code;
    this.partyId = options.partyId;
    if ("cause" in options) {
      Object.defineProperty(this, "cause", {
        value: options.cause,
        enumerable: false,
        writable: true,
      });
    }
    Object.defineProperty(this, BRAND, { value: true });
  }
}

/** Whether `error` is an {@link ExternalPartyError} (of any copy of this module), optionally with one of `codes`. */
export function isExternalPartyError(
  error: unknown,
  ...codes: readonly ExternalPartyErrorCode[]
): error is ExternalPartyError {
  if (
    typeof error !== "object" ||
    error === null ||
    (error as Record<symbol, unknown>)[BRAND] !== true
  )
    return false;
  return (
    codes.length === 0 || codes.includes((error as ExternalPartyError).code)
  );
}

export function invalidInput(message: string): ExternalPartyError {
  return new ExternalPartyError("INVALID_INPUT", message);
}

// --- keys.ts ---

/**
 * Canton external-party identity for an Ed25519 key, browser-safe (Uint8Array and `@noble/hashes`, no `Buffer`, no
 * `node:crypto`):
 *
 * - Fingerprint = `1220` + hex(sha256(int32be(12) || rawKey)): Canton's SHA-256 multihash of the key, hash purpose 12;
 * - Party ID = `hint::fingerprint`;
 * - A party's namespace is what follows its one `::`.
 *
 * The Node helpers of the same names under `utils/external-signing` (`canton-protocol.ts`) hash through this module and
 * throw the SDK's `ValidationError`; these throw {@link ExternalPartyError} (`INVALID_INPUT`).
 */

const ED25519_DER_X509_PREFIX = Uint8Array.of(
  0x30,
  0x2a,
  0x30,
  0x05,
  0x06,
  0x03,
  0x2b,
  0x65,
  0x70,
  0x03,
  0x21,
  0x00,
);
const ED25519_RAW_PUBLIC_KEY_LENGTH = 32;
const ED25519_DER_X509_PUBLIC_KEY_LENGTH =
  ED25519_DER_X509_PREFIX.length + ED25519_RAW_PUBLIC_KEY_LENGTH;
const CANTON_PUBLIC_KEY_FINGERPRINT_HASH_PURPOSE = 12;
const CANTON_SHA256_MULTIHASH_PREFIX_HEX = "1220";
const CANTON_FINGERPRINT_PATTERN = /^1220[0-9a-f]{64}$/;
/** The longest party ID this module builds: a Daml-LF Party is at most 255 characters (`LedgerPartyIdSchema`). */
export const MAX_EXTERNAL_PARTY_ID_LENGTH = 255;
/** The characters a Daml-LF Party may hold (`LedgerPartyIdSchema`): ASCII letters, digits, space, `:`, `-` and `_`. */
const DAML_PARTY_CHARACTERS = /^[A-Za-z0-9:_ -]+$/;

/**
 * Whether `hint` can start a party ID: non-empty, only Daml-LF Party characters, no `::` and no trailing `:` (which
 * would run into the separator). Not trimmed.
 */
export function isExternalPartyHint(hint: unknown): hint is string {
  return (
    typeof hint === "string" &&
    hint.length > 0 &&
    DAML_PARTY_CHARACTERS.test(hint) &&
    !hint.includes("::") &&
    !hint.endsWith(":")
  );
}
const ED25519_FIELD_PRIME_LE = hexToBytes(
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
);
const ED25519_SMALL_ORDER_PUBLIC_KEYS_HEX: ReadonlySet<string> = new Set([
  // The eight small-order points (the torsion subgroup), compared with the sign bit cleared: the identity (order 1),
  // y = -1 (order 2), y = 0 (order 4) and the two order-8 y coordinates. Their sign-bit twins match the same entries.
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
]);

/**
 * The raw 32-byte Ed25519 key of a raw (32 bytes) or DER X.509 SubjectPublicKeyInfo (44 bytes) key, base64 or
 * base64url. Refuses a non-canonical encoding and the small-order points, as Canton does.
 */
export function decodeEd25519PublicKey(publicKeyBase64: string): Uint8Array {
  const key = decodeBase64(publicKeyBase64);
  let raw: Uint8Array;
  if (key.length === ED25519_RAW_PUBLIC_KEY_LENGTH) {
    raw = key;
  } else if (
    key.length === ED25519_DER_X509_PUBLIC_KEY_LENGTH &&
    ED25519_DER_X509_PREFIX.every((byte, index) => key[index] === byte)
  ) {
    raw = key.slice(ED25519_DER_X509_PREFIX.length);
  } else {
    throw invalidInput(
      `Invalid Ed25519 public key length: ${key.length}; expected raw 32 bytes or DER-wrapped 44 bytes`,
    );
  }
  assertCanonicalEd25519PublicKey(raw);
  return raw;
}

/** Canton's DER X.509 SubjectPublicKeyInfo encoding (base64) of a raw or DER Ed25519 public key. */
export function normalizeEd25519PublicKeyForCanton(
  publicKeyBase64: string,
): string {
  const raw = decodeEd25519PublicKey(publicKeyBase64);
  const der = new Uint8Array(ED25519_DER_X509_PUBLIC_KEY_LENGTH);
  der.set(ED25519_DER_X509_PREFIX);
  der.set(raw, ED25519_DER_X509_PREFIX.length);
  return bytesToBase64(der);
}

/** The Canton fingerprint of a raw 32-byte Ed25519 key: `1220` + hex(sha256(int32be(12) || rawKey)). */
export function fingerprintRawEd25519PublicKey(
  rawPublicKey: Uint8Array,
): string {
  if (rawPublicKey.length !== ED25519_RAW_PUBLIC_KEY_LENGTH) {
    throw invalidInput(
      `Invalid Ed25519 public key length: ${rawPublicKey.length}; expected raw 32 bytes`,
    );
  }
  const payload = new Uint8Array(4 + ED25519_RAW_PUBLIC_KEY_LENGTH);
  new DataView(payload.buffer).setInt32(
    0,
    CANTON_PUBLIC_KEY_FINGERPRINT_HASH_PURPOSE,
    false,
  );
  payload.set(rawPublicKey, 4);
  return `${CANTON_SHA256_MULTIHASH_PREFIX_HEX}${bytesToHex(sha256(payload))}`;
}

/** The Canton fingerprint (`1220…`, 68 lowercase hex characters) of a raw or DER Ed25519 public key in base64. */
export function deriveCantonEd25519PublicKeyFingerprint(
  publicKeyBase64: string,
): string {
  return fingerprintRawEd25519PublicKey(
    decodeEd25519PublicKey(publicKeyBase64),
  );
}

/** Whether `value` is a Canton SHA-256 multihash fingerprint: `1220` and 64 lowercase hex characters. */
export function isCantonPublicKeyFingerprint(value: unknown): value is string {
  return typeof value === "string" && CANTON_FINGERPRINT_PATTERN.test(value);
}

/** A Canton fingerprint's length: `1220` and 64 hex characters. */
const CANTON_FINGERPRINT_LENGTH = 68;

/** The trimmed hint, if it is non-empty, holds only Daml-LF Party characters, no `::` and no trailing `:`. */
function checkExternalPartyHint(partyHint: string): string {
  const hint = typeof partyHint === "string" ? partyHint.trim() : "";
  if (hint === "") throw invalidInput("partyHint is required");
  // A trailing ':' would run into the separator (`wallet:` gives `wallet:::…`, which no reader parses).
  if (hint.includes("::") || hint.endsWith(":")) {
    throw invalidInput(
      'partyHint cannot include the reserved "::" separator or end with ":"',
    );
  }
  if (!isExternalPartyHint(hint)) {
    throw invalidInput(
      'partyHint may hold only ASCII letters, digits, spaces, ":", "-" and "_"',
    );
  }
  return hint;
}

function partyIdTooLong(): ExternalPartyError {
  return invalidInput(
    `partyHint is too long: the party id would exceed ${MAX_EXTERNAL_PARTY_ID_LENGTH} characters`,
  );
}

/**
 * The trimmed hint, checked as {@link buildExternalPartyId} checks it but without the key (same `INVALID_INPUT`
 * messages): non-empty, only Daml-LF Party characters, no `::` and no trailing `:`, and short enough that
 * `hint::fingerprint` stays within {@link MAX_EXTERNAL_PARTY_ID_LENGTH} characters (a fingerprint always has 68).
 * Not in node-sdk: it lets a caller refuse a hint before it has the key.
 */
export function checkPartyIdHint(partyHint: string): string {
  const hint = checkExternalPartyHint(partyHint);
  if (
    hint.length + "::".length + CANTON_FINGERPRINT_LENGTH >
    MAX_EXTERNAL_PARTY_ID_LENGTH
  ) {
    throw partyIdTooLong();
  }
  return hint;
}

/**
 * The party ID `hint::fingerprint`. The hint is trimmed; it must be non-empty, hold only Daml-LF Party characters, no
 * `::` and no trailing `:`, and leave the ID within {@link MAX_EXTERNAL_PARTY_ID_LENGTH} characters. The fingerprint
 * must be a lowercase SHA-256 multihash. Checked in node-sdk's order (hint, fingerprint, length).
 */
export function buildExternalPartyId(
  partyHint: string,
  publicKeyFingerprint: string,
): string {
  const hint = checkExternalPartyHint(partyHint);
  if (!isCantonPublicKeyFingerprint(publicKeyFingerprint)) {
    throw invalidInput(
      "publicKeyFingerprint must be a Canton SHA-256 multihash (1220 and 64 lowercase hex characters)",
    );
  }
  const partyId = `${hint}::${publicKeyFingerprint}`;
  if (partyId.length > MAX_EXTERNAL_PARTY_ID_LENGTH) throw partyIdTooLong();
  return partyId;
}

/** The parts of a `hint::namespace` party ID (exactly one `::`, both sides non-empty), or null. Not trimmed. */
export function parseExternalPartyId(
  partyId: unknown,
): { readonly partyHint: string; readonly namespace: string } | null {
  if (typeof partyId !== "string") return null;
  const separator = partyId.indexOf("::");
  if (
    separator <= 0 ||
    separator !== partyId.lastIndexOf("::") ||
    separator + 2 >= partyId.length
  )
    return null;
  return {
    partyHint: partyId.slice(0, separator),
    namespace: partyId.slice(separator + 2),
  };
}

/** The namespace of a `hint::namespace` party ID (for an external party, its key's fingerprint), or null. */
export function readPartyNamespace(partyId: unknown): string | null {
  return parseExternalPartyId(partyId)?.namespace ?? null;
}

function assertCanonicalEd25519PublicKey(raw: Uint8Array): void {
  // Compared with the sign bit cleared, so both x signs of a small-order y (00..80 is the order-4 point) are refused.
  const encodedY = Uint8Array.from(raw);
  encodedY[ED25519_RAW_PUBLIC_KEY_LENGTH - 1] =
    (encodedY[ED25519_RAW_PUBLIC_KEY_LENGTH - 1] ?? 0) & 0x7f;
  if (ED25519_SMALL_ORDER_PUBLIC_KEYS_HEX.has(bytesToHex(encodedY))) {
    throw invalidInput(
      "Invalid Ed25519 public key: a small-order point is not safe for Canton signing",
    );
  }
  // The encoded y coordinate (sign bit cleared) must be below the field prime.
  for (let index = ED25519_RAW_PUBLIC_KEY_LENGTH - 1; index >= 0; index -= 1) {
    const byte =
      (raw[index] ?? 0) &
      (index === ED25519_RAW_PUBLIC_KEY_LENGTH - 1 ? 0x7f : 0xff);
    const prime = ED25519_FIELD_PRIME_LE[index] ?? 0;
    if (byte < prime) return;
    if (byte > prime) break;
  }
  throw invalidInput("Invalid Ed25519 public key: not canonically encoded");
}

function decodeBase64(value: string): Uint8Array {
  const normalized =
    typeof value === "string"
      ? value.trim().replace(/-/g, "+").replace(/_/g, "/")
      : "";
  const unpadded = trimTrailingPadding(normalized);
  // Padding is optional, but when present it must complete the last quantum (as the Node decoder requires).
  if (
    !/^[A-Za-z0-9+/]+={0,2}$/.test(normalized) ||
    unpadded.length % 4 === 1 ||
    (unpadded.length !== normalized.length && normalized.length % 4 !== 0)
  ) {
    throw invalidInput("publicKeyBase64 must be base64-encoded");
  }
  const padded = unpadded.padEnd(
    unpadded.length + ((4 - (unpadded.length % 4)) % 4),
    "=",
  );
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw invalidInput("publicKeyBase64 must be base64-encoded");
  }
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  // Refuse trailing bits that do not round-trip (a non-canonical encoding).
  if (trimTrailingPadding(bytesToBase64(bytes)) !== unpadded) {
    throw invalidInput("publicKeyBase64 must be base64-encoded");
  }
  return bytes;
}

/** `value` without trailing `=`, in linear time (no backtracking pattern on caller input). */
function trimTrailingPadding(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === "=") end -= 1;
  return value.slice(0, end);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

// --- hints.ts ---

/**
 * Party hints for new external parties: a short, readable suggestion, and the check of a hint a user typed. Pure and
 * browser-safe. A party ID already carries its key's fingerprint, so a hint only has to be unique among that key's own
 * parties. The hint is public and permanent on the ledger (every counterparty, Scan and explorers see the party ID):
 * never a name, email or other personal data.
 */

/** The hint {@link suggestExternalPartyHint} uses when given no base name. */
export const DEFAULT_EXTERNAL_PARTY_HINT = "wallet";

/** The longest base {@link suggestExternalPartyHint} keeps, before any `-2`, `-3`, ... suffix. */
export const MAX_SUGGESTED_EXTERNAL_PARTY_HINT_BASE_LENGTH = 24;

/** The longest new party hint {@link validateExternalPartyHint} accepts. */
export const MAX_NEW_EXTERNAL_PARTY_HINT_LENGTH = 40;

/** The most characters of `base` {@link suggestExternalPartyHint} reads: far more than it keeps. */
const MAX_BASE_INPUT_LENGTH = 1_000;

const NEW_PARTY_HINT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]*$/u;

/**
 * Why a new party hint is refused:
 *
 * - `empty`: nothing but whitespace.
 * - `too-long`: more than {@link MAX_NEW_EXTERNAL_PARTY_HINT_LENGTH} characters.
 * - `charset`: not a letter or digit followed by letters, digits, `-` and `_`.
 * - `taken`: one of the key's parties already has it (use that party instead).
 */
export type ExternalPartyHintError = "empty" | "too-long" | "charset" | "taken";

/**
 * A short, readable party hint, unique among the key's parties: `base` reduced to lowercase letters, digits and dashes
 * (at most {@link MAX_SUGGESTED_EXTERNAL_PARTY_HINT_BASE_LENGTH} characters), else `fallback` reduced the same way
 * ({@link DEFAULT_EXTERNAL_PARTY_HINT} by default), then `-2`, `-3`, ... until it is not one of `taken` (the hints of
 * the key's parties). Pass an app label or a nickname the user picks as `base`.
 */
export function suggestExternalPartyHint(
  options: {
    readonly base?: string;
    readonly taken?: Iterable<string>;
    readonly fallback?: string;
  } = {},
): string {
  // A base, or the fallback, reduced to lowercase letters, digits and dashes and bounded; '' when nothing is left.
  const base =
    reduceHintBase(options.base) ||
    reduceHintBase(options.fallback) ||
    DEFAULT_EXTERNAL_PARTY_HINT;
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
 *
 * Only for new names: an existing party keeps its hint, which may be longer or use other characters, so check `taken`
 * first and use an existing party by its own hint without validating it. The rule is deliberately narrower than what
 * the participant accepts, so a hint is short, readable and safe in a URL.
 */
export function validateExternalPartyHint(
  hint: string,
  taken: readonly string[] = [],
): ExternalPartyHintError | null {
  const trimmed = typeof hint === "string" ? hint.trim() : "";
  if (trimmed === "") return "empty";
  if (trimmed.length > MAX_NEW_EXTERNAL_PARTY_HINT_LENGTH) return "too-long";
  if (!NEW_PARTY_HINT_PATTERN.test(trimmed)) return "charset";
  if (taken.includes(trimmed)) return "taken";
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
 * {@link MAX_SUGGESTED_EXTERNAL_PARTY_HINT_BASE_LENGTH} characters, no leading or trailing dash; '' when nothing is
 * left. Linear time: the input is bounded first, and dashes are trimmed without a backtracking pattern.
 */
function reduceHintBase(value: unknown): string {
  const reduced = (typeof value === "string" ? value : "")
    .slice(0, MAX_BASE_INPUT_LENGTH)
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "-");
  return trimDashes(
    trimDashes(reduced).slice(0, MAX_SUGGESTED_EXTERNAL_PARTY_HINT_BASE_LENGTH),
  );
}

// --- discovery.ts ---

/**
 * "Find every party this key controls": a key's parties from a party list, plus exact lookups of the hints the list may
 * not show. Pure orchestration over two callbacks, so it serves {@link createExternalPartyDirectory} and any other party
 * store (an app's own port, a test double) alike. Browser-safe.
 */

/** One of a key's parties. */
export interface ExternalPartyEntry {
  readonly partyId: string;
  /** What precedes `::` in the party ID. */
  readonly partyHint: string;
  /** Whether this participant hosts the party (it can prepare and submit for it here). */
  readonly hostedHere: boolean;
}

/** A key's parties, sorted by hint, and whether the party list they came from was read to its end. */
export interface ExternalPartyListing {
  readonly parties: readonly ExternalPartyEntry[];
  /**
   * False when the list was cut short (a page or time bound, or no list at all): a party the list and the exact lookups
   * did not show may still exist.
   */
  readonly complete: boolean;
}

/** {@link discoverExternalParties}' answer. */
export interface ExternalPartyDiscovery extends ExternalPartyListing {
  /**
   * False when hints were asked for, the list was not complete and there was no `findParty` to look them up: a hint
   * outside `parties` may then be taken. True otherwise.
   */
  readonly hintsChecked: boolean;
}

/** What a party list answers: party IDs (any namespace; only the key's are kept) and whether it was read to its end. */
export interface ExternalPartyListAnswer {
  readonly parties: ReadonlyArray<{
    readonly partyId: string;
    readonly hostedHere: boolean;
  }>;
  readonly complete: boolean;
}

/** What an exact party lookup answers. `hostedHere` omitted counts as hosted. */
export interface ExternalPartyLookupAnswer {
  readonly exists: boolean;
  readonly hostedHere?: boolean;
}

/** The most hints {@link discoverExternalParties} looks up in one call. */
export const MAX_EXTERNAL_PARTY_LOOKUP_HINTS = 16;

/**
 * A key's parties: what `listParties` answers in the key's namespace, plus an exact `findParty` of each of `hints` the
 * list did not show. The lookups run even when the list says complete (a cached list can predate a party allocated
 * since); with a complete list a failed lookup is skipped, with an incomplete one it fails the call (`LOOKUP_FAILED`).
 * Either callback may be left out: without `listParties` the answer is never complete; without `findParty` the hints
 * are not checked (`hintsChecked: false` when the list is incomplete).
 *
 * `signal` goes to each callback and each call is raced against it, so a callback that ignores it does not hold the
 * call open (`ABORTED`). A callback's failure is `LIST_FAILED` or `LOOKUP_FAILED` with its error as `cause` (an
 * {@link ExternalPartyError} `ABORTED` or `INVALID_RESPONSE` it throws passes through as it is), and an unreadable
 * answer is `INVALID_RESPONSE`. Nothing is recorded or allocated.
 */
export async function discoverExternalParties(input: {
  readonly publicKeyFingerprint: string;
  /** Hints to look up exactly (each non-empty, trimmed, without `::`); duplicates are looked up once. */
  readonly hints?: readonly string[];
  readonly signal?: AbortSignal;
  readonly listParties?: (request: {
    readonly signal?: AbortSignal;
  }) => Promise<ExternalPartyListAnswer>;
  readonly findParty?: (request: {
    readonly partyId: string;
    readonly signal?: AbortSignal;
  }) => Promise<ExternalPartyLookupAnswer>;
}): Promise<ExternalPartyDiscovery> {
  const { publicKeyFingerprint, signal, listParties, findParty } = input;
  if (!isCantonPublicKeyFingerprint(publicKeyFingerprint)) {
    throw invalidInput(
      "publicKeyFingerprint must be a Canton SHA-256 multihash (1220 and 64 lowercase hex characters)",
    );
  }
  const hints = input.hints ?? [];
  if (
    !Array.isArray(hints) ||
    hints.length > MAX_EXTERNAL_PARTY_LOOKUP_HINTS ||
    !hints.every(
      (hint) => isBoundedIdentifier(hint) && isExternalPartyHint(hint),
    )
  ) {
    throw invalidInput(
      `hints must be at most ${MAX_EXTERNAL_PARTY_LOOKUP_HINTS} trimmed party hints of Daml-LF Party characters, without "::" or a trailing ":"`,
    );
  }
  const found = new Map<string, boolean>();
  let complete = false;
  if (listParties !== undefined) {
    let listed: unknown;
    try {
      listed = await raceAbort(
        async () => listParties(signal ? { signal } : {}),
        signal,
        "The party listing was aborted.",
      );
    } catch (error) {
      if (isExternalPartyError(error, "ABORTED", "INVALID_RESPONSE"))
        throw error;
      throw new ExternalPartyError(
        "LIST_FAILED",
        "The participant could not list the parties.",
        { cause: error },
      );
    }
    if (!isListAnswer(listed)) {
      throw new ExternalPartyError(
        "INVALID_RESPONSE",
        "The party list is invalid.",
      );
    }
    for (const entry of listed.parties) {
      // Only the key's own parties, whatever the list answered.
      if (
        parseExternalPartyId(entry.partyId)?.namespace === publicKeyFingerprint
      ) {
        found.set(entry.partyId, entry.hostedHere);
      }
    }
    ({ complete } = listed);
  }
  const hintsChecked = !(
    !complete &&
    findParty === undefined &&
    hints.length > 0
  );
  if (findParty !== undefined) {
    for (const hint of new Set(hints)) {
      const partyId = `${hint}::${publicKeyFingerprint}`;
      if (found.has(partyId) || partyId.length > MAX_EXTERNAL_PARTY_ID_LENGTH)
        continue;
      let lookup: unknown;
      try {
        lookup = await raceAbort(
          async () => findParty(signal ? { partyId, signal } : { partyId }),
          signal,
          "The party lookup was aborted.",
          partyId,
        );
      } catch (error) {
        // An unreadable answer fails the call however it arrives (thrown, or returned and checked below).
        if (isExternalPartyError(error, "ABORTED", "INVALID_RESPONSE"))
          throw error;
        // With a complete list the lookups only add to it: a failed one is skipped, unless the call was aborted.
        if (complete && !signal?.aborted) continue;
        throw new ExternalPartyError(
          "LOOKUP_FAILED",
          "The participant could not look up the party.",
          {
            cause: error,
            partyId,
          },
        );
      }
      if (!isLookupAnswer(lookup)) {
        throw new ExternalPartyError(
          "INVALID_RESPONSE",
          "The party lookup is invalid.",
          { partyId },
        );
      }
      if (lookup.exists) found.set(partyId, lookup.hostedHere !== false);
    }
  }
  return Object.freeze({
    parties: sortedEntries(found),
    complete,
    hintsChecked,
  });
}

/** `parties` (party ID → hosted here) as frozen entries, sorted by hint (then party ID), in code-unit order. */
export function sortedEntries(
  parties: ReadonlyMap<string, boolean>,
): readonly ExternalPartyEntry[] {
  const entries = [...parties].map(([partyId, hostedHere]) =>
    Object.freeze({
      partyId,
      partyHint: partyId.slice(0, partyId.indexOf("::")),
      hostedHere,
    }),
  );
  entries.sort(
    (a, b) =>
      compare(a.partyHint, b.partyHint) || compare(a.partyId, b.partyId),
  );
  return Object.freeze(entries);
}

/** Awaits `start()`, unless `signal` aborts first (`ABORTED`); an already-aborted signal never starts it. */
export async function raceAbort<T>(
  start: () => Promise<T>,
  signal: AbortSignal | undefined,
  message: string,
  partyId?: string,
): Promise<T> {
  const aborted = (): ExternalPartyError =>
    new ExternalPartyError("ABORTED", message, {
      cause: signal?.reason,
      ...(partyId === undefined ? {} : { partyId }),
    });
  if (!signal) return start();
  if (signal.aborted) throw aborted();
  const promise = start();
  let onAbort: () => void = () => undefined;
  const abortedWait = new Promise<never>((_, reject) => {
    onAbort = () => reject(aborted());
    signal.addEventListener("abort", onAbort, { once: true });
    // `start()` may itself have aborted the signal, before the listener could hear it.
    if (signal.aborted) onAbort();
  });
  abortedWait.catch(() => undefined);
  promise.catch(() => undefined);
  try {
    return await Promise.race([promise, abortedWait]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

/** A string of 1 to 255 characters (a Daml-LF Party at most), trimmed, on one line: what a listing may answer. */
export function isBoundedIdentifier(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_EXTERNAL_PARTY_ID_LENGTH &&
    value.trim() === value &&
    !/[\r\n]/u.test(value)
  );
}

function isListAnswer(value: unknown): value is ExternalPartyListAnswer {
  if (typeof value !== "object" || value === null) return false;
  const { parties, complete } = value as Record<string, unknown>;
  return (
    typeof complete === "boolean" &&
    Array.isArray(parties) &&
    parties.every(
      (entry: unknown) =>
        typeof entry === "object" &&
        entry !== null &&
        isBoundedIdentifier((entry as Record<string, unknown>)["partyId"]) &&
        typeof (entry as Record<string, unknown>)["hostedHere"] === "boolean",
    )
  );
}

function isLookupAnswer(value: unknown): value is ExternalPartyLookupAnswer {
  if (typeof value !== "object" || value === null) return false;
  const { exists, hostedHere } = value as Record<string, unknown>;
  return (
    typeof exists === "boolean" &&
    (hostedHere === undefined || typeof hostedHere === "boolean")
  );
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
