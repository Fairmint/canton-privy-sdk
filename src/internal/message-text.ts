/** The text a Canton wallet key signs as a message: the rule the provider's `signMessage` and organizations share. */

/** C0 controls other than tab and newline, DEL and C1 controls. A topology multi-hash starts with 0x12. */
export const MESSAGE_CONTROL_PATTERN =
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;

/**
 * Characters that make the text shown read differently from the bytes signed: invisible format characters (`Cf`: bidi
 * overrides and isolates, zero-width characters, the BOM), line and paragraph separators, every other default-ignorable
 * code point and the blank-glyph fillers. Whoever approves a message reads it as text, often someone other than its
 * author (an organization's members), so a reordered or hidden clause must not be signable. Variation selectors are
 * default-ignorable but only pick a glyph's style (emoji presentation), so they are tested apart and allowed.
 */
export const MESSAGE_INVISIBLE_PATTERN =
  /[\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}⠀\u{16FE4}\u{1D159}]/u;

const VARIATION_SELECTORS = /[︀-️\u{E0100}-\u{E01EF}]/gu;

/** A UTF-16 surrogate not part of a pair (a `u` regex matches a pair as one code point, which is not `Cs`). */
export const LONE_SURROGATE_PATTERN = /\p{Cs}/u;

/**
 * The same key signs 32-byte transaction hashes and 34-byte topology multi-hashes, so a message is never shorter than
 * 64 bytes: no message can be a disguised transaction or topology signature.
 */
export const MIN_MESSAGE_BYTES = 64;

export const MAX_MESSAGE_BYTES = 8_192;

/**
 * The message's UTF-8 bytes when it is signable text (well-formed, 64 to 8,192 bytes, no control characters but tab
 * and newline, no invisible or direction-changing characters), or why not: `surrogate` (the text shown would not be
 * the bytes signed) or `text`.
 */
export function messageTextBytes(
  message: string,
): Uint8Array | "surrogate" | "text" {
  if (LONE_SURROGATE_PATTERN.test(message)) return "surrogate";
  const bytes = new TextEncoder().encode(message);
  if (
    bytes.length < MIN_MESSAGE_BYTES ||
    bytes.length > MAX_MESSAGE_BYTES ||
    MESSAGE_CONTROL_PATTERN.test(message) ||
    MESSAGE_INVISIBLE_PATTERN.test(message.replace(VARIATION_SELECTORS, ""))
  ) {
    return "text";
  }
  return bytes;
}
