/** The text a Canton wallet key signs as a message: the rule the provider's `signMessage` and organizations share. */

/** C0 controls other than tab and newline, DEL and C1 controls. A topology multi-hash starts with 0x12. */
export const MESSAGE_CONTROL_PATTERN =
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;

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
 * and newline), or why not: `surrogate` (the text shown would not be the bytes signed) or `text`.
 */
export function messageTextBytes(
  message: string,
): Uint8Array | "surrogate" | "text" {
  if (LONE_SURROGATE_PATTERN.test(message)) return "surrogate";
  const bytes = new TextEncoder().encode(message);
  if (
    bytes.length < MIN_MESSAGE_BYTES ||
    bytes.length > MAX_MESSAGE_BYTES ||
    MESSAGE_CONTROL_PATTERN.test(message)
  ) {
    return "text";
  }
  return bytes;
}
