/** Safe display text for approval prompts: lossless escaping, look-alike and direction-control detection. */

import { CantonPrivyError } from "./errors.js";

/**
 * Characters an approval cannot show faithfully, as `@fairmint/canton-protocol/token-standard`'s
 * `hasInvisibleCharacters` matches them (the same class): C0/C1 controls, line and paragraph separators, every
 * invisible format character (Unicode `Cf`), every other default-ignorable code point, lone surrogates, private-use and
 * unassigned code points, and the blank-glyph fillers in none of those classes (U+2800, U+16FE4, U+1D159). Kept here as
 * a global pattern because {@link escapeHidden} replaces each match; canton-protocol exports only the test.
 */
const INVISIBLE_CHARACTERS =
  /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800\u{16FE4}\u{1D159}]/gu;

/**
 * The writing systems one value may mix and still be shown as typed (UTS #39 "highly restrictive"): a single script, or
 * Latin with Han and Japanese kana, with Han and Bopomofo, or with Han and Hangul. Latin with Cyrillic (`USD` + Cyrillic
 * `С`) or Greek is not among them, so a homoglyph mixed into a Latin value is written as escapes.
 */
const SCRIPT_SETS: readonly RegExp[] = [
  ...[
    "Latin",
    "Greek",
    "Cyrillic",
    "Armenian",
    "Georgian",
    "Hebrew",
    "Arabic",
    "Syriac",
    "Thaana",
    "Nko",
    "Devanagari",
    "Bengali",
    "Gurmukhi",
    "Gujarati",
    "Oriya",
    "Tamil",
    "Telugu",
    "Kannada",
    "Malayalam",
    "Sinhala",
    "Thai",
    "Lao",
    "Tibetan",
    "Myanmar",
    "Khmer",
    "Mongolian",
    "Ethiopic",
    "Cherokee",
    "Han",
    "Hangul",
  ].map((script) => [script]),
  ["Latin", "Han", "Hiragana", "Katakana"],
  ["Latin", "Han", "Bopomofo"],
  ["Latin", "Han", "Hangul"],
].map(
  (scripts) =>
    new RegExp(
      `^[${scripts.map((script) => `\\p{Script_Extensions=${script}}`).join("")}]$`,
      "u",
    ),
);

/**
 * Letters of other writing systems that read as a Latin letter (the Latin prototypes of UTS #39 confusables): Cyrillic
 * `А В Е К М Н О Р С Т Х` and `а е о р с у х`, Greek capitals, Armenian `օ ս հ ո`, Cherokee capitals, and the like. Text
 * whose every letter is ASCII Latin or one of these reads as Latin text: Cyrillic `ТАХ` as `TAX`.
 */
const LATIN_CONFUSABLE_LETTERS = new RegExp(
  "[" +
    // Cyrillic.
    "\u0405\u0406\u0408\u0410\u0412\u0415\u041A\u041C\u041D\u041E\u0420\u0421\u0422\u0425" +
    "\u0430\u0435\u043E\u0440\u0441\u0443\u0445\u0455\u0456\u0458\u0474\u0475\u04AE\u04AF" +
    "\u04BA\u04BB\u04C0\u04CF\u0500\u0501\u051A\u051B\u051C\u051D" +
    // Greek.
    "\u037F\u0391\u0392\u0395\u0396\u0397\u0399\u039A\u039C\u039D\u039F\u03A1\u03A4\u03A5\u03A7" +
    "\u03B1\u03B3\u03B9\u03BD\u03BF\u03C1\u03C5\u03F2\u03F3\u03F9" +
    // Armenian.
    "\u054D\u0555\u0566\u0570\u0578\u057D\u0581\u0585" +
    // Cherokee.
    "\u13A0\u13A1\u13A2\u13AA\u13AB\u13AC\u13B3\u13B7\u13BB\u13C0\u13C3\u13D9\u13DA\u13DE\u13DF" +
    "\u13E2\u13E6\u13F4" +
    "]",
  "u",
);

/**
 * Whether `value` can read like other text: it changes under NFKC (fullwidth `ＵＳＤＣ`, ligatures, superscripts), its
 * letters and non-ASCII digits come from writing systems no entry of {@link SCRIPT_SETS} allows together, every letter
 * reads as a Latin letter though some are not (a whole-script look-alike: Cyrillic `ТАХ-2026` as `TAX-2026`), or it
 * holds a combining mark that no precomposed character absorbed: a generic (Script=Inherited) diacritic such as the
 * overlay in `x̶` or the slash in `o̸` (next to `ø`), or a mark repeated, which draws in the same place (`x̶̶`).
 */
function isLookAlike(value: string): boolean {
  // Whitespace other than a plain space (a no-break or em space) is already written as an escape and marked.
  const text = value.replace(/[^\S ]/gu, "");
  if (text.normalize("NFKC") !== text) return true;
  if (/(?=\p{M})\p{Script=Inherited}|(\p{M})\1/u.test(text)) return true;
  const letters = text.match(/\p{L}|(?![0-9])\p{Nd}/gu) ?? [];
  if (
    letters.some((char) => LATIN_CONFUSABLE_LETTERS.test(char)) &&
    letters.every(
      (char) => /^[A-Za-z]$/u.test(char) || LATIN_CONFUSABLE_LETTERS.test(char),
    )
  ) {
    return true;
  }
  return !SCRIPT_SETS.some((set) => letters.every((char) => set.test(char)));
}

/**
 * Strong right-to-left code points (Hebrew, Arabic, Syriac, Thaana, NKo, ... and their presentation forms and the
 * supplementary right-to-left blocks: the ranges Unicode's bidi class defaults to R or AL). The bidi algorithm reorders
 * them and the digits next to them, so `TOKEN-\u{639}1` and `TOKEN-1\u{639}` render alike; they are written as escapes.
 */
const RIGHT_TO_LEFT_CHARACTERS =
  /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFE\u{10800}-\u{10FFF}\u{1E800}-\u{1EFFF}]/gu;

/** A signed message is at most 8 KiB of UTF-8 (the provider's cap), so this bounds its characters too. */
export const MAX_MESSAGE_DISPLAY_LENGTH = 8_192;

/**
 * The longest single value (party, contract, instrument, memo, reference, ...) shown in an approval. The token-wallet
 * reader accepts at most 512 characters; known contracts and intent fields come from elsewhere, so a larger value is
 * refused rather than cut.
 */
export const MAX_FIELD_DISPLAY_LENGTH = 8_192;

/**
 * What `lossless` marked across one approval: hidden characters; right-to-left, look-alike or non-ASCII identifier
 * characters, or quotes; or whitespace.
 */
export interface Marks {
  hidden: boolean;
  escaped: boolean;
  marked: boolean;
}

export type Show = (value: string, options?: LosslessOptions) => string;

interface LosslessOptions {
  readonly multiline?: boolean;
  /** Wrap the value in `"`, writing a `"` inside it as `\u{22}`. */
  readonly quote?: boolean;
  /** An identifier (an instrument id): every non-ASCII character is written as an escape, look-alike or not. */
  readonly ascii?: boolean;
  readonly max?: number;
  readonly tooLarge?: string;
}

/**
 * `value` shown losslessly, the one path for every value in an approval. Every hidden character, every right-to-left
 * character, every whitespace character other than a plain space (and, in a multi-line value, a line break between two
 * non-empty lines, or of a single empty line between two non-empty lines) is written as `\u{XXXX}`; a space is marked
 * (`\u{20}`) when it leads or trails a line or sits in a run of two or more, so " a", "a ", "a  b" and "a b" never read
 * the same; a line break that leads or ends the value or borders a run of two or more empty lines is written `\u{A}`, so
 * "a" and "a\n", or "a\n\nb" and "a\n\n\nb", never read the same. A plain multi-line message (printable lines, single
 * line breaks and at most one blank line in a row, no leading, trailing or doubled spaces) is shown exactly as typed,
 * with no mark; every line break shown is one `\n` of the message. A literal `\u{` is written `\u{5C}u{`
 * so typed text cannot imitate an escape. Every non-ASCII character is written as an escape when the value mixes
 * writing systems or changes under NFKC ({@link isLookAlike}), and always in an `ascii` identifier. Nothing is trimmed, collapsed or cut: a value longer than `max` is refused.
 * `marks` records what was marked, for the `Warning` line.
 */
export function lossless(
  value: string,
  marks: Marks,
  {
    multiline = false,
    quote = false,
    ascii = false,
    max = MAX_FIELD_DISPLAY_LENGTH,
    tooLarge = "A value is too large to show in full, so it cannot be approved.",
  }: LosslessOptions = {},
): string {
  if (value.length > max) {
    throw new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", tooLarge);
  }
  // Text not in NFC (a decomposed `É`, an angstrom sign) can render like other text: every non-ASCII character of it is
  // written as an escape.
  const decomposed = value.normalize("NFC") !== value;
  if (decomposed || escapeHidden(value, multiline) !== value) {
    marks.hidden = true;
  }
  const code = (char: string) =>
    `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`;
  let typed = value.replace(/\\u\{/gu, "\\u{5C}u{");
  if (quote && typed.includes('"')) {
    marks.escaped = true;
    typed = typed.replace(/"/gu, "\\u{22}");
  }
  // Text that can read like other text (mixed scripts, compatibility forms) and every non-ASCII identifier has each
  // non-ASCII character written as an escape: `USD` + Cyrillic `С` never reads as `USDC`.
  const lookAlike = ascii
    ? /[^\u0000-\u007F]/u.test(value)
    : isLookAlike(value);
  if (lookAlike) marks.escaped = true;
  const visible = escapeHidden(typed, multiline, decomposed || lookAlike);
  if (new RegExp(RIGHT_TO_LEFT_CHARACTERS.source, "u").test(visible)) {
    marks.escaped = true;
  }
  const lines = visible
    .replace(RIGHT_TO_LEFT_CHARACTERS, code)
    .replace(multiline ? /[^\S\n ]/gu : /[^\S ]/gu, code)
    .split("\n")
    .map((line) =>
      line.replace(/^ +| +$| {2,}/gu, (run) => run.replace(/ /gu, "\\u{20}")),
    );
  // A line break stays a line break between two non-empty lines, and so does each break of a single empty line between
  // two non-empty lines (a paragraph break, which a reader sees as one blank line). Any other break (one that leads or
  // ends the value, or borders a run of two or more empty lines) would not show or could not be counted, so it is
  // written as an escape. Every break shown as a line break is one `\n` in the message, so the text maps back to the
  // signed bytes exactly.
  const filled = (index: number) =>
    index >= 0 && index < lines.length && lines[index] !== "";
  const shown = lines.reduce((text, line, index) => {
    if (index === 0) return line;
    const visibleBreak =
      (line !== "" && lines[index - 1] !== "") ||
      (line === "" && filled(index - 1) && filled(index + 1)) ||
      (lines[index - 1] === "" && filled(index - 2) && line !== "");
    return `${text}${visibleBreak ? "\n" : "\\u{A}"}${line}`;
  }, "");
  if (shown !== value) marks.marked = true;
  return quote ? `"${shown}"` : shown;
}

/**
 * `value` with every hidden character (and, with `nonAscii`, every non-ASCII character) written out as `\u{XXXX}`
 * (line breaks and tabs kept when `keepWhitespace`).
 */
function escapeHidden(
  value: string,
  keepWhitespace = false,
  nonAscii = false,
): string {
  const pattern = nonAscii
    ? new RegExp(`[^\\u0000-\\u007F]|${INVISIBLE_CHARACTERS.source}`, "gu")
    : INVISIBLE_CHARACTERS;
  return value.replace(pattern, (char) =>
    keepWhitespace && /[\n\r\t]/u.test(char)
      ? char
      : `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`,
  );
}
