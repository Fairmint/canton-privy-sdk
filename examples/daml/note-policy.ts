/**
 * The backend's rules for the `canton-privy-note` package (`daml/Note.daml`): what a caller may sign and what the
 * approval prompt says. An app writes these next to its own Daml package, passes them to `allowChoices` (the command
 * policy) and, for the prompt, to `describeCantonPrivySigningIntent` in `describers`.
 *
 * Only types are imported, so the rules are plain data the server and the browser can both load.
 */
import type { CantonChoiceDescriber } from "@fairmint/canton-privy-sdk";
import type { CantonRule } from "@fairmint/canton-privy-sdk/server";

/** The `Note` template, by package name (a rule matches this form only, never a package id). */
export const NOTE_TEMPLATE = "#canton-privy-note:Note:Note";

/** The longest note, in Unicode code points: `maxNoteLength` in `daml/Note.daml`. */
export const MAX_NOTE_LENGTH = 280;

/** A note's text as the package accepts it: a string of 1 to {@link MAX_NOTE_LENGTH} code points. */
function isNoteText(text: unknown): text is string {
  if (typeof text !== "string") return false;
  const length = [...text].length;
  return length > 0 && length <= MAX_NOTE_LENGTH;
}

/** True when `value` is a plain record with exactly these keys. */
function hasExactKeys(
  value: unknown,
  keys: readonly string[],
): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((key) => own.includes(key));
}

/** The text of a `Note_Edit` argument, or a throw (a describer that throws is not used: the command shows raw). */
function newTextOf(argument: unknown): string {
  if (
    !hasExactKeys(argument, ["newText"]) ||
    !isNoteText(argument["newText"])
  ) {
    throw new TypeError("Not a Note_Edit argument.");
  }
  return argument["newText"];
}

/** The owner and text of a `Note`'s create arguments, or a throw, as {@link newTextOf}. */
function noteOf(argument: unknown): {
  readonly owner: string;
  readonly text: string;
} {
  if (
    !hasExactKeys(argument, ["owner", "text"]) ||
    typeof argument["owner"] !== "string" ||
    !isNoteText(argument["text"])
  ) {
    throw new TypeError("Not a Note's create arguments.");
  }
  return { owner: argument["owner"], text: argument["text"] };
}

/** Creating a note: only for the caller's own party (`owner` is the account the command acts as), with a bounded text. */
export const noteCreateRule: CantonRule & CantonChoiceDescriber = {
  templateId: NOTE_TEMPLATE,
  create: true,
  allows: ({ account, argument }) => noteOf(argument).owner === account.partyId,
  describe: (argument) => {
    const { owner, text } = noteOf(argument);
    return {
      title: "Create note",
      description: `Create a note with the text: ${text}`,
      buttonText: "Create note",
      details: [
        { label: "Owner", value: owner },
        { label: "Text", value: text },
      ],
    };
  },
  disclosed: [],
};

/**
 * Editing a note (`Note_Edit`, consuming): a bounded new text and nothing else. The controller is the note's owner,
 * which the command does not carry: the ledger refuses the submission unless the account it acts as is the owner.
 * No disclosed contract is expected, so any is refused before the ledger.
 */
export const noteEditRule: CantonRule & CantonChoiceDescriber = {
  templateId: NOTE_TEMPLATE,
  choice: "Note_Edit",
  allows: ({ argument }) => {
    newTextOf(argument);
    return true;
  },
  describe: (argument) => {
    const newText = newTextOf(argument);
    return {
      title: "Edit note",
      description: `Replace your note's text with: ${newText}`,
      buttonText: "Save note",
      details: [{ label: "New text", value: newText }],
    };
  },
  disclosed: [],
};

/** Every rule of the example: pass to `allowChoices(NOTE_RULES)`, and as `describers` for the prompt. */
export const NOTE_RULES: readonly (CantonRule & CantonChoiceDescriber)[] = [
  noteCreateRule,
  noteEditRule,
];
