/**
 * The non-CC example's commands (examples/daml's `canton-privy-note` package), built in the browser with no ledger
 * read. The server's policy allows exactly these (`NOTE_RULES` in policy.ts).
 */
import type { Cip103Command } from "@fairmint/canton-privy-sdk";

import { NOTE_TEMPLATE } from "../../daml/note-policy.js";

/** A new `Note` owned by `owner`, the party the command acts as (the policy refuses any other owner). */
export function noteCreateCommand(owner: string, text: string): Cip103Command {
  return {
    CreateCommand: {
      templateId: NOTE_TEMPLATE,
      createArguments: { owner, text },
    },
  };
}

/** `Note_Edit` on the note `contractId`: archives it and creates the note with `newText`. */
export function noteEditCommand(
  contractId: string,
  newText: string,
): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: NOTE_TEMPLATE,
      contractId,
      choice: "Note_Edit",
      choiceArgument: { newText },
    },
  };
}
