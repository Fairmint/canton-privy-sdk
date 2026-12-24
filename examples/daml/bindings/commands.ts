/**
 * The Note commands, built with the TypeScript bindings `dpm codegen-js` generates. A wrong field or choice name does not
 * compile. Each function's answer is a command for `dapp-sdk`'s `prepareExecuteAndWait`, or the SDK's own provider.
 */
import { Note } from "@daml.js/canton-privy-note-0.1.0/lib/Note/module.js";
import type { ContractId, Party } from "@daml/types";
import type { Cip103Command } from "@fairmint/canton-privy-sdk";

export function createNote(owner: Party, text: string): Cip103Command {
  return {
    CreateCommand: {
      templateId: Note.templateId,
      createArguments: Note.encode({ owner, text }),
    },
  };
}

export function editNote(
  contractId: ContractId<Note>,
  newText: string,
): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: Note.templateId,
      contractId,
      choice: Note.Note_Edit.choiceName,
      choiceArgument: Note.Note_Edit.argumentEncode({ newText }),
    },
  };
}
