/** Prints one command as JSON, as Commands.java does: `create <owner> <text>` or `edit <contract id> <new text>`. */
import { Note } from "@daml.js/canton-privy-note-0.1.0/lib/Note/module.js";
import { ContractId } from "@daml/types";

import { createNote, editNote } from "./commands.js";

const [action, first, text] = process.argv.slice(2);
if (first === undefined || text === undefined) {
  throw new Error("usage: create <owner> <text> | edit <contract id> <text>");
}
const command =
  action === "create"
    ? createNote(first, text)
    : editNote(ContractId(Note).decoder.runWithException(first), text);
console.log(JSON.stringify(command));
