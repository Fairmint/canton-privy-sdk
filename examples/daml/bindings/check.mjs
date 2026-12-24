/** Checks that the TypeScript and the Java bindings build the commands the Note rules allow (run generate.sh first). */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

const templateId = "#canton-privy-note:Note:Note";
const text = 'She said "hi"';

for (const language of ["typescript", "java"]) {
  const print = (...args) =>
    JSON.parse(
      execFileSync("./print.sh", [language, ...args], {
        cwd: import.meta.dirname,
        encoding: "utf8",
      }),
    );
  assert.deepEqual(print("create", "alice::1220ab", text), {
    CreateCommand: {
      templateId,
      createArguments: { owner: "alice::1220ab", text },
    },
  });
  assert.deepEqual(print("edit", "00ab", text), {
    ExerciseCommand: {
      templateId,
      contractId: "00ab",
      choice: "Note_Edit",
      choiceArgument: { newText: text },
    },
  });
  console.log(`${language}: create and edit match.`);
}
