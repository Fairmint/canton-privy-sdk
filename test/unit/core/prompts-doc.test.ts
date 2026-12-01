/**
 * `docs/prompts.md` is generated (`npm run docs:prompts`): rendering it from `src/` must give the committed file, so a
 * change to a prompt's wording fails here until the document is regenerated.
 */
import { readFileSync } from "node:fs";

import { expect, it } from "vitest";

import * as sdk from "../../../src/index.js";

interface PromptsDocGenerator {
  readonly PROMPTS_DOC: string;
  renderPromptsDoc(module: typeof sdk, existing: string): Promise<string>;
}

it("docs/prompts.md is what scripts/generate-prompts-doc.mjs renders (npm run docs:prompts)", async () => {
  // A computed specifier: the script is plain JavaScript with no declarations, typed here by what the test uses.
  const script = new URL(
    "../../../scripts/generate-prompts-doc.mjs",
    import.meta.url,
  ).href;
  const generator = (await import(script)) as PromptsDocGenerator;
  const committed = readFileSync(generator.PROMPTS_DOC, "utf8");
  expect(await generator.renderPromptsDoc(sdk, committed)).toBe(committed);
});
