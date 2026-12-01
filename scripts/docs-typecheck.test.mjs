import assert from "node:assert/strict";
import { test } from "node:test";

import { extractBlocks } from "./docs-typecheck.mjs";

test("extracts ts and tsx blocks with the line of their first code line", () => {
  const blocks = extractBlocks(
    [
      "# Title",
      "",
      "```ts",
      "const a = 1;",
      "```",
      "",
      "```bash",
      "npm test",
      "```",
      "",
      "```tsx",
      "export const B = () => <p />;",
      "```",
    ].join("\n"),
  );
  assert.deepEqual(
    blocks.map(({ line, lang, code }) => ({ line, lang, code })),
    [
      { line: 4, lang: "ts", code: "const a = 1;" },
      { line: 12, lang: "tsx", code: "export const B = () => <p />;" },
    ],
  );
});

test("reads skip and prelude markers above a block, across blank lines", () => {
  const [skipped, preluded, plain] = extractBlocks(
    [
      "<!-- docs-typecheck: skip H3 API not merged -->",
      "",
      "```ts",
      "a();",
      "```",
      "<!-- docs-typecheck: prelude",
      "declare const a: number;",
      "-->",
      "<!-- docs-typecheck: prelude declare const b: number; -->",
      "```typescript",
      "a + b;",
      "```",
      "<!-- an ordinary comment -->",
      "```ts",
      "c;",
      "```",
    ].join("\n"),
  );
  assert.equal(skipped.skip, "H3 API not merged");
  assert.equal(skipped.prelude, "");
  assert.equal(preluded.skip, null);
  assert.equal(
    preluded.prelude,
    "declare const a: number;\ndeclare const b: number;",
  );
  assert.equal(plain.skip, null);
  assert.equal(plain.prelude, "");
});

test("a fence inside a longer fence does not close it, and indented blocks are dedented", () => {
  const blocks = extractBlocks(
    [
      "````md",
      "```ts",
      "x;",
      "```",
      "````",
      "- item:",
      "  ```ts",
      "  y;",
      "  ```",
    ].join("\n"),
  );
  assert.deepEqual(
    blocks.map(({ line, code }) => ({ line, code })),
    [{ line: 8, code: "y;" }],
  );
});

test("a skip without a reason still skips", () => {
  const [block] = extractBlocks(
    ["<!-- docs-typecheck: skip -->", "```ts", "z;", "```"].join("\n"),
  );
  assert.equal(block.skip, "no reason given");
});
