import { readFileSync } from "node:fs";

import { expect, it } from "vitest";

it('/react starts with "use client", so a server component that imports it gets a readable error', () => {
  const source = readFileSync(
    new URL("../../../src/react.ts", import.meta.url),
    "utf8",
  );
  // The directive must be the first statement; TypeScript keeps it there in dist (scripts/smoke-package.mjs checks that).
  expect(source.replace(/^\/\*[\s\S]*?\*\/\s*/, "")).toMatch(
    /^"use client";\n/,
  );
});
