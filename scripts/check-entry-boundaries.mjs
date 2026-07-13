import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const forbiddenPatterns = [
  /["']node:[^"']*["']/u,
  /["']\.\/server\.js["']/u,
  /authorizationPrivateKey/u,
  /authorizationKeyRef/u,
  /rawSign/u,
];

export function assertSafeEntrySource(label, source) {
  for (const forbidden of forbiddenPatterns) {
    if (forbidden.test(source)) {
      throw new Error(
        `${label} entry contains forbidden server code: ${forbidden}`,
      );
    }
  }
}

export function checkBuiltEntryBoundaries() {
  const browser = readFileSync(
    new URL("../dist/browser.js", import.meta.url),
    "utf8",
  );
  const root = readFileSync(
    new URL("../dist/index.js", import.meta.url),
    "utf8",
  );

  for (const [label, source] of [
    ["root", root],
    ["browser", browser],
  ]) {
    assertSafeEntrySource(label, source);
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  checkBuiltEntryBoundaries();
  console.log("Browser/server entry boundaries passed.");
}
