import { readFileSync, readdirSync } from "node:fs";
import { pathToFileURL } from "node:url";

const forbiddenPatterns = [
  /["']node:[^"']*["']/u,
  // `./server.js` from an entry, `../server.js` (or deeper) from a shared module under internal/.
  /["'](?:\.{1,2}\/)+server\.js["']/u,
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
  const read = (path) =>
    readFileSync(new URL(`../dist/${path}`, import.meta.url), "utf8");
  // Shared modules the browser entry imports must be browser-safe too.
  const internal = readdirSync(new URL("../dist/internal/", import.meta.url))
    .filter((name) => name.endsWith(".js"))
    .map((name) => [`internal/${name}`, read(`internal/${name}`)]);

  for (const [label, source] of [
    ["root", read("index.js")],
    ["browser", read("browser.js")],
    ...internal,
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
