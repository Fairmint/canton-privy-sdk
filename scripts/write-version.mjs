/**
 * Writes `src/core/version.ts` from `package.json` so the provider's reported version cannot drift.
 *
 *   node scripts/write-version.mjs          rewrite the file (runs as `prebuild`)
 *   node scripts/write-version.mjs --check  fail when the file is out of date
 */
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const packageUrl = new URL("../package.json", import.meta.url);
const versionUrl = new URL("../src/core/version.ts", import.meta.url);

export function versionSource(version) {
  return [
    "// Generated from package.json by scripts/write-version.mjs (`npm run build`). Do not edit by hand.",
    "",
    "/** This package's version, reported by the CIP-0103 provider's `status`. */",
    `export const CANTON_PRIVY_SDK_VERSION = ${JSON.stringify(version)};`,
    "",
  ].join("\n");
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const { version } = JSON.parse(readFileSync(packageUrl, "utf8"));
  const expected = versionSource(version);
  if (process.argv.includes("--check")) {
    if (readFileSync(versionUrl, "utf8") !== expected) {
      console.error(
        "src/core/version.ts is out of date: run `node scripts/write-version.mjs`.",
      );
      process.exit(1);
    }
  } else {
    writeFileSync(versionUrl, expected);
  }
}
