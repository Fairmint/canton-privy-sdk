/**
 * Rewrites this checkout's `package.json` (in CI only; never commit the result) so the dev dependencies that
 * Privy and Canton publish are the latest releases, then prints what it chose. The workflow runs the suite after
 * `npm install --package-lock=false`. `@canton-network/core-tx-hashing` is also an `overrides` entry, so
 * `@fairmint/canton-protocol` and `@canton-network/core-tx-visualizer` load the same copy.
 *
 *   node scripts/compat-latest.mjs
 */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

const PRIVY = ["@privy-io/node", "@privy-io/react-auth", "@privy-io/expo"];
const OVERRIDDEN = ["@canton-network/core-tx-hashing"];

export function latest(name) {
  return execFileSync("npm", ["view", name, "dist-tags.latest"], {
    encoding: "utf8",
  }).trim();
}

export function applyLatest(pkg, resolve = latest) {
  const chosen = {};
  for (const name of [...PRIVY, ...OVERRIDDEN]) {
    chosen[name] = resolve(name);
    pkg.devDependencies[name] = chosen[name];
  }
  pkg.overrides = pkg.overrides ?? {};
  for (const name of OVERRIDDEN) {
    pkg.overrides[name] = chosen[name];
  }
  return chosen;
}

if (process.argv[1]?.endsWith("compat-latest.mjs")) {
  const path = new URL("../package.json", import.meta.url);
  const pkg = JSON.parse(readFileSync(path, "utf8"));
  const chosen = applyLatest(pkg);
  writeFileSync(path, `${JSON.stringify(pkg, null, 2)}\n`);
  for (const [name, version] of Object.entries(chosen)) {
    console.log(`${name}@${version}`);
  }
}
