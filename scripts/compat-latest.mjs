/**
 * Rewrites this checkout's `package.json` (in CI only; never commit the result) so the dev dependencies that
 * Privy and Canton publish are the latest releases, then prints what it chose. The workflow runs the suite after
 * `npm install --package-lock=false`. `@canton-network/core-tx-hashing` is also an `overrides` entry, so
 * `@fairmint/canton-protocol` and the tests' oracle load the same copy.
 *
 * It warns when a chosen Privy release is outside `peerDependencies`: npm then refuses an app that installs that
 * release next to this package. `--check-peer-range` fails for the same reason and changes nothing; the workflow runs
 * it last, once the tests have passed.
 *
 *   node scripts/compat-latest.mjs [--check-peer-range]
 */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

import { compareSemver } from "./prepare-release.mjs";

const PRIVY = ["@privy-io/node", "@privy-io/react-auth", "@privy-io/expo"];
const OVERRIDDEN = ["@canton-network/core-tx-hashing"];

export function latest(name) {
  return execFileSync("npm", ["view", name, "dist-tags.latest"], {
    encoding: "utf8",
  }).trim();
}

/** One published dependency of `name@version` (`npm view`), or undefined when it has none. */
export function dependencyOf(name, version, dependency) {
  const out = execFileSync(
    "npm",
    ["view", `${name}@${version}`, `dependencies.${dependency}`],
    { encoding: "utf8" },
  ).trim();
  return out === "" ? undefined : out;
}

/**
 * Pinned dev dependencies that must stay react-auth's own (test/unit/internal/privy-decline.test.ts checks this):
 * each follows the chosen release's dependency, so a react-auth release that moves its js-sdk-core (and that one's
 * api-base) does not fail the pin check instead of the SDK.
 */
const COMPANIONS = [
  ["@privy-io/react-auth", "@privy-io/js-sdk-core"],
  ["@privy-io/js-sdk-core", "@privy-io/api-base"],
];

export function applyLatest(pkg, resolve = latest, dependency = dependencyOf) {
  const chosen = {};
  for (const name of [...PRIVY, ...OVERRIDDEN]) {
    chosen[name] = resolve(name);
    pkg.devDependencies[name] = chosen[name];
  }
  for (const [parent, child] of COMPANIONS) {
    if (pkg.devDependencies[child] === undefined) continue;
    const version = dependency(parent, pkg.devDependencies[parent], child);
    if (version === undefined) continue;
    chosen[child] = version;
    pkg.devDependencies[child] = version;
  }
  pkg.overrides = pkg.overrides ?? {};
  for (const name of OVERRIDDEN) {
    pkg.overrides[name] = chosen[name];
  }
  return chosen;
}

/**
 * The `chosen` versions their `peerDependencies` range leaves out, as npm reads it (a prerelease is always left out).
 * Every range here has the form `>=a <b`; another form throws.
 */
export function outsidePeerRange(pkg, chosen) {
  const outside = [];
  for (const [name, version] of Object.entries(chosen)) {
    const range = pkg.peerDependencies?.[name];
    if (range === undefined) continue;
    const bounds = /^>=(\d+(?:\.\d+){0,2}) <(\d+(?:\.\d+){0,2})$/u.exec(range);
    if (!bounds) {
      throw new Error(`Cannot read the peer range of ${name}: ${range}`);
    }
    const [from, below] = bounds.slice(1).map(fullVersion);
    if (
      version.includes("-") ||
      compareSemver(version, from) < 0 ||
      compareSemver(version, below) >= 0
    ) {
      outside.push({ name, version, range });
    }
  }
  return outside;
}

/** `4` or `4.1` as the version it stands for in a range: `4.0.0`, `4.1.0`. */
function fullVersion(version) {
  return [...version.split("."), "0", "0"].slice(0, 3).join(".");
}

if (process.argv[1]?.endsWith("compat-latest.mjs")) {
  const path = new URL("../package.json", import.meta.url);
  const pkg = JSON.parse(readFileSync(path, "utf8"));
  if (process.argv.includes("--check-peer-range")) {
    const outside = outsidePeerRange(pkg, pkg.devDependencies);
    for (const { name, version, range } of outside) {
      console.log(
        `::error::Tests passed: widen the peer range of ${name} (${range}) to include ${version}, then release.`,
      );
    }
    process.exit(outside.length > 0 ? 1 : 0);
  }
  const chosen = applyLatest(pkg);
  writeFileSync(path, `${JSON.stringify(pkg, null, 2)}\n`);
  for (const [name, version] of Object.entries(chosen)) {
    console.log(`${name}@${version}`);
  }
  for (const { name, version, range } of outsidePeerRange(pkg, chosen)) {
    console.log(
      `::warning::${name} ${version} is outside the peer range ${range}: npm refuses an app that installs both.`,
    );
  }
}
