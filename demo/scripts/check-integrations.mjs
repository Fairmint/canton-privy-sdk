#!/usr/bin/env node
/**
 * Keeps the playground's two SDK paths apart (run by `npm run typecheck`):
 *
 * - the shared simulation and page (`server/`, `src/`) import neither SDK: no `@fairmint/canton-node-sdk*`, and no
 *   `@canton-network/*` but `core-ledger-proto` and `core-tx-hashing` (the simulated participant's protobuf and hash);
 * - `integrations/node-sdk/` imports nothing of DA's wallet-sdk (`@canton-network/wallet-sdk`, `core-token-standard*`);
 * - `integrations/wallet-sdk/` imports nothing of `@fairmint/canton-node-sdk`.
 *
 * It also prints each path's line count (code lines only: no blank or comment lines, tests left out), the comparison
 * the README's "Two SDK paths" table uses.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));

function files(dir) {
  return readdirSync(join(root, dir)).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(join(root, path)).isDirectory()) return files(path);
    return /\.(?:ts|tsx)$/u.test(name) ? [path] : [];
  });
}

/**
 * Every module specifier a file imports: `import`/`export ... from` statements that start a line, bare `import "x"`,
 * and `import("x")`. A line inside a template literal that starts with `import` counts too (none of ours names an
 * SDK), so the check errs on the strict side.
 */
function imports(source) {
  const patterns = [
    /^\s*(?:import|export)\b[^;]*?\bfrom\s*["']([^"']+)["']/gmu,
    /^\s*import\s*["']([^"']+)["']/gmu,
    /\bimport\(\s*["']([^"']+)["']\s*\)/gu,
  ];
  return patterns.flatMap((pattern) =>
    [...source.matchAll(pattern)].map((match) => match[1]),
  );
}

const SHARED_CANTON_NETWORK = new Set([
  "@canton-network/core-ledger-proto",
  "@canton-network/core-tx-hashing",
]);

const rules = [
  {
    dirs: ["server", "src"],
    refuse: (spec) =>
      spec.startsWith("@fairmint/canton-node-sdk") ||
      (spec.startsWith("@canton-network/") &&
        !SHARED_CANTON_NETWORK.has(spec.split("/").slice(0, 2).join("/"))),
    why: "the shared simulation and page import neither SDK",
  },
  {
    dirs: ["integrations/node-sdk"],
    refuse: (spec) =>
      spec.startsWith("@canton-network/wallet-sdk") ||
      spec.startsWith("@canton-network/core-token-standard"),
    why: "the node-sdk path uses no DA wallet-sdk",
  },
  {
    dirs: ["integrations/wallet-sdk"],
    refuse: (spec) => spec.startsWith("@fairmint/canton-node-sdk"),
    why: "the wallet-sdk path uses no canton-node-sdk",
  },
];

const problems = [];
for (const { dirs, refuse, why } of rules) {
  for (const file of dirs.flatMap(files)) {
    for (const spec of imports(readFileSync(join(root, file), "utf8"))) {
      if (refuse(spec)) problems.push(`${file} imports ${spec}: ${why}.`);
    }
  }
}

/** Lines that are neither blank nor comments. */
function codeLines(source) {
  let inBlock = false;
  let count = 0;
  for (const raw of source.split("\n")) {
    const line = raw.trim();
    if (inBlock) {
      if (line.includes("*/")) inBlock = false;
      continue;
    }
    if (line.startsWith("/*")) {
      inBlock = !line.includes("*/");
      continue;
    }
    if (line === "" || line.startsWith("//")) continue;
    count += 1;
  }
  return count;
}

if (problems.length > 0) {
  for (const problem of problems)
    console.error(`check-integrations: ${problem}`);
  process.exit(1);
}

console.log(
  "check-integrations: the two SDK paths are separate. Code lines per path (tests left out):",
);
for (const sdk of ["node-sdk", "wallet-sdk"]) {
  const counted = files(join("integrations", sdk))
    .filter((file) => !file.endsWith(".test.ts"))
    .map((file) => ({
      file: relative(root, join(root, file)),
      lines: codeLines(readFileSync(join(root, file), "utf8")),
    }));
  const total = counted.reduce((sum, { lines }) => sum + lines, 0);
  console.log(
    `  ${sdk}: ${String(total)} (${counted.map(({ file, lines }) => `${file} ${String(lines)}`).join(", ")})`,
  );
}
