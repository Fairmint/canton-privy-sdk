#!/usr/bin/env node
/**
 * Keeps the playground's two SDK paths apart (run by `npm run typecheck`):
 *
 * - the shared code (`server/`, `src/`, and the files directly in `integrations/` but the test helper `testing.ts`,
 *   which wires both paths by design) imports neither SDK: no `@fairmint/canton-node-sdk*`, and no `@canton-network/*`
 *   but `core-ledger-proto` and `core-tx-hashing` (the simulated participant's protobuf and hash);
 * - `integrations/node-sdk/` imports no `@canton-network/*` package, and no file of `integrations/wallet-sdk/`;
 * - `integrations/wallet-sdk/` imports nothing of `@fairmint/canton-node-sdk`, and no file of `integrations/node-sdk/`.
 *
 * It also prints each path's line count (code lines only: no blank or comment lines, tests and the organization examples
 * left out). With `--ranges`
 * it prints the code lines of every line-range link in COMPARISON.md (`path#L10-L20`), the numbers its tables use.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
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

/** The files directly in `integrations/` (the shared interface), tests and the test helper left out. */
const sharedIntegrations = readdirSync(join(root, "integrations"))
  .filter(
    (name) =>
      /\.(?:ts|tsx)$/u.test(name) &&
      !name.endsWith(".test.ts") &&
      name !== "testing.ts",
  )
  .map((name) => join("integrations", name));

/** Whether a relative specifier of `file` resolves into `dir`. */
const into = (file, spec, dir) =>
  spec.startsWith(".") && `${join(dirname(file), spec)}/`.startsWith(`${dir}/`);

const rules = [
  {
    files: [...files("server"), ...files("src"), ...sharedIntegrations],
    refuse: (spec) =>
      spec.startsWith("@fairmint/canton-node-sdk") ||
      (spec.startsWith("@canton-network/") &&
        !SHARED_CANTON_NETWORK.has(spec.split("/").slice(0, 2).join("/"))),
    why: "the shared code imports neither SDK",
  },
  {
    files: files("integrations/node-sdk"),
    refuse: (spec, file) =>
      spec.startsWith("@canton-network/") ||
      into(file, spec, "integrations/wallet-sdk"),
    why: "the node-sdk path uses nothing of DA's SDK packages or the wallet-sdk path",
  },
  {
    files: files("integrations/wallet-sdk"),
    refuse: (spec, file) =>
      spec.startsWith("@fairmint/canton-node-sdk") ||
      into(file, spec, "integrations/node-sdk"),
    why: "the wallet-sdk path uses nothing of canton-node-sdk or the node-sdk path",
  },
];

const problems = [];
for (const { files: checked, refuse, why } of rules) {
  for (const file of checked) {
    for (const spec of imports(readFileSync(join(root, file), "utf8"))) {
      if (refuse(spec, file)) problems.push(`${file} imports ${spec}: ${why}.`);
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
  // The organization examples are not part of the page's comparison of the two paths.
  const counted = files(join("integrations", sdk))
    .filter(
      (file) =>
        !file.endsWith(".test.ts") && !/\/organization[^/]*$/u.test(file),
    )
    .map((file) => ({
      file: relative(root, join(root, file)),
      lines: codeLines(readFileSync(join(root, file), "utf8")),
    }));
  const total = counted.reduce((sum, { lines }) => sum + lines, 0);
  console.log(
    `  ${sdk}: ${String(total)} (${counted.map(({ file, lines }) => `${file} ${String(lines)}`).join(", ")})`,
  );
}

if (process.argv.includes("--ranges")) {
  console.log("Code lines per line-range link in COMPARISON.md:");
  const comparison = readFileSync(join(root, "COMPARISON.md"), "utf8");
  const seen = new Set();
  for (const [, file, from, to] of comparison.matchAll(
    /\]\(([^)#\s]+\.tsx?)#L(\d+)(?:-L(\d+))?\)/gu,
  )) {
    const key = `${file}#L${from}${to ? `-L${to}` : ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const lines = readFileSync(join(root, file), "utf8").split("\n");
    const last = Number(to ?? from);
    const note =
      last > lines.length
        ? ` (past the end: ${String(lines.length)} lines)`
        : "";
    const slice = lines.slice(Number(from) - 1, last).join("\n");
    console.log(`  ${key}: ${String(codeLines(slice))}${note}`);
  }
}
