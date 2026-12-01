#!/usr/bin/env node
/**
 * Prints the minified and gzip size of each built entry with every runtime dependency bundled and peers left out, and
 * the size of the same entry without the prepared-transaction stack (DA's core-tx-hashing and core-ledger-proto, and
 * canton-protocol's `/transaction`). docs/differences-from-grant.md, item (e), quotes these numbers.
 *
 * Run `npm run docs:sizes` (it builds first). It bundles with rolldown, which vitest installs through vite; it is not
 * a dependency of its own, so the script fails with a clear message when it is missing.
 */
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const ENTRIES = ["index", "browser", "server", "privy-node", "react", "expo"];
const NODE_ENTRIES = new Set(["server", "privy-node"]);
const TRANSACTION_STACK = [
  "@canton-network/core-ledger-proto",
  "@canton-network/core-tx-hashing",
  "@fairmint/canton-protocol/transaction",
];

let build;
try {
  ({ build } = await import("rolldown"));
} catch {
  console.error(
    "docs-sizes: rolldown is not installed (it comes with vitest's vite). Run npm install first.",
  );
  process.exit(1);
}

const root = new URL("..", import.meta.url).pathname;
const pkg = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
);
const peers = Object.keys(pkg.peerDependencies ?? {});

async function gzipKb(entry, external) {
  const result = await build({
    cwd: root,
    input: `${root}dist/${entry}.js`,
    external: (id) =>
      id.startsWith("node:") ||
      external.some((name) => id === name || id.startsWith(`${name}/`)),
    platform: NODE_ENTRIES.has(entry) ? "node" : "browser",
    write: false,
    logLevel: "silent",
    output: { minify: true, format: "esm", codeSplitting: false },
  });
  const code = result.output
    .filter((chunk) => chunk.type === "chunk")
    .map((chunk) => chunk.code)
    .join("");
  return gzipSync(code, { level: 9 }).length / 1024;
}

console.log("| Entry | Gzip | Without the prepared-transaction stack |");
console.log("| --- | --- | --- |");
for (const entry of ENTRIES) {
  const full = await gzipKb(entry, peers);
  const without = await gzipKb(entry, [...peers, ...TRANSACTION_STACK]);
  console.log(
    `| ${entry} | ${full.toFixed(1)} kB | ${without.toFixed(1)} kB |`,
  );
}
