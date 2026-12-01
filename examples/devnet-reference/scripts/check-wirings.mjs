#!/usr/bin/env node
/**
 * The reference backend's acceptance check: server.ts's two `createCantonPrivyServer` calls (between the
 * `// wiring:<name>:start` and `// wiring:<name>:end` markers) must differ only in their `ledgerApi` line, so swapping
 * DA's wallet-sdk for canton-node-sdk is one line. Also keeps the inline node-sdk adapter (`// adapter:start` to
 * `// adapter:end` in node-sdk-transport.ts) at 20 lines or fewer until canton-node-sdk publishes `request`.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../", import.meta.url);
const read = (name) => readFileSync(fileURLToPath(new URL(name, root)), "utf8");

/** The trimmed lines strictly between `// <name>:start` and `// <name>:end`; exactly one such block. */
function block(source, file, name) {
  const lines = source.split("\n").map((line) => line.trim());
  const start = lines.indexOf(`// ${name}:start`);
  const end = lines.indexOf(`// ${name}:end`);
  if (
    start < 0 ||
    end <= start ||
    lines.lastIndexOf(`// ${name}:start`) !== start ||
    lines.lastIndexOf(`// ${name}:end`) !== end
  ) {
    throw new Error(
      `${file}: expected one "// ${name}:start" ... "// ${name}:end" block.`,
    );
  }
  return lines.slice(start + 1, end);
}

const problems = [];
const server = read("server.ts");
const da = block(server, "server.ts", "wiring:wallet-sdk");
const nodeSdk = block(server, "server.ts", "wiring:node-sdk");

if (da.length !== nodeSdk.length) {
  problems.push(
    `the wirings have ${da.length} and ${nodeSdk.length} lines: keep the ledgerApi expression on one line in each.`,
  );
} else {
  const differing = da
    .map((line, index) => ({ line, other: nodeSdk[index], index }))
    .filter(({ line, other }) => line !== other);
  if (differing.length !== 1) {
    problems.push(
      `the wirings differ in ${differing.length} lines (${differing
        .map(({ index }) => `line ${index + 1} of the block`)
        .join(", ")}); they must differ in the ledgerApi line only.`,
    );
  } else if (
    !differing[0].line.startsWith("ledgerApi:") ||
    !differing[0].other.startsWith("ledgerApi:")
  ) {
    problems.push(
      `the one differing line is not the ledgerApi line: "${differing[0].line}" / "${differing[0].other}".`,
    );
  }
  if (!da.some((line) => line.startsWith("return createCantonPrivyServer"))) {
    problems.push(
      "the wiring blocks must each hold the createCantonPrivyServer call.",
    );
  }
  if (!da.some((line) => line.startsWith("ledgerApi: new LedgerProvider("))) {
    problems.push(
      "the wallet-sdk wiring must pass DA's LedgerProvider as ledgerApi.",
    );
  }
}

const adapter = block(
  read("node-sdk-transport.ts"),
  "node-sdk-transport.ts",
  "adapter",
);
if (adapter.length > 20) {
  problems.push(
    `the inline node-sdk adapter is ${adapter.length} lines; keep it at 20 or fewer.`,
  );
}

if (problems.length > 0) {
  for (const problem of problems) console.error(`check-wirings: ${problem}`);
  process.exit(1);
}
console.log(
  `check-wirings: the wallet-sdk and node-sdk wirings differ only in ledgerApi (${da.length} lines each); node-sdk adapter ${adapter.length} lines.`,
);
