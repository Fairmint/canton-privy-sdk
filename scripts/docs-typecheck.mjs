#!/usr/bin/env node
// Typechecks every ```ts / ```tsx block of README.md and docs/**/*.md against the built package.
//
// Each block becomes one module in .docs-typecheck/blocks/, where `@fairmint/canton-privy-sdk` resolves to this
// repository (its `exports`, so `dist/`) and every other import resolves from the repository's node_modules. The
// repository's own tsc checks them in strict mode. Run `npm run docs:typecheck` (it builds first).
//
// Markers, as HTML comments on the lines just before a block (blank lines between are fine):
//   <!-- docs-typecheck: skip <reason> -->   leave the block out
//   <!-- docs-typecheck: prelude <code> -->  prepend hidden code, e.g. `declare const user: PrivyUserLike;`
// A prelude may span several lines; its lines do not shift the reported positions.

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, ".docs-typecheck");
const PACKAGE_NAME = "@fairmint/canton-privy-sdk";
const LANGUAGES = new Map([
  ["ts", "ts"],
  ["typescript", "ts"],
  ["tsx", "tsx"],
]);
const MARKER = /^docs-typecheck:\s*(skip|prelude)\b([\s\S]*)$/;

/**
 * The TypeScript blocks of one Markdown text. Each block has `line` (1-based line of its first code line), `lang`
 * ("ts" or "tsx"), `code`, `skip` (the reason, or null) and `prelude` (hidden code, or "").
 */
export function extractBlocks(markdown) {
  const lines = markdown.split(/\r?\n/);
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
    const open = /^(\s*)(`{3,}|~{3,})\s*([\w+-]*)/.exec(lines[i]);
    if (!open) continue;
    const [, indent, fence, info] = open;
    const close = new RegExp(`^\\s*${fence[0]}{${fence.length},}\\s*$`);
    let end = i + 1;
    while (end < lines.length && !close.test(lines[end])) end += 1;
    const lang = LANGUAGES.get(info.toLowerCase());
    if (lang) {
      const code = lines
        .slice(i + 1, end)
        .map((line) =>
          line.startsWith(indent) ? line.slice(indent.length) : line,
        )
        .join("\n");
      blocks.push({ line: i + 2, lang, code, ...markersBefore(lines, i) });
    }
    i = end;
  }
  return blocks;
}

/** The docs-typecheck comments directly above the fence at `fenceIndex`. */
function markersBefore(lines, fenceIndex) {
  let skip = null;
  const preludes = [];
  let j = fenceIndex - 1;
  while (j >= 0) {
    if (lines[j].trim() === "") {
      j -= 1;
      continue;
    }
    if (!lines[j].trimEnd().endsWith("-->")) break;
    let start = j;
    while (start >= 0 && !lines[start].includes("<!--")) start -= 1;
    if (start < 0) break;
    const text = lines
      .slice(start, j + 1)
      .join("\n")
      .replace(/^[\s\S]*?<!--/, "")
      .replace(/-->\s*$/, "")
      .trim();
    const marker = MARKER.exec(text);
    if (!marker) break;
    if (marker[1] === "skip") skip = marker[2].trim() || "no reason given";
    else preludes.unshift(marker[2].trim());
    j = start - 1;
  }
  return { skip, prelude: preludes.join("\n") };
}

/** README.md and every Markdown file under docs/, relative to the repository. */
export function markdownFiles(root = ROOT) {
  const files = ["README.md"];
  const walk = (dir) => {
    for (const entry of readdirSync(join(root, dir), {
      withFileTypes: true,
    }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.name.endsWith(".md")) files.push(path);
    }
  };
  if (existsSync(join(root, "docs"))) walk("docs");
  return files;
}

function slug(file) {
  return file.replace(/\.md$/, "").replace(/[^A-Za-z0-9]+/g, "-");
}

function writeProject(entries) {
  rmSync(OUT, { recursive: true, force: true });
  mkdirSync(join(OUT, "blocks"), { recursive: true });
  // The package resolves to this checkout through its own `exports` (so to dist/).
  mkdirSync(join(OUT, "node_modules", "@fairmint"), { recursive: true });
  symlinkSync(ROOT, join(OUT, "node_modules", PACKAGE_NAME), "dir");
  writeFileSync(
    join(OUT, "tsconfig.json"),
    `${JSON.stringify(
      {
        compilerOptions: {
          strict: true,
          noEmit: true,
          target: "ES2022",
          module: "ESNext",
          moduleResolution: "Bundler",
          lib: ["ES2022", "DOM", "DOM.Iterable"],
          jsx: "react-jsx",
          types: ["node"],
          isolatedModules: true,
          skipLibCheck: true,
        },
        include: ["blocks", "shims"],
      },
      null,
      2,
    )}\n`,
  );
  // Canton's wallet-sdk and dapp-sdk are not devDependencies. `LedgerProvider` comes from
  // `@canton-network/core-provider-ledger`, which is one, and dapp-sdk's clients are typed here with the packages its
  // own declarations use, so the docs import both as apps do.
  mkdirSync(join(OUT, "shims"), { recursive: true });
  writeFileSync(
    join(OUT, "shims", "canton-network-wallet-sdk.d.ts"),
    [
      'declare module "@canton-network/wallet-sdk" {',
      '  export { LedgerProvider } from "@canton-network/core-provider-ledger";',
      '  import type { TokenProviderConfig } from "@canton-network/core-wallet-auth";',
      "  type Prepared = [Record<string, unknown>, Record<string, unknown>[]];",
      "  type Instrument = { admin: string; id: string };",
      "  type View<T> = { contractId: string; interfaceViewValue: T };",
      "  type Answer = { transferInstructionCid: string; registryUrl: string };",
      "  interface TokenV1 {",
      "    utxos: { list(params: { partyId: string; includeLocked?: boolean; continueUntilCompletion?: boolean }): Promise<View<{ instrumentId: Instrument; amount: string }>[]> };",
      "    transfer: {",
      "      pending(partyId: string): Promise<View<{ transfer: { sender: string; receiver: string; amount: string; instrumentId: Instrument } }>[]>;",
      "      create(params: { sender: string; recipient: string; amount: string; instrumentId: string; registryUrl: string; memo?: string }): Promise<Prepared>;",
      "      accept(params: Answer): Promise<Prepared>;",
      "      reject(params: Answer): Promise<Prepared>;",
      "      withdraw(params: Answer): Promise<Prepared>;",
      "    };",
      "  }",
      "  export class SDK {",
      '    static create(options: { ledgerClientUrl: string; auth: TokenProviderConfig; token: { registries: string[]; auth: TokenProviderConfig; registryAuth: "none" } }): Promise<{ token: { v1: TokenV1 } }>;',
      "  }",
      "}",
      "",
    ].join("\n"),
  );
  writeFileSync(
    join(OUT, "shims", "canton-network-dapp-sdk.d.ts"),
    [
      'declare module "@canton-network/dapp-sdk" {',
      '  import type { ProviderAdapter } from "@canton-network/core-wallet-discovery";',
      '  import type { RpcTypes } from "@canton-network/core-wallet-dapp-rpc-client";',
      '  type Params<M extends keyof RpcTypes> = RpcTypes[M]["params"];',
      '  type Result<M extends keyof RpcTypes> = Promise<RpcTypes[M]["result"]>;',
      "  class Client {",
      '    prepareExecuteAndWait(params: Params<"prepareExecuteAndWait">): Result<"prepareExecuteAndWait">;',
      '    ledgerApi(params: Params<"ledgerApi">): Result<"ledgerApi">;',
      "  }",
      "  export class DappClient extends Client {",
      '    constructor(provider: ReturnType<ProviderAdapter["provider"]>);',
      '    onTxChanged(listener: (event: RpcTypes["txChanged"]["result"]) => void): void;',
      '    connect(): Result<"connect">;',
      "  }",
      "  export class DappSDK extends Client {",
      "    init(options?: { defaultAdapters?: ProviderAdapter[]; additionalAdapters?: ProviderAdapter[]; skipPicker?: boolean }): Promise<void>;",
      '    connect(): Result<"connect">;',
      "  }",
      "}",
      "",
    ].join("\n"),
  );
  const map = new Map();
  for (const entry of entries) {
    const name = `${slug(entry.file)}-L${entry.line}.${entry.lang}`;
    const preludeLines =
      entry.prelude === "" ? 0 : entry.prelude.split("\n").length;
    const body = `${entry.prelude === "" ? "" : `${entry.prelude}\n`}${entry.code}\nexport {};\n`;
    writeFileSync(join(OUT, "blocks", name), body);
    map.set(name, { ...entry, preludeLines });
  }
  return map;
}

/** Rewrites `blocks/<name>(line,col)` diagnostics to `<file>:<line>:<col>` in the Markdown source. */
function mapDiagnostics(output, map) {
  return output.replace(
    /(?:[^\s(]*[\\/])?blocks[\\/]([^\s(]+)\((\d+),(\d+)\)/g,
    (match, name, line, col) => {
      const entry = map.get(name);
      if (!entry) return match;
      const blockLine = Number(line) - entry.preludeLines;
      if (blockLine < 1)
        return `${entry.file}:${entry.line - 1} (prelude line ${line}:${col})`;
      return `${entry.file}:${entry.line + blockLine - 1}:${col}`;
    },
  );
}

function main() {
  if (!existsSync(join(ROOT, "dist", "index.d.ts"))) {
    console.error(
      "docs-typecheck: dist/ is missing; run `npm run build` first (or `npm run docs:typecheck`).",
    );
    process.exit(1);
  }
  const checked = [];
  const skipped = [];
  for (const file of markdownFiles()) {
    for (const block of extractBlocks(readFileSync(join(ROOT, file), "utf8"))) {
      (block.skip === null ? checked : skipped).push({ file, ...block });
    }
  }
  for (const block of skipped)
    console.log(`skip  ${block.file}:${block.line}  ${block.skip}`);
  if (checked.length === 0) {
    console.log(
      `docs-typecheck: no blocks to check (${skipped.length} skipped).`,
    );
    return;
  }
  const map = writeProject(checked);
  const tsc = join(ROOT, "node_modules", ".bin", "tsc");
  const result = spawnSync(
    tsc,
    ["-p", join(OUT, "tsconfig.json"), "--pretty", "false"],
    {
      cwd: OUT,
      encoding: "utf8",
    },
  );
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`.trim();
  if (result.error) throw result.error;
  if (result.status !== 0) {
    console.error(mapDiagnostics(output, map));
    console.error(
      `docs-typecheck: failed (${checked.length} checked, ${skipped.length} skipped; project in ${relative(ROOT, OUT)}/).`,
    );
    process.exit(1);
  }
  console.log(
    `docs-typecheck: ${checked.length} blocks typecheck (${skipped.length} skipped).`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  main();
