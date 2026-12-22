/**
 * Public API snapshot: every runtime export and every type name of each package entry, written to
 * `api/<entry>.api.md` from the built `dist/` (run `npm run build` first; the npm scripts do).
 *
 *   node scripts/api-snapshot.mjs update   rewrite the snapshots
 *   node scripts/api-snapshot.mjs check    fail when a snapshot differs from the build (CI)
 *
 * Entries come from `package.json` `exports`. Type names are read from each entry's `.d.ts` (its top-level
 * `export` declarations and export clauses); runtime exports from importing the entry's JavaScript, so a
 * name that is both a value and a type (a class) is listed once, as a runtime export. Snapshot conflicts
 * are resolved by re-running `npm run api:update` after a merge, never by hand.
 */
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { register } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/**
 * Peers that do not load in Node (Privy's React SDK needs a DOM, its Expo SDK React Native), with the names the
 * `/react` and `/expo` entries import from each subpath. The snapshot (and the package smoke test) load those entries
 * against stubs of these names; the real types are checked by `test/types/privy-hooks.types.test.ts`.
 */
export const STUBBED_PEERS = Object.freeze({
  "@privy-io/react-auth": Object.freeze({
    ".": Object.freeze([
      "usePrivy",
      "useIdentityToken",
      "useLogin",
      "getIdentityToken",
    ]),
    "./extended-chains": Object.freeze(["useCreateWallet", "useSignRawHash"]),
  }),
  "@privy-io/expo": Object.freeze({
    ".": Object.freeze(["usePrivy", "useIdentityToken"]),
    "./extended-chains": Object.freeze(["useCreateWallet", "useSignRawHash"]),
  }),
});

/** The stub module of `specifier` (a {@link STUBBED_PEERS} package or subpath), or null. */
export function stubSource(specifier) {
  for (const [name, subpaths] of Object.entries(STUBBED_PEERS)) {
    for (const [subpath, names] of Object.entries(subpaths)) {
      const full = subpath === "." ? name : `${name}${subpath.slice(1)}`;
      if (specifier === full) {
        return names
          .map((exported) => `export function ${exported}() {}`)
          .join("\n");
      }
    }
  }
  return null;
}

/** Resolves every {@link STUBBED_PEERS} specifier to its stub for the rest of this process. */
function registerPeerStubs() {
  const table = {};
  for (const [name, subpaths] of Object.entries(STUBBED_PEERS)) {
    for (const subpath of Object.keys(subpaths)) {
      const full = subpath === "." ? name : `${name}${subpath.slice(1)}`;
      table[full] =
        `data:text/javascript,${encodeURIComponent(stubSource(full))}`;
    }
  }
  const hooks = [
    `const table = ${JSON.stringify(table)};`,
    "export async function resolve(specifier, context, next) {",
    "  if (Object.hasOwn(table, specifier)) return { url: table[specifier], shortCircuit: true };",
    "  return next(specifier, context);",
    "}",
  ].join("\n");
  register(`data:text/javascript,${encodeURIComponent(hooks)}`);
}

const packageRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const apiDir = join(packageRoot, "api");
const pkg = JSON.parse(readFileSync(join(packageRoot, "package.json"), "utf8"));

/** `.` → `index`, `./browser` → `browser`. */
function entryName(subpath) {
  return subpath === "." ? "index" : subpath.replace(/^\.\//, "");
}

/** Names a `.d.ts` exports, from its column-0 `export` statements (tsc's declaration output). */
export function declaredExportNames(source) {
  const names = new Set();
  const lines = source.split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    let line = lines[index] ?? "";
    if (!line.startsWith("export ")) continue;
    if (/^export (type )?\{/.test(line)) {
      while (!line.includes("}") && index + 1 < lines.length) {
        index += 1;
        line += ` ${lines[index] ?? ""}`;
      }
      const clause = line.slice(line.indexOf("{") + 1, line.indexOf("}"));
      for (const raw of clause.split(",")) {
        const specifier = raw.trim().replace(/^type\s+/, "");
        if (specifier === "") continue;
        const alias = /\bas\s+([A-Za-z_$][\w$]*)$/.exec(specifier);
        names.add(alias ? alias[1] : specifier);
      }
      continue;
    }
    const declaration =
      /^export (?:declare )?(?:abstract )?(?:function|const|let|var|class|enum|interface|type|namespace)\s+([A-Za-z_$][\w$]*)/.exec(
        line,
      );
    if (declaration) {
      names.add(declaration[1]);
      continue;
    }
    if (/^export default\b/.test(line)) {
      names.add("default");
      continue;
    }
    throw new Error(`api-snapshot: unrecognised export statement: ${line}`);
  }
  return names;
}

function runtimeKind(value) {
  if (typeof value === "function") {
    return /^class\b/.test(Function.prototype.toString.call(value))
      ? "class"
      : "function";
  }
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

async function snapshot(subpath, target) {
  const typesPath = join(packageRoot, target.types);
  const jsPath = join(packageRoot, target.default);
  if (!existsSync(typesPath) || !existsSync(jsPath)) {
    throw new Error(
      `api-snapshot: ${target.types} or ${target.default} is missing; run npm run build first`,
    );
  }
  const declared = declaredExportNames(readFileSync(typesPath, "utf8"));
  const module = await import(pathToFileURL(jsPath).href);
  const runtime = Object.keys(module).sort();
  for (const name of runtime) {
    if (!declared.has(name))
      throw new Error(
        `api-snapshot: ${subpath} exports ${name} at runtime but not in ${target.types}`,
      );
  }
  const runtimeNames = new Set(runtime);
  const types = [...declared].filter((name) => !runtimeNames.has(name)).sort();
  const title =
    subpath === "." ? pkg.name : `${pkg.name}/${entryName(subpath)}`;
  return [
    `# ${title}`,
    "",
    `<!-- Generated by \`npm run api:update\` from ${target.types}. Do not edit by hand. -->`,
    "",
    `## Runtime exports (${runtime.length})`,
    "",
    ...(runtime.length === 0
      ? ["None."]
      : runtime.map((name) => `- \`${name}\` (${runtimeKind(module[name])})`)),
    "",
    `## Type exports (${types.length})`,
    "",
    ...(types.length === 0 ? ["None."] : types.map((name) => `- \`${name}\``)),
    "",
  ].join("\n");
}

async function expectedSnapshots() {
  registerPeerStubs();
  const files = new Map();
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    if (
      typeof target !== "object" ||
      target === null ||
      !target.types ||
      !target.default
    )
      continue;
    files.set(`${entryName(subpath)}.api.md`, await snapshot(subpath, target));
  }
  return files;
}

async function main(mode) {
  const expected = await expectedSnapshots();
  const present = existsSync(apiDir)
    ? readdirSync(apiDir).filter((file) => file.endsWith(".api.md"))
    : [];
  if (mode === "update") {
    mkdirSync(apiDir, { recursive: true });
    for (const file of present)
      if (!expected.has(file)) rmSync(join(apiDir, file));
    for (const [file, content] of expected) {
      mkdirSync(dirname(join(apiDir, file)), { recursive: true });
      writeFileSync(join(apiDir, file), content);
    }
    console.log(`api-snapshot: wrote ${expected.size} snapshot(s) to api/`);
    return;
  }
  if (mode !== "check")
    throw new Error("usage: node scripts/api-snapshot.mjs update|check");
  const problems = [];
  for (const file of present)
    if (!expected.has(file)) problems.push(`api/${file} has no package entry`);
  for (const [file, content] of expected) {
    const path = join(apiDir, file);
    if (!existsSync(path)) problems.push(`api/${file} is missing`);
    else if (readFileSync(path, "utf8") !== content)
      problems.push(`api/${file} differs from the build`);
  }
  if (problems.length > 0) {
    console.error(
      problems.map((problem) => `api-snapshot: ${problem}`).join("\n"),
    );
    console.error(
      "api-snapshot: run `npm run api:update` and commit the diff (after a merge, re-run it; never edit by hand)",
    );
    process.exit(1);
  }
  console.log(`api-snapshot: ${expected.size} snapshot(s) match the build`);
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  await main(process.argv[2]);
}
