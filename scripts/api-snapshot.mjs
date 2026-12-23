/**
 * Public API snapshot: every name each package entry exports and its declaration (signature, members, options, unions),
 * written to `api/<entry>.api.md` from the built `dist/` (run `npm run build` first; the npm scripts do).
 *
 *   node scripts/api-snapshot.mjs update   rewrite the snapshots
 *   node scripts/api-snapshot.mjs check    fail when a snapshot differs from the build (CI)
 *
 * Entries come from `package.json` `exports`. Runtime exports are read by importing the entry's JavaScript, so a name
 * that is both a value and a type (a class) is listed once, as a runtime export. Everything else comes from the entry's
 * `.d.ts`, without its comments (`scripts/api-declarations.mjs`). `scripts/smoke-package.mjs` parses the
 * "Runtime exports" section. Snapshot conflicts are resolved by re-running `npm run api:update` after a merge, never by
 * hand.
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
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { INLINED_PACKAGES, readDeclarations } from "./api-declarations.mjs";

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

let stubsRegistered = false;
/** Resolves every {@link STUBBED_PEERS} specifier to its stub for the rest of this process. */
function registerPeerStubs() {
  if (stubsRegistered) return;
  stubsRegistered = true;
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

/** `.` → `index`, `./browser` → `browser`. */
function entryName(subpath) {
  return subpath === "." ? "index" : subpath.replace(/^\.\//, "");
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

/** A `## title (count)` section with one line per item. */
function section(title, lines) {
  return [
    `## ${title} (${lines.length})`,
    "",
    ...(lines.length === 0 ? ["None."] : lines),
    "",
  ];
}

/** A section with `declarations` in one code block, formatted as the repository's own code is. */
async function codeSection(title, declarations, version) {
  if (declarations.length === 0) return [];
  // Prettier is loaded here because the package smoke test imports this module only for its stubs.
  const { format } = await import("prettier");
  // The version constant changes with every release and is not a change to the API.
  const code = declarations
    .map(({ text }) => text)
    .join("\n\n")
    .replaceAll(`"${version}"`, '"<package version>"');
  return [
    `## ${title} (${declarations.length})`,
    "",
    "```ts",
    (await format(code, { parser: "typescript" })).trimEnd(),
    "```",
    "",
  ];
}

/** The declarations of one snapshot file, and where the names it does not declare come from. */
async function declarationSections(content, version) {
  return [
    ...(content.elsewhere.length === 0
      ? []
      : section(
          "Exports declared in another file",
          content.elsewhere.map(
            ({ name, as, file }) =>
              `- \`${name}\`: ${as === name ? "" : `\`${as}\` in `}[${file}](${file}.api.md)`,
          ),
        )),
    ...(await codeSection("Declarations", content.declared, version)),
    ...(await codeSection(
      "Declarations used above, not exported",
      content.reached,
      version,
    )),
    ...(content.foreign.length === 0
      ? []
      : section(
          "Names from other packages",
          content.foreign.map(
            ({ name, module }) => `- \`${name}\` from \`${module}\``,
          ),
        )),
  ];
}

async function entrySnapshot({ pkg, subpath, target, jsPath, content }) {
  const module = await import(pathToFileURL(jsPath).href);
  const runtime = Object.keys(module).sort();
  for (const name of runtime) {
    if (!content.exports.includes(name))
      throw new Error(
        `api-snapshot: ${subpath} exports ${name} at runtime but not in ${target.types}`,
      );
  }
  const types = content.exports.filter((name) => !runtime.includes(name));
  const title =
    subpath === "." ? pkg.name : `${pkg.name}/${entryName(subpath)}`;
  return [
    `# ${title}`,
    "",
    `<!-- Generated by \`npm run api:update\` from ${target.types}. Do not edit by hand. -->`,
    "",
    ...section(
      "Runtime exports",
      runtime.map((name) => `- \`${name}\` (${runtimeKind(module[name])})`),
    ),
    ...section(
      "Type exports",
      types.map((name) => `- \`${name}\``),
    ),
    ...(await declarationSections(content, pkg.version)),
  ].join("\n");
}

/** The snapshot files of the package at `root`, by name. */
async function expectedSnapshots(root) {
  registerPeerStubs();
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const entries = [];
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    if (
      typeof target !== "object" ||
      target === null ||
      !target.types ||
      !target.default
    )
      continue;
    const types = join(root, target.types);
    const jsPath = join(root, target.default);
    if (!existsSync(types) || !existsSync(jsPath))
      throw new Error(
        `api-snapshot: ${target.types} or ${target.default} is missing; run npm run build first`,
      );
    entries.push({ name: entryName(subpath), subpath, target, types, jsPath });
  }
  const contents = readDeclarations({ root, entries });
  const files = new Map();
  for (const entry of entries)
    files.set(
      `${entry.name}.api.md`,
      await entrySnapshot({
        pkg,
        ...entry,
        content: contents.get(entry.name),
      }),
    );
  for (const [dependency, name] of Object.entries(INLINED_PACKAGES)) {
    const content = contents.get(name);
    if (content === undefined) continue;
    files.set(
      `${name}.api.md`,
      [
        `# Types from ${dependency}`,
        "",
        `<!-- Generated by \`npm run api:update\`. Do not edit by hand. -->`,
        "",
        `The declarations of ${dependency} that this package's public API uses. They are part of the API: a new`,
        "version of the dependency that changes one of them changes this package's types.",
        "",
        ...(await declarationSections(content, pkg.version)),
      ].join("\n"),
    );
  }
  return files;
}

/** The snapshot files present in `api/` of the package at `root`. */
function presentSnapshots(root) {
  const dir = join(root, "api");
  return existsSync(dir)
    ? readdirSync(dir).filter((file) => file.endsWith(".api.md"))
    : [];
}

/** Rewrites `api/` of the package at `root`; returns the number of files. */
export async function updateSnapshots(root) {
  const expected = await expectedSnapshots(root);
  for (const file of presentSnapshots(root))
    if (!expected.has(file)) rmSync(join(root, "api", file));
  mkdirSync(join(root, "api"), { recursive: true });
  for (const [file, content] of expected)
    writeFileSync(join(root, "api", file), content);
  return expected.size;
}

/** What differs between `api/` and the build of the package at `root`; empty when they match. */
export async function snapshotProblems(root) {
  const expected = await expectedSnapshots(root);
  const problems = presentSnapshots(root)
    .filter((file) => !expected.has(file))
    .map((file) => `api/${file} has no package entry`);
  for (const [file, content] of expected) {
    const path = join(root, "api", file);
    if (!existsSync(path)) {
      problems.push(`api/${file} is missing`);
      continue;
    }
    const recorded = readFileSync(path, "utf8");
    if (recorded !== content)
      problems.push(
        [
          `api/${file} differs from the build`,
          ...changedLines(recorded, content),
        ].join("\n"),
      );
  }
  return problems;
}

const MAX_SHOWN_LINES = 40;

/**
 * The first 40 lines of the diff, marked `-` (the snapshot) or `+` (the build), each with its line number on that side.
 */
function changedLines(before, after) {
  const [old, now] = [before.split("\n"), after.split("\n")];
  let start = 0;
  while (start < old.length && start < now.length && old[start] === now[start])
    start += 1;
  let [oldEnd, nowEnd] = [old.length, now.length];
  while (
    oldEnd > start &&
    nowEnd > start &&
    old[oldEnd - 1] === now[nowEnd - 1]
  ) {
    oldEnd -= 1;
    nowEnd -= 1;
  }
  // common[i][j]: the most lines old[i..oldEnd] and now[j..nowEnd] have in common, in order (both offset by `start`).
  const [height, width] = [oldEnd - start, nowEnd - start];
  const common = Array.from(
    { length: height + 1 },
    () => new Uint32Array(width + 1),
  );
  for (let i = height - 1; i >= 0; i -= 1)
    for (let j = width - 1; j >= 0; j -= 1)
      common[i][j] =
        old[start + i] === now[start + j]
          ? common[i + 1][j + 1] + 1
          : Math.max(common[i + 1][j], common[i][j + 1]);
  const lines = [];
  for (let i = 0, j = 0; i < height || j < width;) {
    if (i < height && j < width && old[start + i] === now[start + j]) {
      i += 1;
      j += 1;
    } else if (
      j === width ||
      (i < height && common[i + 1][j] >= common[i][j + 1])
    ) {
      lines.push(`  - ${start + i + 1}: ${old[start + i]}`);
      i += 1;
    } else {
      lines.push(`  + ${start + j + 1}: ${now[start + j]}`);
      j += 1;
    }
  }
  const hidden = lines.length - MAX_SHOWN_LINES;
  return hidden > 0
    ? [...lines.slice(0, MAX_SHOWN_LINES), `  and ${hidden} more lines`]
    : lines;
}

async function main(mode) {
  if (mode === "update") {
    const count = await updateSnapshots(packageRoot);
    console.log(`api-snapshot: wrote ${count} snapshot(s) to api/`);
    return;
  }
  if (mode !== "check")
    throw new Error("usage: node scripts/api-snapshot.mjs update|check");
  const problems = await snapshotProblems(packageRoot);
  if (problems.length > 0) {
    console.error(
      problems.map((problem) => `api-snapshot: ${problem}`).join("\n"),
    );
    console.error(
      "api-snapshot: if the change is intended, run `npm run api:update` and commit the diff (after a merge, re-run it; never edit by hand)",
    );
    process.exit(1);
  }
  console.log(
    `api-snapshot: ${presentSnapshots(packageRoot).length} snapshot(s) match the build`,
  );
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  await main(process.argv[2]);
}
