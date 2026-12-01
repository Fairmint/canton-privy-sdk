import { existsSync, readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const forbiddenPatterns = [
  /["']node:[^"']*["']/u,
  // `./server.js` from an entry, `../server.js` (or deeper) from a shared module under internal/.
  /["'](?:\.{1,2}\/)+server\.js["']/u,
  // Anything under src/server/ (the fetch handler, the rate limiter, the ledger helpers) is server-only too.
  /["'](?:\.{1,2}\/)+server\//u,
  // Managed-wallet code is server-only: the root, the browser entry and every shared module (the provider core
  // included) must not name the authorization key, Privy raw signing or the managed-wallet resolution.
  /authorizationKey/u,
  /authorizationPrivateKey/u,
  /rawSign/u,
  /resolveManagedWallet/u,
];

/**
 * The packages the core (root, `/browser`, `/server`) may depend on at runtime: `@fairmint/canton-protocol` (Canton's
 * formats, hashes and cryptography), `@noble/hashes` (synchronous SHA-256), zod, and
 * `@canton-network/core-ledger-proto` (the prepared-transaction messages, which the browser's organization-ticket check
 * reads back; pinned to the version canton-protocol pins, see {@link assertLedgerProtoPin}). The hashing library
 * (`@canton-network/core-tx-hashing`) comes only through canton-protocol's `/transaction` entry, never as a direct
 * import.
 */
export const ALLOWED_CORE_DEPENDENCIES = Object.freeze([
  "@canton-network/core-ledger-proto",
  "@fairmint/canton-protocol",
  "@noble/hashes",
  "zod",
]);

/**
 * The prepared-transaction stack: canton-protocol's `/transaction` entry (which loads `@canton-network/core-tx-hashing`
 * and its protobuf runtime) and `@canton-network/core-ledger-proto`. Only {@link TRANSACTION_ENTRIES} may reach them: the
 * root and the type-only `/privy-node` never do (canton-protocol's root never re-exports `/transaction` either).
 */
export const TRANSACTION_SPECIFIERS = Object.freeze([
  "@fairmint/canton-protocol/transaction",
  "@canton-network/core-ledger-proto",
]);

/**
 * The entries that may reach the prepared-transaction stack: the server (the backend's own checks) and the browser (the
 * organization-ticket check a member's browser runs before approving).
 */
export const TRANSACTION_ENTRIES = Object.freeze(["server", "browser"]);

/** Whether `specifier` is (or is under) a {@link TRANSACTION_SPECIFIERS} entry. */
export function isTransactionSpecifier(specifier) {
  return TRANSACTION_SPECIFIERS.some(
    (name) => specifier === name || specifier.startsWith(`${name}/`),
  );
}

/** The specifiers an entry's import graph must not name: every entry but {@link TRANSACTION_ENTRIES} refuses the stack. */
export function forbiddenSpecifiersFor(entry) {
  return TRANSACTION_ENTRIES.includes(entry) ? [] : [...TRANSACTION_SPECIFIERS];
}

/**
 * Optional entries, each with the optional peer dependency it alone may import. Add a row (and its peer) for another
 * optional entry.
 */
export const OPTIONAL_ENTRY_PEERS = Object.freeze({
  "node-sdk": Object.freeze(["@fairmint/canton-node-sdk"]),
  "privy-node": Object.freeze(["@privy-io/node"]),
  react: Object.freeze(["react", "@privy-io/react-auth"]),
  expo: Object.freeze(["react", "@privy-io/expo", "@noble/curves"]),
});

/**
 * Optional peers no entry imports: the app passes their values in (`@privy-io/react-auth`'s `useSignRawHash`,
 * `useCreateWallet` and `usePrivy().user`) and the SDK takes them structurally. Declared to state the supported range;
 * a devDependency for the tests; never installed with the package.
 */
export const STRUCTURAL_PEERS = Object.freeze(["@privy-io/react-auth"]);

/**
 * Optional entries that use their peer's types only: the app passes in the peer's client, so the built JavaScript never
 * imports the peer (or a `node:` builtin, or the browser entry) and the entry loads without it. Only the declaration
 * files name the peer.
 */
export const TYPE_ONLY_PEER_ENTRIES = Object.freeze(["privy-node"]);

/**
 * The built directories (under `dist/`, recursively) whose modules the root and browser entries share: each must be
 * browser-safe ({@link assertSafeEntrySource}). Server code lives under `server/` only.
 */
export const BROWSER_SAFE_DIRS = Object.freeze([
  "core",
  "internal",
  "provider",
  "browser",
]);

/** The core entries: they reach no optional entry and import only `dependencies`. */
export const CORE_ENTRIES = Object.freeze(["index", "browser", "server"]);

/**
 * Import specifiers the core must not name: an optional entry (`./node-sdk.js`, anything under `node-sdk/`) and its
 * peer package (`@fairmint/canton-node-sdk` and its subpaths). Matched on specifiers only, so a doc comment or a string
 * naming node-sdk is fine.
 */
function forbiddenSpecifier(specifier) {
  if (specifier.startsWith(".")) {
    for (const entry of Object.keys(OPTIONAL_ENTRY_PEERS)) {
      const pattern = new RegExp(
        `^(?:\\.{1,2}/)+${entry.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")}(?:\\.js$|/)`,
        "u",
      );
      if (pattern.test(specifier)) return true;
    }
    return false;
  }
  const name = packageNameOf(specifier);
  return Object.values(OPTIONAL_ENTRY_PEERS).some((peers) =>
    peers.includes(name),
  );
}

/**
 * Fails when browser-safe `source` (the root, the browser entry, or a shared module under `internal/`) holds server code,
 * imports an optional entry or its peer, or imports a `@canton-network` package other than
 * `@canton-network/core-ledger-proto` (the hashing library comes through canton-protocol). The root itself never
 * imports the prepared-transaction stack ({@link TRANSACTION_SPECIFIERS}); a shared module may, and the root's import
 * graph ({@link forbiddenSpecifiersFor}) keeps it from reaching one that does.
 */
export function assertSafeEntrySource(label, source) {
  for (const forbidden of forbiddenPatterns) {
    if (forbidden.test(source)) {
      throw new Error(
        `${label} entry contains forbidden server code: ${forbidden}`,
      );
    }
  }
  // Specifiers only, so a doc comment naming a package is fine.
  for (const specifier of collectSpecifiers(source)) {
    if (label === "root" && isTransactionSpecifier(specifier)) {
      throw new Error(
        `${label} entry imports the prepared-transaction stack: ${specifier}`,
      );
    }
    if (
      specifier.startsWith("@canton-network/") &&
      !isTransactionSpecifier(specifier)
    ) {
      throw new Error(`${label} entry imports ${specifier} directly`);
    }
  }
  assertNoOptionalEntryImport(label, source);
}

/** Fails when `source` imports an optional entry (`./node-sdk.js`, `./privy-node.js`, ...) or an optional peer. */
export function assertNoOptionalEntryImport(label, source) {
  for (const specifier of collectSpecifiers(source)) {
    if (forbiddenSpecifier(specifier)) {
      throw new Error(
        `${label} entry imports an optional entry or its peer: ${specifier}`,
      );
    }
  }
}

/**
 * Every module specifier in `source`: static `import`/`export ... from "x"`, side-effect `import "x"`, dynamic
 * `import("x")` and, in a declaration file, `import("x")` type references.
 */
export function collectSpecifiers(source) {
  const specifiers = new Set();
  const patterns = [
    /\b(?:import|export)\s[^"';]*?\bfrom\s*["']([^"']+)["']/gu,
    /\bimport\s*["']([^"']+)["']/gu,
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/gu,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) specifiers.add(match[1]);
  }
  return [...specifiers];
}

/** The package a bare specifier names: `@scope/name` or `name`. */
export function packageNameOf(specifier) {
  const parts = specifier.split("/");
  return specifier.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
}

function isOptionalEntryFile(distDir, file, optionalEntries) {
  const path = relative(distDir, file).split(sep).join("/");
  return optionalEntries.some(
    (entry) =>
      path === `${entry}.js` ||
      path === `${entry}.d.ts` ||
      path.startsWith(`${entry}/`),
  );
}

/**
 * Walks the relative imports of `dist/<entry>.js` and `dist/<entry>.d.ts` transitively (the `.js` graph alone with
 * `declarations: false`). Fails when a reached file belongs to an optional entry other than `entry` itself, when a
 * bare import names a package outside `allowedPackages`, or when it is (or is under) one of `forbiddenSpecifiers`.
 * `node:` builtins are allowed unless `allowNodeBuiltins` is false (the browser-safety patterns check the browser-safe
 * entries separately).
 */
export function checkEntryImportGraph({
  distDir,
  entry,
  allowedPackages,
  forbiddenSpecifiers = [],
  optionalEntries = Object.keys(OPTIONAL_ENTRY_PEERS),
  declarations = true,
  allowNodeBuiltins = true,
}) {
  const foreign = optionalEntries.filter((name) => name !== entry);
  const queue = (
    declarations ? [`${entry}.js`, `${entry}.d.ts`] : [`${entry}.js`]
  ).map((name) => join(distDir, name));
  const seen = new Set();
  const packages = new Set();
  const specifiers = new Set();
  while (queue.length > 0) {
    const file = queue.shift();
    if (seen.has(file)) continue;
    seen.add(file);
    if (!existsSync(file)) {
      throw new Error(
        `${entry}: ${relative(distDir, file)} is imported but not built.`,
      );
    }
    if (isOptionalEntryFile(distDir, file, foreign)) {
      throw new Error(
        `${entry} entry reaches the optional entry module ${relative(distDir, file)}.`,
      );
    }
    for (const specifier of collectSpecifiers(readFileSync(file, "utf8"))) {
      if (specifier.startsWith(".")) {
        let target = resolve(dirname(file), specifier);
        // A declaration file names `./x.js`; its types are `./x.d.ts`.
        if (file.endsWith(".d.ts") && target.endsWith(".js")) {
          target = `${target.slice(0, -3)}.d.ts`;
        }
        queue.push(target);
        continue;
      }
      if (specifier.startsWith("node:")) {
        if (allowNodeBuiltins) continue;
        throw new Error(
          `${entry} entry imports ${specifier} (${relative(distDir, file)}), and must not import node: builtins.`,
        );
      }
      const name = packageNameOf(specifier);
      if (!allowedPackages.includes(name)) {
        throw new Error(
          `${entry} entry imports ${specifier} (${relative(distDir, file)}), outside its allowed packages: ${allowedPackages.join(", ")}.`,
        );
      }
      if (
        forbiddenSpecifiers.some(
          (forbidden) =>
            specifier === forbidden || specifier.startsWith(`${forbidden}/`),
        )
      ) {
        throw new Error(
          `${entry} entry imports ${specifier} (${relative(distDir, file)}), which only the server and browser entries may import.`,
        );
      }
      packages.add(name);
      specifiers.add(specifier);
    }
  }
  return {
    files: seen.size,
    packages: [...packages].sort(),
    specifiers: [...specifiers].sort(),
    modules: [...seen]
      .map((file) => relative(distDir, file).split(sep).join("/"))
      .sort(),
  };
}

/**
 * A type-only optional entry's built JavaScript: no runtime import of its peer, no `node:` builtin, and never the
 * browser entry.
 */
export function checkTypeOnlyEntry({
  distDir,
  entry,
  allowedPackages,
  forbiddenSpecifiers = [],
}) {
  const result = checkEntryImportGraph({
    distDir,
    entry,
    allowedPackages,
    forbiddenSpecifiers,
    declarations: false,
    allowNodeBuiltins: false,
  });
  const browser = result.modules.find(
    (module) => module === "browser.js" || module.startsWith("browser/"),
  );
  if (browser) {
    throw new Error(`${entry} entry reaches the browser entry (${browser}).`);
  }
  return result;
}

/**
 * The package's dependency policy: `dependencies` hold only {@link ALLOWED_CORE_DEPENDENCIES}; each optional entry's
 * peer, and each {@link STRUCTURAL_PEERS} entry, is an optional peer dependency (and a devDependency, for the tests),
 * never a dependency.
 */
export function assertDependencyPolicy(pkg) {
  const dependencies = Object.keys(pkg.dependencies ?? {});
  for (const name of dependencies) {
    if (!ALLOWED_CORE_DEPENDENCIES.includes(name)) {
      throw new Error(
        `dependencies must hold only ${ALLOWED_CORE_DEPENDENCIES.join(", ")}; found ${name}.`,
      );
    }
  }
  for (const peers of [
    ...Object.values(OPTIONAL_ENTRY_PEERS),
    STRUCTURAL_PEERS,
  ]) {
    for (const name of peers) {
      if (dependencies.includes(name)) {
        throw new Error(`${name} must not be a dependency.`);
      }
      if (typeof pkg.peerDependencies?.[name] !== "string") {
        throw new Error(`${name} must be a peer dependency.`);
      }
      if (pkg.peerDependenciesMeta?.[name]?.optional !== true) {
        throw new Error(`${name} must be an optional peer dependency.`);
      }
      if (typeof pkg.devDependencies?.[name] !== "string") {
        throw new Error(`${name} must be a devDependency (for the tests).`);
      }
    }
  }
  for (const entry of Object.keys(OPTIONAL_ENTRY_PEERS)) {
    if (pkg.exports?.[`./${entry}`] === undefined) {
      throw new Error(`package.json must export ./${entry}.`);
    }
  }
}

/**
 * `@canton-network/core-ledger-proto` is pinned to exactly the version `@fairmint/canton-protocol` pins: the browser
 * reads back the messages canton-protocol's hashing library hashed, so both must be one copy of one version (a second
 * version could read a field the hash did not cover).
 */
export function assertLedgerProtoPin(pkg, cantonProtocolPkg) {
  const name = "@canton-network/core-ledger-proto";
  const ours = pkg.dependencies?.[name];
  const theirs = cantonProtocolPkg.dependencies?.[name];
  if (typeof ours !== "string" || ours !== theirs) {
    throw new Error(
      `${name} must be pinned to ${String(theirs)}, the version @fairmint/canton-protocol pins; found ${String(ours)}.`,
    );
  }
}

export function checkBuiltEntryBoundaries() {
  const distDir = fileURLToPath(new URL("../dist/", import.meta.url));
  const pkg = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  assertDependencyPolicy(pkg);
  assertLedgerProtoPin(
    pkg,
    JSON.parse(
      readFileSync(
        createRequire(import.meta.url).resolve(
          "@fairmint/canton-protocol/package.json",
        ),
        "utf8",
      ),
    ),
  );

  const read = (path) => readFileSync(join(distDir, path), "utf8");
  // Every built module under `dir` (recursively), as [path, source] pairs; none when the directory is not built.
  const modulesUnder = (dir) =>
    existsSync(join(distDir, dir))
      ? readdirSync(join(distDir, dir), { recursive: true })
          .map((name) => String(name).split(sep).join("/"))
          .filter((name) => name.endsWith(".js"))
          .sort()
          .map((name) => [`${dir}/${name}`, read(`${dir}/${name}`)])
      : [];
  // Shared modules the root and browser entries import must be browser-safe too.
  const internal = BROWSER_SAFE_DIRS.flatMap(modulesUnder);

  const browser = read("browser.js");
  for (const [label, source] of [
    ["root", read("index.js")],
    ["browser", browser],
    ...internal,
  ]) {
    assertSafeEntrySource(label, source);
  }
  // The server entry and its modules may hold managed-wallet code, but import no optional entry or peer either.
  const serverModules = modulesUnder("server");
  for (const [label, source] of [
    ["server", read("server.js")],
    ...serverModules,
  ]) {
    assertNoOptionalEntryImport(label, source);
  }
  // The browser entry in particular: never the server entry, never a module under server/.
  if (/["'](?:\.{1,2}\/)+server(?:\.js["']|\/)/u.test(browser)) {
    throw new Error("browser entry imports server code.");
  }

  // The import graph of each entry, .js and .d.ts: the core reaches only its dependencies; an optional entry also its peer.
  const core = Object.keys(pkg.dependencies ?? {});
  const results = {};
  for (const entry of CORE_ENTRIES) {
    results[entry] = checkEntryImportGraph({
      distDir,
      entry,
      allowedPackages: core,
      forbiddenSpecifiers: forbiddenSpecifiersFor(entry),
    });
  }
  for (const [entry, peers] of Object.entries(OPTIONAL_ENTRY_PEERS)) {
    results[entry] = checkEntryImportGraph({
      distDir,
      entry,
      allowedPackages: [...core, ...peers],
    });
  }
  // A type-only entry's JavaScript imports only the core dependencies: it loads without its peer.
  for (const entry of TYPE_ONLY_PEER_ENTRIES) {
    checkTypeOnlyEntry({
      distDir,
      entry,
      allowedPackages: core,
      forbiddenSpecifiers: forbiddenSpecifiersFor(entry),
    });
  }
  // The React and Expo entries run in a browser or React Native: no `node:` builtin and nothing under server/.
  for (const entry of CLIENT_HOOK_ENTRIES) {
    const result = checkEntryImportGraph({
      distDir,
      entry,
      allowedPackages: [...core, ...OPTIONAL_ENTRY_PEERS[entry]],
      forbiddenSpecifiers: forbiddenSpecifiersFor(entry),
      allowNodeBuiltins: false,
    });
    const reached = result.modules.find(
      (module) =>
        module === "server.js" ||
        module === "server.d.ts" ||
        module.startsWith("server/"),
    );
    if (reached) {
      throw new Error(`${entry} entry reaches server code (${reached}).`);
    }
  }
  return results;
}

/**
 * Optional entries that run in the browser or React Native (`/react`, `/expo`): checked like the other optional
 * entries, and also refused any `node:` builtin, any module under `server/` and the prepared-transaction stack.
 */
export const CLIENT_HOOK_ENTRIES = Object.freeze(["react", "expo"]);

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const results = checkBuiltEntryBoundaries();
  for (const [entry, { files, packages }] of Object.entries(results)) {
    console.log(
      `${entry}: ${files} modules, packages: ${packages.join(", ") || "none"}`,
    );
  }
  console.log("Browser/server entry boundaries passed.");
}
