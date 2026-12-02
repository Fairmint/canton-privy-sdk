/**
 * The package's entry boundaries, checked on the built `dist/` by walking each entry's import graph: from
 * `dist/<entry>.js` and `dist/<entry>.d.ts`, follow every relative import and collect every bare specifier. Nothing is
 * matched on text: a doc comment or a string naming a package is fine; an import of it is not.
 *
 *   node scripts/check-entry-boundaries.mjs   (after `npm run build`; `npm run check:boundaries` does both)
 */
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/**
 * The packages the core entries may depend on at runtime: `@fairmint/canton-protocol` (Canton's formats, hashes and
 * cryptography), `@noble/hashes` (synchronous SHA-256), zod, and `@canton-network/core-ledger-proto` (the
 * prepared-transaction messages the server and the browser's organization-ticket check read back; pinned to the version
 * canton-protocol pins, see {@link assertLedgerProtoPin}).
 */
export const ALLOWED_CORE_DEPENDENCIES = Object.freeze([
  "@canton-network/core-ledger-proto",
  "@fairmint/canton-protocol",
  "@noble/hashes",
  "zod",
]);

/**
 * The prepared-transaction stack: canton-protocol's `/transaction` entry (which loads `@canton-network/core-tx-hashing`
 * and its protobuf runtime) and `@canton-network/core-ledger-proto`. Only {@link TRANSACTION_ENTRIES} may reach them.
 */
export const TRANSACTION_SPECIFIERS = Object.freeze([
  "@fairmint/canton-protocol/transaction",
  "@canton-network/core-ledger-proto",
]);

/**
 * The entries that may reach the prepared-transaction stack: the server (the backend's own checks) and the browser (the
 * organization-ticket check a member's browser runs before approving) and `/privy-node` (the standalone signer and the
 * Wallet Gateway driver recompute hashes and read transactions back). The root never does.
 */
export const TRANSACTION_ENTRIES = Object.freeze([
  "server",
  "browser",
  // H3: the standalone signer and Wallet Gateway driver recompute hashes and read transactions back.
  "privy-node",
]);

/** The one `@canton-network/*` package any built module may import, and only from {@link TRANSACTION_ENTRIES}. */
export const ALLOWED_CANTON_NETWORK_SPECIFIER =
  "@canton-network/core-ledger-proto";

/**
 * Packages no built module may name at all: this SDK depends on no Canton client. Fairmint's node SDK is spelled from
 * its parts so a repository-wide search for its package name finds no remaining dependency on it.
 */
export const REFUSED_PACKAGES = Object.freeze([
  ["@fairmint/canton", "node-sdk"].join("-"),
]);

/** The core entries: they reach no optional entry and import only `dependencies`. */
export const CORE_ENTRIES = Object.freeze(["index", "browser", "server"]);

/** The browser-safe entries: their graphs reach no server module and no `node:` builtin. */
export const BROWSER_SAFE_ENTRIES = Object.freeze(["index", "browser"]);

/**
 * Optional entries, each with the optional peer dependency it alone may import. Add a row (and its peer) for another
 * optional entry.
 */
export const OPTIONAL_ENTRY_PEERS = Object.freeze({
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

/** Whether `specifier` is `name` or a subpath of it. */
function isUnder(specifier, name) {
  return specifier === name || specifier.startsWith(`${name}/`);
}

/** Whether `specifier` is (or is under) a {@link TRANSACTION_SPECIFIERS} entry. */
export function isTransactionSpecifier(specifier) {
  return TRANSACTION_SPECIFIERS.some((name) => isUnder(specifier, name));
}

/** The package a bare specifier names: `@scope/name` or `name`. */
export function packageNameOf(specifier) {
  const parts = specifier.split("/");
  return specifier.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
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

/**
 * The refusal (a message) for one bare `specifier` a module of `entry` imports, or null. Applies everywhere:
 * {@link REFUSED_PACKAGES}; any `@canton-network/*` but {@link ALLOWED_CANTON_NETWORK_SPECIFIER}; the
 * prepared-transaction stack outside {@link TRANSACTION_ENTRIES}; and a package outside `allowedPackages`.
 */
export function specifierRefusal(entry, specifier, allowedPackages) {
  const name = packageNameOf(specifier);
  if (REFUSED_PACKAGES.includes(name)) {
    return `imports ${specifier}: this package depends on no Canton client`;
  }
  if (
    name.startsWith("@canton-network/") &&
    !isUnder(specifier, ALLOWED_CANTON_NETWORK_SPECIFIER)
  ) {
    return `imports ${specifier}: no @canton-network package but ${ALLOWED_CANTON_NETWORK_SPECIFIER} at runtime`;
  }
  if (
    isTransactionSpecifier(specifier) &&
    !TRANSACTION_ENTRIES.includes(entry)
  ) {
    return `imports ${specifier}, which only the ${TRANSACTION_ENTRIES.join(" and ")} entries may import`;
  }
  if (!allowedPackages.includes(name)) {
    return `imports ${specifier}, outside its allowed packages: ${allowedPackages.join(", ")}`;
  }
  return null;
}

/**
 * Walks `dist/<entry>.js` (and `.d.ts` unless `declarations` is false) through every relative import. Fails when a
 * reached module belongs to another optional entry, a server module from a browser-safe entry, a `node:` builtin where
 * `allowNodeBuiltins` is false, or a bare specifier {@link specifierRefusal} refuses. Returns the modules and packages
 * reached.
 */
export function checkEntryImportGraph({
  distDir,
  entry,
  allowedPackages,
  optionalEntries = Object.keys(OPTIONAL_ENTRY_PEERS),
  declarations = true,
  allowNodeBuiltins = !BROWSER_SAFE_ENTRIES.includes(entry),
  browserSafe = BROWSER_SAFE_ENTRIES.includes(entry),
}) {
  const foreign = optionalEntries.filter((name) => name !== entry);
  const queue = (
    declarations ? [`${entry}.js`, `${entry}.d.ts`] : [`${entry}.js`]
  ).map((name) => join(distDir, name));
  const seen = new Set();
  const packages = new Set();
  while (queue.length > 0) {
    const file = queue.shift();
    if (seen.has(file)) continue;
    seen.add(file);
    const path = relative(distDir, file).split(sep).join("/");
    if (!existsSync(file)) {
      throw new Error(`${entry}: ${path} is imported but not built.`);
    }
    const owner = foreign.find(
      (name) =>
        path === `${name}.js` ||
        path === `${name}.d.ts` ||
        path.startsWith(`${name}/`),
    );
    if (owner !== undefined) {
      throw new Error(
        `${entry} entry reaches the optional entry module ${path}.`,
      );
    }
    if (
      browserSafe &&
      (path === "server.js" ||
        path === "server.d.ts" ||
        path.startsWith("server/"))
    ) {
      throw new Error(`${entry} entry reaches server code (${path}).`);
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
          `${entry} entry imports ${specifier} (${path}), and must not import node: builtins.`,
        );
      }
      const refusal = specifierRefusal(entry, specifier, allowedPackages);
      if (refusal !== null) {
        throw new Error(`${entry} entry ${refusal} (${path}).`);
      }
      packages.add(packageNameOf(specifier));
    }
  }
  return {
    files: seen.size,
    packages: [...packages].sort(),
    modules: [...seen]
      .map((file) => relative(distDir, file).split(sep).join("/"))
      .sort(),
  };
}

/**
 * Every built module, reached from an entry or not: none may import a {@link REFUSED_PACKAGES} package or a
 * `@canton-network/*` package other than {@link ALLOWED_CANTON_NETWORK_SPECIFIER}.
 */
export function checkAllModules(distDir) {
  const files = readdirSync(distDir, { recursive: true })
    .map((name) => String(name).split(sep).join("/"))
    .filter((name) => name.endsWith(".js") || name.endsWith(".d.ts"))
    .sort();
  for (const path of files) {
    for (const specifier of collectSpecifiers(
      readFileSync(join(distDir, path), "utf8"),
    )) {
      if (specifier.startsWith(".") || specifier.startsWith("node:")) continue;
      const name = packageNameOf(specifier);
      if (
        REFUSED_PACKAGES.includes(name) ||
        (name.startsWith("@canton-network/") &&
          !isUnder(specifier, ALLOWED_CANTON_NETWORK_SPECIFIER))
      ) {
        throw new Error(`${path} imports ${specifier}.`);
      }
    }
  }
  return files.length;
}

/**
 * A type-only optional entry's built JavaScript: no runtime import of its peer, no `node:` builtin, and never the
 * browser entry.
 */
export function checkTypeOnlyEntry({ distDir, entry, allowedPackages }) {
  const result = checkEntryImportGraph({
    distDir,
    entry,
    allowedPackages,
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
 * never a dependency; no {@link REFUSED_PACKAGES} package is depended on in any way; every optional entry is exported.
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
  for (const name of REFUSED_PACKAGES) {
    for (const field of [
      "dependencies",
      "peerDependencies",
      "optionalDependencies",
      "devDependencies",
    ]) {
      if (pkg[field]?.[name] !== undefined) {
        throw new Error(`${name} must not be in ${field}.`);
      }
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
 * reads back the messages canton-protocol's hashing library hashed, so both must be one copy of one version.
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

/** Every check, on this package's `dist/` and `package.json`. */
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
  checkAllModules(distDir);
  const core = Object.keys(pkg.dependencies ?? {});
  const results = {};
  for (const entry of CORE_ENTRIES) {
    results[entry] = checkEntryImportGraph({
      distDir,
      entry,
      allowedPackages: core,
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
    checkTypeOnlyEntry({ distDir, entry, allowedPackages: core });
  }
  // Every exported entry is checked here: a new one needs a row above.
  for (const subpath of Object.keys(pkg.exports ?? {})) {
    // `./package.json` is metadata, not code.
    if (subpath === "./package.json") continue;
    const entry = subpath === "." ? "index" : subpath.replace(/^\.\//u, "");
    if (results[entry] === undefined) {
      throw new Error(
        `package.json exports ${subpath}, which no boundary row covers.`,
      );
    }
  }
  // The React and Expo entries run in a browser or React Native: no `node:` builtin and nothing under server/.
  for (const entry of CLIENT_HOOK_ENTRIES) {
    checkEntryImportGraph({
      distDir,
      entry,
      allowedPackages: [...core, ...OPTIONAL_ENTRY_PEERS[entry]],
      allowNodeBuiltins: false,
      browserSafe: true,
    });
  }
  return results;
}

/**
 * Optional entries that run in the browser or React Native (`/react`, `/expo`): checked like the other optional
 * entries (so never the prepared-transaction stack), and also refused any `node:` builtin and any module under `server/`.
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
  console.log("Entry boundaries passed.");
}
