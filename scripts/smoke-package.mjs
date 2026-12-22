import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { STUBBED_PEERS, stubSource } from "./api-snapshot.mjs";
import {
  ALLOWED_CORE_DEPENDENCIES,
  CORE_ENTRIES,
  OPTIONAL_ENTRY_PEERS,
  STRUCTURAL_PEERS,
  TYPE_ONLY_PEER_ENTRIES,
} from "./check-entry-boundaries.mjs";

const packageRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const pkg = JSON.parse(readFileSync(join(packageRoot, "package.json"), "utf8"));
const OPTIONAL_PEERS = [
  ...Object.values(OPTIONAL_ENTRY_PEERS).flat(),
  ...STRUCTURAL_PEERS,
];
/**
 * Every package the installed production tree may hold: the core dependencies and what `@fairmint/canton-protocol`
 * depends on (`@noble/curves` for Ed25519 verification without WebCrypto, `@canton-network/core-tx-hashing` and
 * `core-ledger-proto` for its `/transaction` entry, and their protobuf runtime).
 */
const PRODUCTION_TREE_PACKAGES = Object.freeze([
  ...ALLOWED_CORE_DEPENDENCIES,
  "@noble/curves",
  "@canton-network/core-ledger-proto",
  "@canton-network/core-tx-hashing",
  "@protobuf-ts/runtime",
  "@protobuf-ts/runtime-rpc",
]);
/** What each optional entry exports, checked once its peer is installed. */
const OPTIONAL_ENTRY_EXPORTS = {
  "privy-node": [
    "privyServerWallets",
    "verifyPrivyRequest",
    "verifyPrivyWebhook",
    "createPrivyCantonSigner",
    "privyNodeAuthorizationKey",
  ],
  react: ["useCantonPrivy", "useConfirmQueue"],
  expo: ["useCantonPrivy", "useConfirmQueue", "installCantonPrivyExpoCrypto"],
};
/** Extra checks an optional entry's smoke script runs once it loaded. */
const OPTIONAL_ENTRY_CHECKS = {
  expo: [
    "// React Native: crypto without subtle. The installer fills SHA-256 only (canton-protocol verifies Ed25519 without",
    "// WebCrypto) and is idempotent.",
    "const getRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);",
    'Object.defineProperty(globalThis, "crypto", { value: { getRandomValues }, configurable: true, writable: true });',
    "const first = module.installCantonPrivyExpoCrypto();",
    'if (first.digest !== "installed" || "ed25519" in first || "importKey" in globalThis.crypto.subtle || "verify" in globalThis.crypto.subtle) throw new Error(`installCantonPrivyExpoCrypto: ${JSON.stringify(first)}`);',
    "const second = module.installCantonPrivyExpoCrypto();",
    'if (second.digest !== "present") throw new Error("installCantonPrivyExpoCrypto is not idempotent.");',
    'const abc = Buffer.from(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode("abc"))).toString("hex");',
    'if (abc !== "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") throw new Error("SHA-256 is wrong.");',
  ],
};
/**
 * The runtime exports each JavaScript entry must have, exactly: the names in `api/<entry>.api.md` (written by
 * `npm run api:update`). A new, renamed or missing export fails the smoke test until the snapshot says so.
 */
function snapshotRuntimeExports() {
  const result = {};
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    if (typeof target === "string" || !target.default) continue;
    const entry = subpath === "." ? "index" : subpath.replace(/^\.\//, "");
    const file = join(packageRoot, "api", `${entry}.api.md`);
    if (!existsSync(file)) {
      throw new Error(`No API snapshot for ${subpath}: expected ${file}.`);
    }
    const section = /## Runtime exports \(\d+\)\n([\s\S]*?)(?:\n## |$)/.exec(
      readFileSync(file, "utf8"),
    );
    result[entry] = [...(section?.[1] ?? "").matchAll(/^- `([^`]+)` \(/gm)]
      .map((match) => match[1])
      .sort();
  }
  return result;
}
const SNAPSHOT_EXPORTS = snapshotRuntimeExports();
/** Source of a check that `module`'s own export names equal the snapshot's, naming what differs. */
const EXACT_EXPORTS_CHECK = [
  "function assertExactExports(entry, module, snapshot) {",
  "  const actual = Object.keys(module).sort();",
  "  const missing = snapshot.filter((name) => !actual.includes(name));",
  "  const extra = actual.filter((name) => !snapshot.includes(name));",
  "  if (missing.length > 0 || extra.length > 0) {",
  "    throw new Error(`/${entry} exports differ from api/: missing [${missing.join(', ')}], unexpected [${extra.join(', ')}]. Run npm run api:update if the change is intended.`);",
  "  }",
  "}",
];
/** Source of a CommonJS script that `require()`s each entry and checks its exports. */
function requireSmokeSource(entries) {
  return [
    ...EXACT_EXPORTS_CHECK,
    ...entries.map((entry) => {
      const specifier = entry === "index" ? pkg.name : `${pkg.name}/${entry}`;
      return `assertExactExports(${JSON.stringify(entry)}, require(${JSON.stringify(specifier)}), ${JSON.stringify(SNAPSHOT_EXPORTS[entry])});`;
    }),
    "",
  ].join("\n");
}
const packOutput = execFileSync("npm", ["pack", "--json", "--silent"], {
  cwd: packageRoot,
  encoding: "utf8",
});
const jsonStart = packOutput.indexOf("[");
if (jsonStart === -1) {
  throw new Error("npm pack did not return JSON output.");
}
const [{ filename }] = JSON.parse(packOutput.slice(jsonStart));
const tarballPath = join(packageRoot, filename);
const smokeDir = mkdtempSync(join(tmpdir(), "canton-privy-sdk-smoke-"));

try {
  execFileSync("npm", ["init", "-y"], { cwd: smokeDir, stdio: "ignore" });
  execFileSync("npm", ["install", "--package-lock=false", tarballPath], {
    cwd: smokeDir,
    stdio: "inherit",
  });

  // The core installs without a Canton client: no optional peer is installed, and the production tree holds only the
  // core dependencies (and what they depend on).
  for (const peer of OPTIONAL_PEERS) {
    if (existsSync(join(smokeDir, "node_modules", peer))) {
      throw new Error(`Installing the package alone installed ${peer}.`);
    }
  }
  const tree = npmLsTree(smokeDir);
  const sdk = tree.dependencies?.["@fairmint/canton-privy-sdk"];
  const direct = Object.keys(sdk?.dependencies ?? {})
    .filter((name) => !OPTIONAL_PEERS.includes(name))
    .sort();
  const allowed = Object.keys(pkg.dependencies ?? {}).sort();
  if (JSON.stringify(direct) !== JSON.stringify(allowed)) {
    throw new Error(
      `@fairmint/canton-privy-sdk installs ${direct.join(", ")}; expected ${allowed.join(", ")}.`,
    );
  }
  for (const name of allowed) {
    if (!ALLOWED_CORE_DEPENDENCIES.includes(name)) {
      throw new Error(`${name} is not an allowed core dependency.`);
    }
  }
  // The whole production tree: canton-protocol, what it depends on, @noble/hashes and zod, nothing else; and one
  // version of @noble/hashes, canton-protocol's pin (this package pins the same for its synchronous SHA-256). Walk the
  // whole tree, not the SDK's subtree: npm lists a package's dependencies once, under its first occurrence.
  const productionPackages = new Set([...walkTree(tree)].map(([name]) => name));
  const unexpected = [...productionPackages].filter(
    (name) =>
      name !== pkg.name &&
      !OPTIONAL_PEERS.includes(name) &&
      !PRODUCTION_TREE_PACKAGES.includes(name),
  );
  if (unexpected.length > 0) {
    throw new Error(
      `The production tree holds ${unexpected.sort().join(", ")}, outside ${PRODUCTION_TREE_PACKAGES.join(", ")}.`,
    );
  }
  // One version each of @noble/hashes (this package pins canton-protocol's) and @canton-network/core-ledger-proto
  // (canton-protocol's own, which both hashes and decodes the transaction).
  for (const name of ["@noble/hashes", "@canton-network/core-ledger-proto"]) {
    const versions = new Set(
      [...walkTree(tree)]
        .filter(
          ([installed, node]) =>
            installed === name && typeof node.version === "string",
        )
        .map(([, node]) => node.version),
    );
    // @noble/hashes is ours to pin; core-ledger-proto is canton-protocol's, at whatever version it pins.
    const pinned = pkg.dependencies[name];
    if (
      versions.size !== 1 ||
      (pinned !== undefined && !versions.has(pinned))
    ) {
      throw new Error(
        `Expected one ${name}${pinned === undefined ? "" : ` at ${pinned}`}; found ${[...versions].join(", ") || "none"}.`,
      );
    }
  }
  const installedPeers = [...walkTree(tree)].filter(
    ([name, node]) =>
      OPTIONAL_PEERS.includes(name) && typeof node.version === "string",
  );
  if (installedPeers.length > 0) {
    throw new Error(
      `The production tree holds ${installedPeers.map(([name]) => name).join(", ")}.`,
    );
  }

  writeFileSync(
    join(smokeDir, "smoke.mjs"),
    [
      'import * as root from "@fairmint/canton-privy-sdk";',
      'import * as browser from "@fairmint/canton-privy-sdk/browser";',
      'import * as server from "@fairmint/canton-privy-sdk/server";',
      "",
      "const expected = {",
      "  root: [",
      '    "CANTON_PRIVY_SDK_VERSION",',
      '    "DEFAULT_PREPARED_TTL_MS",',
      '    "PROTOCOL_VERSION",',
      '    "CIP103_ERROR_CODES",',
      '    "CantonProviderError",',
      '    "CantonPrivyError",',
      '    "CANTON_PRIVY_ERROR_CODES",',
      '    "CANTON_PRIVY_ERROR_PHASES",',
      '    "CANTON_PRIVY_ERROR_CATEGORIES",',
      '    "CANTON_PRIVY_ERROR_OUTCOMES",',
      '    "describeCantonPrivySigningIntent",',
      '    "parseCantonTokenCommand",',
      '    "DEFAULT_TOKEN_ACTIONS",',
      '    "isCantonPrivyProvider",',
      '    "isCantonPrivyUserRejection",',
      '    "privyCantonWalletPublicKeyDer",',
      "  ],",
      "  browser: [",
      '    "connectCantonPrivy",',
      '    "userWallet",',
      '    "createCantonPrivyProvider",',
      '    "createCantonPrivyFetchTransport",',
      '    "listCantonPrivyParties",',
      '    "onboardCantonPrivyParty",',
      '    "createCantonPrivySession",',
      '    "createCantonPrivyConfirmQueue",',
      '    "createPrivyIdentityTokenReader",',
      '    "verifyCantonPrivyOrganizationTicket",',
      '    "validateCantonPrivyPartyHint",',
      '    "cantonPrivyPartyChoices",',
      '    "preferredCantonPrivyParty",',
      '    "cantonPrivyCreatePartyBlocker",',
      "  ],",
      "  server: [",
      '    "TOKEN_WALLET_ACTIONS",',
      '    "allowChoices",',
      '    "tokenStandardPolicy",',
      '    "assertPrivyIdentityLinkedCantonKey",',
      '    "cantonPrivyRpcHttpStatus",',
      '    "createInMemoryCantonPrivyReplayStore",',
      '    "findPrivyIdentityLinkedCantonKey",',
      '    "createCantonPrivyServer",',
      '    "createLedgerApiFetch",',
      '    "isCantonLedgerPortError",',
      '    "createInMemoryCantonPrivyRateLimiter",',
      "  ],",
      "};",
      "const removed = {",
      "  root: [",
      '    "cantonEd25519SigningRequestSchema",',
      '    "validateCantonSigningRequest",',
      '    "describeCantonPrivyCip103Request",',
      '    "cantonPrivyOperationReceiptSchema",',
      '    "cantonPrivyPreparedOperationSchema",',
      '    "parseCantonPrivyOperationReceipt",',
      '    "parseCantonPrivyPreparedOperation",',
      '    "solanaAddressToEd25519PublicKeyDer",',
      '    "ed25519PublicKeyDerToSolanaAddress",',
      '    "ed25519PublicKeyDerToStellarAddress",',
      '    "deriveCantonPrivyPartyHint",',
      "    // @fairmint/canton-protocol/party's fingerprintEd25519PublicKey and encodeCantonPublicKey (was normalizeEd25519PublicKeyForCanton).",
      '    "deriveCantonEd25519PublicKeyFingerprint",',
      '    "normalizeEd25519PublicKeyForCanton",',
      "    // @fairmint/canton-protocol/signature's verifyCantonHashSignature.",
      '    "verifyCantonEd25519Signature",',
      "    // Renamed in 0.2: the standard CIP-0103 names and the provider error.",
      '    "CANTON_PRIVY_CIP103_ERROR_CODES",',
      '    "CantonPrivyCip103Error",',
      '    "CANTON_PRIVY_TOKEN_WALLET_ACTIONS",',
      '    "parseCantonPrivyTokenWalletCommand",',
      "    // Cut in 0.2: byte encoders, tuning constants, the party-ID and key helpers, and the party picker (now /browser).",
      '    "bytesToBase64",',
      '    "base64ToBytes",',
      '    "hexToBytes",',
      '    "deriveCantonPrivyPartyId",',
      '    "normalizePrivySignatureBytes",',
      '    "privyCantonPublicKeyToBase64",',
      '    "CANTON_PRIVY_MAX_PREPARED_TTL_MS",',
      '    "CANTON_PRIVY_CIP103_MAX_REASON_LENGTH",',
      '    "CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH",',
      '    "CANTON_PRIVY_DEFAULT_PARTY_HINT",',
      '    "CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH",',
      '    "validateCantonPrivyPartyHint",',
      '    "cantonPrivyPartyChoices",',
      "  ],",
      "  browser: [",
      '    "createPrivyBrowserCantonSigner",',
      '    "createCantonPrivyBrowserClient",',
      '    "createCantonPrivyCip103FetchClient",',
      "    // Renamed in 0.2: the one RPC protocol, the transport and the user wallet.",
      '    "createCantonPrivyFetchClient",',
      '    "createCantonPrivyCip103Provider",',
      '    "createCantonPrivyUserSignedWallet",',
      '    "hasLinkedCantonEmbeddedWallet",',
      '    "describeCantonPrivyCip103Request",',
      '    "CantonProviderError",',
      '    "isPrivyEmbeddedWallet",',
      '    "pickPrivySolanaWallet",',
      '    "hasLinkedSolanaEmbeddedWallet",',
      '    "cantonPrivyApprovalState",',
      "    // One way to find and build the user wallet in 1.0: userWallet.",
      '    "isPrivyCantonEmbeddedWallet",',
      '    "pickPrivyCantonWallet",',
      '    "privyCantonEmbeddedWallets",',
      '    "hasLinkedPrivyCantonEmbeddedWallet",',
      '    "createCantonPrivyUserWallet",',
      "  ],",
      "  server: [",
      '    "ensurePrivyManagedCantonSigner",',
      '    "createCantonPrivyOperationIssuer",',
      '    "assertPrivyIdentityLinkedSolanaKey",',
      '    "findPrivyIdentityLinkedSolanaKey",',
      "    // Renamed in 0.2: one backend, one token-wallet action map.",
      '    "createCantonPrivyCip103Backend",',
      '    "CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES",',
      '    "CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES",',
      "    // Cut in 0.2: tuning constants.",
      '    "CANTON_PRIVY_CIP103_CLOCK_SKEW_MS",',
      '    "CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS",',
      '    "CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS",',
      '    "CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS",',
      '    "CANTON_PRIVY_ORGANIZATION_SIGNERS_MAX_TTL_MS",',
      "    // One server constructor in 0.2: the backend and the server-side wallets are reached through it.",
      '    "createCantonPrivyBackend",',
      '    "createCantonPrivyProvider",',
      '    "onboardCantonPrivyParty",',
      '    "proposeCantonPrivyOrganizationTransaction",',
      '    "approveCantonPrivyOrganizationTransaction",',
      '    "resumeCantonPrivyOrganizationTransaction",',
      '    "rejectCantonPrivyOrganizationTransaction",',
      '    "createCantonPrivyOrganizationWallet",',
      '    "proposeCantonPrivyOrganizationParty",',
      '    "approveCantonPrivyOrganizationParty",',
      '    "resumeCantonPrivyOrganizationParty",',
      '    "rejectCantonPrivyOrganizationParty",',
      '    "proposeCantonPrivyOrganizationSigners",',
      "    // Removed in 1.0: a ledger client is passed in as ledgerApi; the server builds its own ports.",
      '    "createNodeSdkCantonPrivyServer",',
      '    "createNodeSdkLedgerPort",',
      '    "createNodeSdkPartyPort",',
      "  ],",
      "};",
      ...EXACT_EXPORTS_CHECK,
      `const snapshots = ${JSON.stringify(SNAPSHOT_EXPORTS)};`,
      "assertExactExports('index', root, snapshots.index);",
      "assertExactExports('browser', browser, snapshots.browser);",
      "assertExactExports('server', server, snapshots.server);",
      "const modules = { root, browser, server };",
      "for (const [entry, names] of Object.entries(expected)) {",
      "  for (const name of names) {",
      "    if (modules[entry][name] === undefined) throw new Error(`Missing ${entry} export ${name}.`);",
      "  }",
      "}",
      "for (const [entry, names] of Object.entries(removed)) {",
      "  for (const name of names) {",
      "    if (name in modules[entry]) throw new Error(`Removed ${entry} export ${name} is still exported.`);",
      "  }",
      "}",
      'const { readFileSync } = await import("node:fs");',
      'const installed = JSON.parse(readFileSync("node_modules/@fairmint/canton-privy-sdk/package.json", "utf8"));',
      'if (root.CANTON_PRIVY_SDK_VERSION !== installed.version) throw new Error("CANTON_PRIVY_SDK_VERSION does not match package.json.");',
      "// The organization-ticket check loads the prepared-transaction stack: the browser entry only, never the root.",
      'if ("verifyCantonPrivyOrganizationTicket" in root) throw new Error("The root exports verifyCantonPrivyOrganizationTicket.");',
      "",
      "// The browser entry refuses a server wallet: it is server-only.",
      "const refused = await browser",
      '  .createCantonPrivyProvider({ wallet: { kind: "server" } })',
      "  .then(",
      "    () => null,",
      "    (error) => error,",
      "  );",
      'if (refused?.code !== "WALLET_KIND_UNSUPPORTED") throw new Error(`Expected WALLET_KIND_UNSUPPORTED, got ${String(refused?.code)}.`);',
      "",
      "// Without its optional peer, an optional entry fails to load, naming the peer; a type-only entry loads and works.",
      `const optional = ${JSON.stringify(OPTIONAL_ENTRY_PEERS)};`,
      `const typeOnly = ${JSON.stringify(TYPE_ONLY_PEER_ENTRIES)};`,
      "for (const [entry, peers] of Object.entries(optional)) {",
      "  if (typeOnly.includes(entry)) continue;",
      "  const error = await import(`@fairmint/canton-privy-sdk/${entry}`).then(",
      "    () => null,",
      "    (caught) => caught,",
      "  );",
      '  if (error?.code !== "ERR_MODULE_NOT_FOUND" || !peers.some((peer) => String(error.message).includes(peer))) {',
      '    throw new Error(`Expected /${entry} to fail with ERR_MODULE_NOT_FOUND naming ${peers.join(", ")}, got ${String(error?.code)}: ${String(error?.message)}`);',
      "  }",
      "}",
      'const privyNode = await import("@fairmint/canton-privy-sdk/privy-node");',
      `for (const name of ${JSON.stringify(OPTIONAL_ENTRY_EXPORTS["privy-node"])}) {`,
      '  if (typeof privyNode[name] !== "function") throw new Error(`Missing privy-node export ${name}.`);',
      "}",
      'const { generateKeyPairSync } = await import("node:crypto");',
      'const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });',
      'const privateKey = pair.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64");',
      'const spki = pair.publicKey.export({ format: "der", type: "spki" }).toString("base64");',
      'const authorizationKey = await privyNode.privyNodeAuthorizationKey({ keyRef: "k", privateKey });',
      'if (authorizationKey.keyRef !== "k" || authorizationKey.publicKeyDer !== spki) throw new Error("privyNodeAuthorizationKey derived the wrong public key.");',
      "let invalid = null;",
      "try {",
      "  privyNode.privyServerWallets({}, {});",
      "} catch (error) {",
      "  invalid = error;",
      "}",
      'if (invalid?.code !== "AUTHORIZATION_KEY_UNAVAILABLE") throw new Error(`Expected AUTHORIZATION_KEY_UNAVAILABLE, got ${String(invalid?.code)}.`);',
      "",
    ].join("\n"),
  );
  execFileSync("node", ["smoke.mjs"], { cwd: smokeDir, stdio: "inherit" });

  // A CommonJS server loads the same ES modules with require() (Node 22.12 or later). It needs the `default` export
  // condition, and no top-level await anywhere in the entry's graph.
  writeFileSync(
    join(smokeDir, "smoke.cjs"),
    requireSmokeSource([...CORE_ENTRIES, ...TYPE_ONLY_PEER_ENTRIES]),
  );
  execFileSync("node", ["smoke.cjs"], { cwd: smokeDir, stdio: "inherit" });

  // A React Server Components bundler reads the directive from the built entry: it must be the first statement.
  const reactEntry = readFileSync(
    join(smokeDir, "node_modules", ...pkg.name.split("/"), "dist", "react.js"),
    "utf8",
  );
  if (!/^(?:\s|\/\*[\s\S]*?\*\/|\/\/.*\n)*"use client";/.test(reactEntry)) {
    throw new Error('dist/react.js does not start with "use client".');
  }

  // With its peer installed (at the devDependency pin), each optional entry loads and exports its API.
  for (const [entry, peers] of Object.entries(OPTIONAL_ENTRY_PEERS)) {
    execFileSync(
      "npm",
      [
        "install",
        "--package-lock=false",
        "--no-save",
        tarballPath,
        ...peers
          .filter((peer) => !(peer in STUBBED_PEERS))
          .map((peer) => `${peer}@${pkg.devDependencies[peer]}`),
      ],
      { cwd: smokeDir, stdio: "inherit" },
    );
    for (const peer of peers.filter((name) => name in STUBBED_PEERS)) {
      writeStubPackage(smokeDir, peer, STUBBED_PEERS[peer]);
    }
    const script = `smoke-${entry}.mjs`;
    writeFileSync(
      join(smokeDir, script),
      [
        ...EXACT_EXPORTS_CHECK,
        `const module = await import("@fairmint/canton-privy-sdk/${entry}");`,
        `assertExactExports(${JSON.stringify(entry)}, module, ${JSON.stringify(SNAPSHOT_EXPORTS[entry])});`,
        `for (const name of ${JSON.stringify(OPTIONAL_ENTRY_EXPORTS[entry] ?? [])}) {`,
        `  if (typeof module[name] !== "function") throw new Error(\`Missing ${entry} export \${name}.\`);`,
        "}",
        ...(OPTIONAL_ENTRY_CHECKS[entry] ?? []),
        "",
      ].join("\n"),
    );
    // A fresh process: the failed import above is cached in the first one.
    execFileSync("node", [script], { cwd: smokeDir, stdio: "inherit" });
    const requireScript = `smoke-${entry}.cjs`;
    writeFileSync(join(smokeDir, requireScript), requireSmokeSource([entry]));
    execFileSync("node", [requireScript], { cwd: smokeDir, stdio: "inherit" });
  }
  console.log(`Package smoke passed for ${filename}`);
} finally {
  rmSync(smokeDir, { force: true, recursive: true });
  rmSync(tarballPath, { force: true });
}

/** Writes a stub of `name` into `cwd`'s node_modules: each subpath an ES module of {@link stubSource}. */
function writeStubPackage(cwd, name, subpaths) {
  const dir = join(cwd, "node_modules", ...name.split("/"));
  rmSync(dir, { force: true, recursive: true });
  mkdirSync(dir, { recursive: true });
  const exports = {};
  for (const subpath of Object.keys(subpaths)) {
    const file = `${subpath === "." ? "index" : subpath.slice(2)}.js`;
    exports[subpath] = `./${file}`;
    writeFileSync(
      join(dir, file),
      stubSource(subpath === "." ? name : `${name}${subpath.slice(1)}`),
    );
  }
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name, version: "0.0.0-stub", type: "module", exports }),
  );
}

/** `npm ls --omit=dev --all --json` of `cwd`; npm exits non-zero on tree problems but still prints the tree. */
function npmLsTree(cwd) {
  let output;
  try {
    output = execFileSync("npm", ["ls", "--omit=dev", "--all", "--json"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    output = error.stdout;
  }
  return JSON.parse(output);
}

function* walkTree(node) {
  for (const [name, child] of Object.entries(node.dependencies ?? {})) {
    yield [name, child];
    yield* walkTree(child);
  }
}
