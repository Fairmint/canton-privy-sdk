import assert from "node:assert/strict";
import test from "node:test";

import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ALLOWED_CORE_DEPENDENCIES,
  SERVER_ONLY_DEPENDENCIES,
  allowedPackagesFor,
  assertDependencyPolicy,
  assertNoOptionalEntryImport,
  assertSafeEntrySource,
  checkBuiltEntryBoundaries,
  checkEntryImportGraph,
  checkTypeOnlyEntry,
  collectSpecifiers,
  packageNameOf,
} from "./check-entry-boundaries.mjs";

test("accepts browser-safe entry source", () => {
  assert.doesNotThrow(() =>
    assertSafeEntrySource("browser", 'import { sha256 } from "@noble/hashes";'),
  );
});

for (const [name, source] of [
  ["named Node import", 'import { readFile } from "node:fs";'],
  ["side-effect Node import", 'import "node:fs";'],
  ["dynamic Node import", 'await import("node:crypto");'],
  ["named server import", 'import { signer } from "./server.js";'],
  ["side-effect server import", 'import "./server.js";'],
  ["dynamic server import", 'await import("./server.js");'],
  ["parent-relative server import", 'import { issuer } from "../server.js";'],
  ["deeper server import", "export * from '../../server.js';"],
  ["server dir import", 'import "./server/handler.js";'],
  [
    "parent server dir import",
    'import { createCantonPrivyServer } from "../server/handler.js";',
  ],
]) {
  test(`rejects ${name}`, () => {
    assert.throws(
      () => assertSafeEntrySource("browser", source),
      /browser entry contains forbidden server code/u,
    );
  });
}

for (const identifier of [
  "authorizationKey",
  "authorizationPrivateKey",
  "authorizationKeyRef",
  "rawSign",
  "resolveManagedWallet",
]) {
  test(`rejects server-only identifier ${identifier}`, () => {
    assert.throws(
      () => assertSafeEntrySource("root", `const value = ${identifier};`),
      /root entry contains forbidden server code/u,
    );
  });
}

for (const label of ["root", "browser", "internal/provider.js"]) {
  test(`rejects managed-wallet code in ${label}`, () => {
    for (const source of [
      "const ref = wallet.authorizationKey.keyRef;",
      "await privy.rawSign(input);",
      "await resolveManagedWallet(spec, { allowCreate: true });",
    ]) {
      assert.throws(
        () => assertSafeEntrySource(label, source),
        /entry contains forbidden server code/u,
      );
    }
  });
}

test("accepts the built provider core", (context) => {
  let source;
  try {
    source = readFileSync(
      new URL("../dist/internal/provider.js", import.meta.url),
      "utf8",
    );
  } catch {
    context.skip("dist/internal/provider.js is not built");
    return;
  }
  assert.doesNotThrow(() =>
    assertSafeEntrySource("internal/provider.js", source),
  );
});

// The core depends on no Canton client: node-sdk and the optional ./node-sdk entry, as import specifiers.
for (const label of ["root", "browser", "internal/provider.js"]) {
  for (const [name, source] of [
    [
      "node-sdk subpath import",
      'import { readPartyNamespace } from "@fairmint/canton-node-sdk/external-parties";',
    ],
    [
      "node-sdk side-effect import",
      'import "@fairmint/canton-node-sdk/external-parties";',
    ],
    ["node-sdk dynamic import", 'await import("@fairmint/canton-node-sdk");'],
    ["node-sdk entry re-export", 'export * from "./node-sdk.js";'],
    [
      "node-sdk module import",
      'import { createNodeSdkPartyLedger } from "../node-sdk/party-ledger.js";',
    ],
  ]) {
    test(`rejects ${name} in ${label}`, () => {
      assert.throws(
        () => assertSafeEntrySource(label, source),
        /imports an optional entry or its peer/u,
      );
    });
  }
}

test("accepts canton-protocol, the hashing library, zod and a string naming node-sdk", () => {
  assert.doesNotThrow(() =>
    assertSafeEntrySource(
      "root",
      [
        'import { buildExternalPartyId } from "@fairmint/canton-protocol/party";',
        'import { sha256 } from "@noble/hashes/sha2.js";',
        'import { z } from "zod";',
        'const BRAND = Symbol.for("@fairmint/canton-node-sdk/ExternalPartyError");',
        "/** Structurally `@fairmint/canton-node-sdk`'s client. */",
        'import { x } from "./node-sdkish.js";',
      ].join("\n"),
    ),
  );
});

test("collects static, side-effect, dynamic and type-reference specifiers", () => {
  assert.deepEqual(
    collectSpecifiers(
      [
        'import { a,\n  b } from "./a.js";',
        'export * from "../b.js";',
        "export { c } from './c.js';",
        'import "side";',
        'const d = await import("dynamic");',
        'type E = import("./e.js").E;',
        'import type { F } from "@scope/f/sub";',
      ].join("\n"),
    ).sort(),
    [
      "../b.js",
      "./a.js",
      "./c.js",
      "./e.js",
      "@scope/f/sub",
      "dynamic",
      "side",
    ],
  );
  assert.equal(packageNameOf("@scope/name/sub/path.js"), "@scope/name");
  assert.equal(packageNameOf("zod/v4"), "zod");
});

function writeFixture(files) {
  const dir = mkdtempSync(join(tmpdir(), "privy-sdk-boundaries-"));
  for (const [path, source] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), source);
  }
  return dir;
}

test("the import graph walker rejects a core entry that reaches node-sdk transitively", () => {
  const dir = writeFixture({
    "server.js": 'export { x } from "./x.js";',
    "server.d.ts": 'export { x } from "./x.js";',
    "x.js":
      'import { y } from "@fairmint/canton-node-sdk";\nexport const x = y;',
    "x.d.ts": "export declare const x: number;",
  });
  try {
    assert.throws(
      () =>
        checkEntryImportGraph({
          distDir: dir,
          entry: "server",
          allowedPackages: ALLOWED_CORE_DEPENDENCIES,
        }),
      /server entry imports @fairmint\/canton-node-sdk/u,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the import graph walker rejects a type reference to a package outside the allowed set", () => {
  const dir = writeFixture({
    "index.js": "export const a = 1;",
    "index.d.ts":
      'export declare const a: import("@fairmint/canton-node-sdk").Client;',
  });
  try {
    assert.throws(
      () =>
        checkEntryImportGraph({
          distDir: dir,
          entry: "index",
          allowedPackages: ALLOWED_CORE_DEPENDENCIES,
        }),
      /index entry imports @fairmint\/canton-node-sdk/u,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the import graph walker rejects a core entry that reaches the node-sdk entry's modules", () => {
  const dir = writeFixture({
    "server.js": 'export { p } from "./node-sdk/party-ledger.js";',
    "server.d.ts": "export {};",
    "node-sdk/party-ledger.js": "export const p = 1;",
  });
  try {
    assert.throws(
      () =>
        checkEntryImportGraph({
          distDir: dir,
          entry: "server",
          allowedPackages: ALLOWED_CORE_DEPENDENCIES,
        }),
      /server entry reaches the optional entry module node-sdk\/party-ledger\.js/u,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const entry of ["index", "browser"]) {
  for (const name of SERVER_ONLY_DEPENDENCIES) {
    test(`the import graph walker rejects ${name} reached from the ${entry} entry`, () => {
      const dir = writeFixture({
        [`${entry}.js`]: 'export { p } from "./internal/provider.js";',
        [`${entry}.d.ts`]: "export {};",
        "internal/provider.js": `import { x } from "${name}";\nexport const p = x;`,
      });
      try {
        assert.throws(
          () =>
            checkEntryImportGraph({
              distDir: dir,
              entry,
              allowedPackages: allowedPackagesFor(
                entry,
                ALLOWED_CORE_DEPENDENCIES,
              ),
            }),
          new RegExp(`${entry} entry imports ${name.replace("/", "\\/")}`, "u"),
        );
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
}

test("the server entry may load the server-only dependencies", () => {
  const dir = writeFixture({
    "server.js":
      'import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";\nimport { PreparedTransaction } from "@canton-network/core-ledger-proto";',
    "server.d.ts": "export {};",
  });
  try {
    assert.deepEqual(
      checkEntryImportGraph({
        distDir: dir,
        entry: "server",
        allowedPackages: allowedPackagesFor(
          "server",
          ALLOWED_CORE_DEPENDENCIES,
        ),
      }).packages,
      ["@canton-network/core-ledger-proto", "@canton-network/core-tx-hashing"],
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the import graph walker accepts the optional entry with its peer", () => {
  const dir = writeFixture({
    "node-sdk.js":
      'export * from "./node-sdk/party-ledger.js";\nimport "./server.js";',
    "node-sdk.d.ts": 'export * from "./node-sdk/party-ledger.js";',
    "node-sdk/party-ledger.js":
      'import { d } from "@fairmint/canton-node-sdk/external-parties";\nimport { sha256 } from "@noble/hashes/sha2.js";',
    "node-sdk/party-ledger.d.ts": "export {};",
    "server.js": 'import { z } from "zod";',
  });
  try {
    assert.deepEqual(
      checkEntryImportGraph({
        distDir: dir,
        entry: "node-sdk",
        allowedPackages: [
          ...ALLOWED_CORE_DEPENDENCIES,
          "@fairmint/canton-node-sdk",
        ],
      }).packages,
      ["@fairmint/canton-node-sdk", "@noble/hashes", "zod"],
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const goodPackage = () => ({
  dependencies: {
    "@canton-network/core-ledger-proto": "1.17.0",
    "@canton-network/core-tx-hashing": "1.2.0",
    "@fairmint/canton-protocol": "0.1.0",
    "@noble/hashes": "2.4.0",
    zod: "4.6.7",
  },
  peerDependencies: {
    "@fairmint/canton-node-sdk": ">=0.0.297 <0.1.0",
    "@privy-io/node": ">=0.42.0 <0.43.0",
    "@privy-io/react-auth": ">=3.51.4 <4",
  },
  peerDependenciesMeta: {
    "@fairmint/canton-node-sdk": { optional: true },
    "@privy-io/node": { optional: true },
    "@privy-io/react-auth": { optional: true },
  },
  devDependencies: {
    "@fairmint/canton-node-sdk": "0.0.297",
    "@privy-io/node": "0.42.0",
    "@privy-io/react-auth": "3.52.1",
  },
  exports: { "./node-sdk": {}, "./privy-node": {} },
});

test("the dependency policy accepts the core dependencies and an optional node-sdk peer", () => {
  assert.doesNotThrow(() => assertDependencyPolicy(goodPackage()));
});

for (const [name, mutate, pattern] of [
  [
    "node-sdk as a dependency",
    (pkg) => {
      pkg.dependencies["@fairmint/canton-node-sdk"] = "0.0.297";
    },
    /dependencies must hold only/u,
  ],
  [
    "another runtime dependency",
    (pkg) => {
      pkg.dependencies["left-pad"] = "1.0.0";
    },
    /found left-pad/u,
  ],
  [
    "a non-optional node-sdk peer",
    (pkg) => {
      delete pkg.peerDependenciesMeta;
    },
    /must be an optional peer dependency/u,
  ],
  [
    "no node-sdk peer",
    (pkg) => {
      delete pkg.peerDependencies;
    },
    /must be a peer dependency/u,
  ],
  [
    "no node-sdk devDependency",
    (pkg) => {
      delete pkg.devDependencies;
    },
    /must be a devDependency/u,
  ],
  [
    "@privy-io/node as a dependency",
    (pkg) => {
      pkg.dependencies["@privy-io/node"] = "0.42.0";
    },
    /dependencies must hold only/u,
  ],
  [
    "a non-optional @privy-io/node peer",
    (pkg) => {
      delete pkg.peerDependenciesMeta["@privy-io/node"];
    },
    /@privy-io\/node must be an optional peer dependency/u,
  ],
  [
    "no @privy-io/node devDependency",
    (pkg) => {
      delete pkg.devDependencies["@privy-io/node"];
    },
    /@privy-io\/node must be a devDependency/u,
  ],
  [
    "@privy-io/react-auth as a dependency",
    (pkg) => {
      pkg.dependencies["@privy-io/react-auth"] = "3.52.1";
    },
    /dependencies must hold only/u,
  ],
  [
    "a non-optional @privy-io/react-auth peer",
    (pkg) => {
      delete pkg.peerDependenciesMeta["@privy-io/react-auth"];
    },
    /@privy-io\/react-auth must be an optional peer dependency/u,
  ],
  [
    "no @privy-io/react-auth peer",
    (pkg) => {
      delete pkg.peerDependencies["@privy-io/react-auth"];
    },
    /@privy-io\/react-auth must be a peer dependency/u,
  ],
  [
    "no @privy-io/react-auth devDependency",
    (pkg) => {
      delete pkg.devDependencies["@privy-io/react-auth"];
    },
    /@privy-io\/react-auth must be a devDependency/u,
  ],
  [
    "no ./privy-node export",
    (pkg) => {
      delete pkg.exports["./privy-node"];
    },
    /must export \.\/privy-node/u,
  ],
  [
    "no ./node-sdk export",
    (pkg) => {
      delete pkg.exports;
    },
    /must export \.\/node-sdk/u,
  ],
]) {
  test(`the dependency policy refuses ${name}`, () => {
    const pkg = goodPackage();
    mutate(pkg);
    assert.throws(() => assertDependencyPolicy(pkg), pattern);
  });
}

test("the built entries pass the graph and dependency checks", (context) => {
  try {
    readFileSync(new URL("../dist/node-sdk.js", import.meta.url), "utf8");
  } catch {
    context.skip("dist is not built");
    return;
  }
  const results = checkBuiltEntryBoundaries();
  for (const entry of ["index", "browser", "server"]) {
    assert.ok(
      !results[entry].packages.includes("@fairmint/canton-node-sdk"),
      entry,
    );
  }
  assert.ok(results["node-sdk"].packages.includes("@fairmint/canton-node-sdk"));
  // Only the server entry loads the prepared-transaction hashing and its protobuf runtime.
  for (const name of SERVER_ONLY_DEPENDENCIES) {
    assert.ok(results.server.packages.includes(name), name);
    for (const entry of ["index", "browser"]) {
      assert.ok(!results[entry].packages.includes(name), `${entry}: ${name}`);
    }
  }
  for (const entry of ["index", "browser", "server", "node-sdk"]) {
    assert.ok(!results[entry].packages.includes("@privy-io/node"), entry);
  }
  // Its declarations name the peer's types; its JavaScript does not import it.
  assert.ok(results["privy-node"].packages.includes("@privy-io/node"));
  const runtime = checkTypeOnlyEntry({
    distDir: fileURLToPath(new URL("../dist/", import.meta.url)),
    entry: "privy-node",
    allowedPackages: ALLOWED_CORE_DEPENDENCIES,
  });
  assert.ok(runtime.modules.includes("index.js"));
  assert.ok(!runtime.modules.includes("server.js"));
});

// The core never imports @privy-io/node or the ./privy-node entry.
for (const label of ["root", "browser", "server", "internal/provider.js"]) {
  for (const [name, source] of [
    [
      "named @privy-io/node import",
      'import { PrivyClient } from "@privy-io/node";',
    ],
    ["dynamic @privy-io/node import", 'await import("@privy-io/node");'],
    ["@privy-io/node subpath import", 'import "@privy-io/node/resources";'],
    ["privy-node entry re-export", 'export * from "./privy-node.js";'],
    [
      "privy-node entry from internal/",
      'import { createPrivyNodeManagedWalletAdapter } from "../privy-node.js";',
    ],
  ]) {
    test(`rejects ${name} in ${label}`, () => {
      assert.throws(
        () => assertNoOptionalEntryImport(label, source),
        /imports an optional entry or its peer/u,
      );
    });
  }
}

test("accepts a doc comment naming @privy-io/node in backticks", () => {
  assert.doesNotThrow(() =>
    assertNoOptionalEntryImport(
      "server",
      "/** A ready-made adapter over `@privy-io/node` is in `/privy-node`. */\nexport const a = 1;",
    ),
  );
});

const privyNodeFixture = (source, extra = {}) =>
  writeFixture({
    "privy-node.js": source,
    "privy-node.d.ts":
      'import type { Wallet } from "@privy-io/node";\nexport declare const w: Wallet;',
    "index.js": 'import { sha256 } from "@noble/hashes/sha2.js";',
    "browser.js": "export const b = 1;",
    ...extra,
  });

test("a type-only entry may name its peer in declarations only", () => {
  const dir = privyNodeFixture(
    'import { CantonPrivyError } from "./index.js";',
  );
  try {
    assert.deepEqual(
      checkTypeOnlyEntry({
        distDir: dir,
        entry: "privy-node",
        allowedPackages: ALLOWED_CORE_DEPENDENCIES,
      }).modules,
      ["index.js", "privy-node.js"],
    );
    assert.ok(
      checkEntryImportGraph({
        distDir: dir,
        entry: "privy-node",
        allowedPackages: [...ALLOWED_CORE_DEPENDENCIES, "@privy-io/node"],
      }).packages.includes("@privy-io/node"),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const [name, source, extra, pattern] of [
  [
    "a runtime import of its peer",
    'import { PrivyClient } from "@privy-io/node";',
    {},
    /privy-node entry imports @privy-io\/node/u,
  ],
  [
    "a dynamic import of its peer",
    'const m = await import("@privy-io/node");',
    {},
    /privy-node entry imports @privy-io\/node/u,
  ],
  [
    "a node: builtin",
    'import { createPublicKey } from "node:crypto";',
    {},
    /must not import node: builtins/u,
  ],
  [
    "a node: builtin reached through a module",
    'import "./x.js";',
    { "x.js": 'import "node:fs";' },
    /must not import node: builtins/u,
  ],
  [
    "the browser entry",
    'import { b } from "./browser.js";',
    {},
    /reaches the browser entry/u,
  ],
  [
    "the node-sdk entry",
    'import "./node-sdk.js";',
    { "node-sdk.js": "" },
    /reaches the optional entry module node-sdk\.js/u,
  ],
]) {
  test(`a type-only entry refuses ${name}`, () => {
    const dir = privyNodeFixture(source, extra);
    try {
      assert.throws(
        () =>
          checkTypeOnlyEntry({
            distDir: dir,
            entry: "privy-node",
            allowedPackages: ALLOWED_CORE_DEPENDENCIES,
          }),
        pattern,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}
