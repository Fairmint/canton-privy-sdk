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
  TRANSACTION_SPECIFIERS,
  forbiddenSpecifiersFor,
  assertDependencyPolicy,
  assertLedgerProtoPin,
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

const TRANSACTION_SOURCES = [
  [
    "canton-protocol's prepared-transaction entry",
    'import { verifyPreparedTransaction } from "@fairmint/canton-protocol/transaction";',
  ],
  [
    "a dynamic import of canton-protocol's prepared-transaction entry",
    'await import("@fairmint/canton-protocol/transaction");',
  ],
  [
    "the prepared-transaction messages",
    'import { PreparedTransaction } from "@canton-network/core-ledger-proto";',
  ],
];

for (const [name, source] of TRANSACTION_SOURCES) {
  test(`rejects ${name} in root`, () => {
    assert.throws(
      () => assertSafeEntrySource("root", source),
      /root entry imports the prepared-transaction stack/u,
    );
  });
  for (const label of ["browser", "internal/organization-ticket.js"]) {
    test(`accepts ${name} in ${label}`, () => {
      assert.doesNotThrow(() => assertSafeEntrySource(label, source));
    });
  }
}

for (const label of ["root", "browser", "provider/core.js"]) {
  test(`rejects a direct @canton-network/core-tx-hashing import in ${label}`, () => {
    assert.throws(
      () =>
        assertSafeEntrySource(
          label,
          'import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";',
        ),
      new RegExp(
        `${label.replace(".", "\\.")} entry imports @canton-network\\/core-tx-hashing directly`,
        "u",
      ),
    );
  });
}

test("accepts canton-protocol's browser-safe entries in browser-safe source", () => {
  assert.doesNotThrow(() =>
    assertSafeEntrySource(
      "browser",
      [
        'import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";',
        'import { verifyCantonHashSignature } from "@fairmint/canton-protocol/signature";',
        '// "@fairmint/canton-protocol/transaction" named in a comment is not an import.',
      ].join("\n"),
    ),
  );
});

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

for (const label of ["root", "browser", "provider/core.js"]) {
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
      new URL("../dist/provider/core.js", import.meta.url),
      "utf8",
    );
  } catch {
    context.skip("dist/provider/core.js is not built");
    return;
  }
  assert.doesNotThrow(() => assertSafeEntrySource("provider/core.js", source));
});

// The core depends on no Canton client: node-sdk and the optional ./node-sdk entry, as import specifiers.
for (const label of ["root", "browser", "provider/core.js"]) {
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
      'import { createNodeSdkPartyPort } from "../node-sdk/party-ledger.js";',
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
        'const BRAND = Symbol.for("@fairmint/canton-node-sdk/brand");',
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

for (const entry of ["index", "privy-node"]) {
  for (const specifier of TRANSACTION_SPECIFIERS) {
    test(`the import graph walker rejects ${specifier} reached from the ${entry} entry`, () => {
      const dir = writeFixture({
        [`${entry}.js`]: 'export { p } from "./internal/provider.js";',
        [`${entry}.d.ts`]: "export {};",
        "internal/provider.js": `import { x } from "${specifier}";\nexport const p = x;`,
      });
      try {
        assert.throws(
          () =>
            checkEntryImportGraph({
              distDir: dir,
              entry,
              allowedPackages: ALLOWED_CORE_DEPENDENCIES,
              forbiddenSpecifiers: forbiddenSpecifiersFor(entry),
            }),
          new RegExp(
            `${entry} entry imports ${specifier.replaceAll("/", "\\/")} .*only the server and browser entries may import`,
            "u",
          ),
        );
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
}

for (const entry of ["index", "browser", "server"]) {
  test(`the import graph walker rejects @canton-network/core-tx-hashing imported directly from the ${entry} entry`, () => {
    const dir = writeFixture({
      [`${entry}.js`]:
        'import { x } from "@canton-network/core-tx-hashing";\nexport const p = x;',
      [`${entry}.d.ts`]: "export {};",
    });
    try {
      assert.throws(
        () =>
          checkEntryImportGraph({
            distDir: dir,
            entry,
            allowedPackages: ALLOWED_CORE_DEPENDENCIES,
            forbiddenSpecifiers: forbiddenSpecifiersFor(entry),
          }),
        /imports @canton-network\/core-tx-hashing .*outside its allowed packages/u,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

for (const entry of ["browser", "server"]) {
  test(`the ${entry} entry may reach the prepared-transaction stack`, () => {
    const dir = writeFixture({
      [`${entry}.js`]: 'export { p } from "./internal/organization-ticket.js";',
      [`${entry}.d.ts`]: "export {};",
      "internal/organization-ticket.js": [
        'import { verifyPreparedTransaction } from "@fairmint/canton-protocol/transaction";',
        'import { PreparedTransaction } from "@canton-network/core-ledger-proto";',
        "export const p = [verifyPreparedTransaction, PreparedTransaction];",
      ].join("\n"),
    });
    try {
      const result = checkEntryImportGraph({
        distDir: dir,
        entry,
        allowedPackages: ALLOWED_CORE_DEPENDENCIES,
        forbiddenSpecifiers: forbiddenSpecifiersFor(entry),
      });
      assert.deepEqual(result.packages, [
        "@canton-network/core-ledger-proto",
        "@fairmint/canton-protocol",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test("the server entry may load canton-protocol's prepared-transaction entry", () => {
  const dir = writeFixture({
    "server.js":
      'import { verifyPreparedTransaction } from "@fairmint/canton-protocol/transaction";\nimport { readPartyNamespace } from "@fairmint/canton-protocol/party";',
    "server.d.ts": "export {};",
  });
  try {
    const result = checkEntryImportGraph({
      distDir: dir,
      entry: "server",
      allowedPackages: ALLOWED_CORE_DEPENDENCIES,
      forbiddenSpecifiers: forbiddenSpecifiersFor("server"),
    });
    assert.deepEqual(result.packages, ["@fairmint/canton-protocol"]);
    assert.deepEqual(result.specifiers, [
      "@fairmint/canton-protocol/party",
      "@fairmint/canton-protocol/transaction",
    ]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const entry of ["index", "browser"]) {
  test(`the ${entry} entry may load canton-protocol's browser-safe entries`, () => {
    const dir = writeFixture({
      [`${entry}.js`]: [
        'import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";',
        'import { verifyCantonHashSignature } from "@fairmint/canton-protocol/signature";',
        'import { isCantonProtocolError } from "@fairmint/canton-protocol";',
      ].join("\n"),
      [`${entry}.d.ts`]: "export {};",
    });
    try {
      assert.deepEqual(
        checkEntryImportGraph({
          distDir: dir,
          entry,
          allowedPackages: ALLOWED_CORE_DEPENDENCIES,
          forbiddenSpecifiers: forbiddenSpecifiersFor(entry),
        }).packages,
        ["@fairmint/canton-protocol"],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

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
    "@fairmint/canton-protocol": "0.1.0",
    "@noble/hashes": "2.4.0",
    zod: "4.6.7",
  },
  peerDependencies: {
    "@fairmint/canton-node-sdk": ">=0.0.301 <0.1.0",
    "@privy-io/node": ">=0.42.0 <0.43.0",
    "@privy-io/react-auth": ">=3.52.1 <4",
    // H4: the /react and /expo entries' peers.
    react: ">=18.0.0 <20",
    "@privy-io/expo": ">=0.80.0 <0.81.0",
    "@noble/curves": ">=1.9.7 <2",
  },
  peerDependenciesMeta: {
    "@fairmint/canton-node-sdk": { optional: true },
    "@privy-io/node": { optional: true },
    "@privy-io/react-auth": { optional: true },
    react: { optional: true },
    "@privy-io/expo": { optional: true },
    "@noble/curves": { optional: true },
  },
  devDependencies: {
    "@fairmint/canton-node-sdk": "0.0.301",
    "@privy-io/node": "0.42.0",
    "@privy-io/react-auth": "3.52.1",
    react: "19.2.3",
    "@privy-io/expo": "0.80.0",
    "@noble/curves": "1.9.7",
  },
  exports: {
    "./node-sdk": {},
    "./privy-node": {},
    "./react": {},
    "./expo": {},
  },
});

test("the dependency policy accepts the core dependencies and an optional node-sdk peer", () => {
  assert.doesNotThrow(() => assertDependencyPolicy(goodPackage()));
});

for (const [name, mutate, pattern] of [
  [
    "node-sdk as a dependency",
    (pkg) => {
      pkg.dependencies["@fairmint/canton-node-sdk"] = "0.0.301";
    },
    /dependencies must hold only/u,
  ],
  [
    "a direct @canton-network dependency",
    (pkg) => {
      pkg.dependencies["@canton-network/core-tx-hashing"] = "1.2.0";
    },
    /found @canton-network\/core-tx-hashing/u,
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

test("the ledger proto pin is canton-protocol's", () => {
  const protocol = {
    dependencies: {
      "@canton-network/core-ledger-proto": "1.17.0",
      "@canton-network/core-tx-hashing": "1.2.0",
    },
  };
  assert.doesNotThrow(() => assertLedgerProtoPin(goodPackage(), protocol));
  for (const version of ["1.18.0", "^1.17.0", undefined]) {
    const pkg = goodPackage();
    if (version === undefined) {
      delete pkg.dependencies["@canton-network/core-ledger-proto"];
    } else {
      pkg.dependencies["@canton-network/core-ledger-proto"] = version;
    }
    assert.throws(
      () => assertLedgerProtoPin(pkg, protocol),
      /must be pinned to 1\.17\.0, the version @fairmint\/canton-protocol pins/u,
      String(version),
    );
  }
});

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
  // The server and browser entries load the prepared-transaction hashing (canton-protocol's /transaction entry); the
  // browser also reads the messages back. The root never reaches either, and no entry imports the hashing library.
  assert.ok(
    results.server.specifiers.includes("@fairmint/canton-protocol/transaction"),
  );
  for (const specifier of TRANSACTION_SPECIFIERS) {
    assert.ok(results.browser.specifiers.includes(specifier), specifier);
    assert.ok(!results.index.specifiers.includes(specifier), specifier);
  }
  for (const [entry, result] of Object.entries(results)) {
    assert.ok(
      !result.packages.includes("@canton-network/core-tx-hashing"),
      entry,
    );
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
    forbiddenSpecifiers: forbiddenSpecifiersFor("privy-node"),
  });
  // It reaches the shared core modules (the entries themselves are export-only), never the server entry.
  assert.ok(runtime.modules.some((module) => module.startsWith("core/")));
  assert.ok(!runtime.modules.includes("server.js"));
});

// The core never imports @privy-io/node or the ./privy-node entry.
for (const label of ["root", "browser", "server", "provider/core.js"]) {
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
      'import { createPrivyNodeServerWalletAdapter } from "../privy-node.js";',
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
