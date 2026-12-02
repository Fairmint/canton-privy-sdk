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
  OPTIONAL_ENTRY_PEERS,
  REFUSED_PACKAGES,
  STRUCTURAL_PEERS,
  TRANSACTION_SPECIFIERS,
  assertDependencyPolicy,
  assertLedgerProtoPin,
  checkAllModules,
  checkBuiltEntryBoundaries,
  checkEntryImportGraph,
  checkTypeOnlyEntry,
  collectSpecifiers,
  packageNameOf,
  specifierRefusal,
} from "./check-entry-boundaries.mjs";

/** The Canton client this package must never depend on. */
const [REFUSED_CLIENT] = REFUSED_PACKAGES;
const escaped = (text) => text.replace(/[.*+?^${}()|[\]\\/]/gu, "\\$&");

function withFixture(files, run) {
  const dir = mkdtempSync(join(tmpdir(), "privy-sdk-boundaries-"));
  try {
    for (const [path, source] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), source);
    }
    return run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** An entry whose JavaScript reaches `internal/x.js`, which holds `source`. */
function reaching(entry, source) {
  return {
    [`${entry}.js`]: 'export { x } from "./internal/x.js";',
    [`${entry}.d.ts`]: "export {};",
    "internal/x.js": source,
  };
}

const graph = (dir, entry, allowedPackages = ALLOWED_CORE_DEPENDENCIES) =>
  checkEntryImportGraph({ distDir: dir, entry, allowedPackages });

test("collects static, side-effect, dynamic and type-reference specifiers, not comments or strings", () => {
  assert.deepEqual(
    collectSpecifiers(
      [
        'import { a,\n  b } from "./a.js";',
        'export * from "./c.js";',
        'import "side";',
        'const d = await import("dynamic");',
        'type E = import("./e.js").E;',
        'import type { F } from "@scope/f/sub";',
        `// "${REFUSED_CLIENT}" named in a comment is not an import.`,
        'const s = "@canton-network/core-tx-hashing";',
      ].join("\n"),
    ).sort(),
    ["./a.js", "./c.js", "./e.js", "@scope/f/sub", "dynamic", "side"].sort(),
  );
  assert.equal(packageNameOf("@scope/name/sub"), "@scope/name");
  assert.equal(packageNameOf("zod/v4"), "zod");
});

test("refuses the Canton client from every entry, whatever is allowed", () => {
  for (const entry of ["index", "browser", "server", "privy-node"]) {
    assert.match(
      specifierRefusal(entry, `${REFUSED_CLIENT}/external-parties`, [
        REFUSED_CLIENT,
      ]),
      /depends on no Canton client/u,
    );
  }
});

test("refuses every @canton-network package but core-ledger-proto, and that one outside the server and browser", () => {
  const allowed = [
    ...ALLOWED_CORE_DEPENDENCIES,
    "@canton-network/core-tx-hashing",
  ];
  for (const specifier of [
    "@canton-network/core-tx-hashing",
    "@canton-network/wallet-sdk",
    "@canton-network/core-provider-ledger",
  ]) {
    assert.match(
      specifierRefusal("server", specifier, allowed),
      /no @canton-network package but/u,
    );
  }
  for (const entry of ["server", "browser", "privy-node"]) {
    for (const specifier of TRANSACTION_SPECIFIERS) {
      assert.equal(specifierRefusal(entry, specifier, allowed), null);
    }
  }
  for (const entry of ["index"]) {
    for (const specifier of TRANSACTION_SPECIFIERS) {
      assert.match(
        specifierRefusal(entry, specifier, allowed),
        /only the server and browser and privy-node entries may import/u,
      );
    }
  }
  assert.match(
    specifierRefusal("server", "left-pad", ALLOWED_CORE_DEPENDENCIES),
    /outside its allowed packages/u,
  );
});

test("the graph walker follows relative imports transitively, in .js and .d.ts", () => {
  withFixture(
    {
      "server.js": 'export { x } from "./internal/x.js";',
      "server.d.ts": 'export type { Y } from "./internal/y.js";',
      "internal/x.js": 'import { z } from "zod";\nexport const x = z;',
      "internal/y.d.ts": `export type Y = import("${REFUSED_CLIENT}").Client;`,
    },
    (dir) => {
      assert.throws(
        () => graph(dir, "server"),
        new RegExp(
          `server entry imports ${escaped(REFUSED_CLIENT)}.*internal/y\\.d\\.ts`,
          "u",
        ),
      );
    },
  );
  withFixture(reaching("server", 'import { z } from "zod";'), (dir) => {
    assert.deepEqual(graph(dir, "server").packages, ["zod"]);
  });
});

test("a browser-safe entry never reaches server code or a node: builtin", () => {
  for (const entry of ["index", "browser"]) {
    withFixture(
      {
        [`${entry}.js`]: 'export { x } from "./internal/x.js";',
        [`${entry}.d.ts`]: "export {};",
        "internal/x.js": 'export { h } from "../server/handler.js";',
        "server/handler.js": "export const h = 1;",
      },
      (dir) => {
        assert.throws(
          () => graph(dir, entry),
          new RegExp(
            `${entry} entry reaches server code \\(server/handler\\.js\\)`,
            "u",
          ),
        );
      },
    );
    withFixture(
      reaching(entry, 'import { readFile } from "node:fs";'),
      (dir) => {
        assert.throws(
          () => graph(dir, entry),
          /must not import node: builtins/u,
        );
      },
    );
  }
  // The server entry may use both.
  withFixture(
    {
      "server.js":
        'import "node:crypto";\nexport { h } from "./server/handler.js";',
      "server.d.ts": "export {};",
      "server/handler.js": "export const h = 1;",
    },
    (dir) => {
      assert.equal(graph(dir, "server").files, 3);
    },
  );
});

test("a core entry never reaches an optional entry's modules", () => {
  withFixture(
    {
      "server.js": 'export { p } from "./privy-node/client.js";',
      "server.d.ts": "export {};",
      "privy-node/client.js": "export const p = 1;",
    },
    (dir) => {
      assert.throws(
        () => graph(dir, "server"),
        /server entry reaches the optional entry module privy-node\/client\.js/u,
      );
    },
  );
});

test("the root never reaches the prepared-transaction stack; server, browser and privy-node may", () => {
  for (const specifier of TRANSACTION_SPECIFIERS) {
    for (const entry of ["index"]) {
      withFixture(
        reaching(entry, `import { x } from "${specifier}";\nexport { x };`),
        (dir) => {
          assert.throws(
            () => graph(dir, entry),
            /only the server and browser and privy-node entries may import/u,
          );
        },
      );
    }
    for (const entry of ["server", "browser", "privy-node"]) {
      withFixture(
        reaching(entry, `import { x } from "${specifier}";\nexport { x };`),
        (dir) => {
          assert.deepEqual(graph(dir, entry).packages, [
            packageNameOf(specifier),
          ]);
        },
      );
    }
  }
});

test("every built module, reached or not, is free of the Canton client and other @canton-network packages", () => {
  withFixture(
    {
      "index.js": "export {};",
      "orphan/a.js": 'import "@canton-network/core-tx-hashing";',
    },
    (dir) => {
      assert.throws(
        () => checkAllModules(dir),
        /orphan\/a\.js imports @canton-network\/core-tx-hashing/u,
      );
    },
  );
  withFixture(
    {
      "index.js": "export {};",
      "orphan/b.d.ts": `import type { X } from "${REFUSED_CLIENT}";`,
    },
    (dir) => {
      assert.throws(
        () => checkAllModules(dir),
        new RegExp(escaped(REFUSED_CLIENT), "u"),
      );
    },
  );
  withFixture(
    {
      "index.js": "export {};",
      "internal/p.js": 'import "@canton-network/core-ledger-proto";',
    },
    (dir) => {
      assert.equal(checkAllModules(dir), 2);
    },
  );
});

test("a type-only entry may name its peer in declarations only", () => {
  const files = {
    "privy-node.js": 'export { a } from "./privy-node/a.js";',
    "privy-node.d.ts": 'export type { Client } from "@privy-io/node";',
    "privy-node/a.js": 'import { z } from "zod";\nexport const a = z;',
  };
  withFixture(files, (dir) => {
    checkTypeOnlyEntry({
      distDir: dir,
      entry: "privy-node",
      allowedPackages: ALLOWED_CORE_DEPENDENCIES,
    });
  });
  for (const [name, source, pattern] of [
    ["its peer", 'import "@privy-io/node";', /outside its allowed packages/u],
    ["a node: builtin", 'import "node:crypto";', /node: builtins/u],
    [
      "the browser entry",
      'export * from "../browser.js";',
      /reaches the browser entry/u,
    ],
  ]) {
    withFixture(
      {
        ...files,
        "privy-node/a.js": source,
        "browser.js": "export {};",
      },
      (dir) => {
        assert.throws(
          () =>
            checkTypeOnlyEntry({
              distDir: dir,
              entry: "privy-node",
              allowedPackages: ALLOWED_CORE_DEPENDENCIES,
            }),
          pattern,
          name,
        );
      },
    );
  }
});

const validPackage = () => ({
  dependencies: Object.fromEntries(
    ALLOWED_CORE_DEPENDENCIES.map((name) => [name, "1.0.0"]),
  ),
  peerDependencies: Object.fromEntries(
    [...Object.values(OPTIONAL_ENTRY_PEERS).flat(), ...STRUCTURAL_PEERS].map(
      (name) => [name, "*"],
    ),
  ),
  peerDependenciesMeta: Object.fromEntries(
    [...Object.values(OPTIONAL_ENTRY_PEERS).flat(), ...STRUCTURAL_PEERS].map(
      (name) => [name, { optional: true }],
    ),
  ),
  devDependencies: Object.fromEntries(
    [...Object.values(OPTIONAL_ENTRY_PEERS).flat(), ...STRUCTURAL_PEERS].map(
      (name) => [name, "1.0.0"],
    ),
  ),
  exports: Object.fromEntries(
    Object.keys(OPTIONAL_ENTRY_PEERS).map((entry) => [`./${entry}`, {}]),
  ),
});

test("the dependency policy accepts the package's shape", () => {
  assertDependencyPolicy(validPackage());
});

for (const [name, mutate, pattern] of [
  [
    "a dependency outside the core",
    (pkg) => {
      pkg.dependencies["left-pad"] = "1.0.0";
    },
    /dependencies must hold only/u,
  ],
  [
    "the Canton client as a devDependency",
    (pkg) => {
      pkg.devDependencies[REFUSED_CLIENT] = "0.0.301";
    },
    /must not be in devDependencies/u,
  ],
  [
    "the Canton client as a peer",
    (pkg) => {
      pkg.peerDependencies[REFUSED_CLIENT] = "*";
    },
    /must not be in peerDependencies/u,
  ],
  [
    "a required optional peer",
    (pkg) => {
      pkg.peerDependenciesMeta["@privy-io/node"].optional = false;
    },
    /must be an optional peer dependency/u,
  ],
  [
    "an optional entry that is not exported",
    (pkg) => {
      delete pkg.exports["./privy-node"];
    },
    /must export \.\/privy-node/u,
  ],
]) {
  test(`the dependency policy refuses ${name}`, () => {
    const pkg = validPackage();
    mutate(pkg);
    assert.throws(() => assertDependencyPolicy(pkg), pattern);
  });
}

test("the ledger proto pin is canton-protocol's", () => {
  const name = "@canton-network/core-ledger-proto";
  assertLedgerProtoPin(
    { dependencies: { [name]: "1.17.0" } },
    { dependencies: { [name]: "1.17.0" } },
  );
  assert.throws(
    () =>
      assertLedgerProtoPin(
        { dependencies: { [name]: "1.18.0" } },
        { dependencies: { [name]: "1.17.0" } },
      ),
    /must be pinned to 1\.17\.0/u,
  );
});

test("the built entries pass every check", (context) => {
  const dist = fileURLToPath(new URL("../dist/index.js", import.meta.url));
  try {
    readFileSync(dist);
  } catch {
    context.skip("dist/ is not built");
    return;
  }
  const results = checkBuiltEntryBoundaries();
  assert.deepEqual(Object.keys(results).sort(), [
    "browser",
    "expo",
    "index",
    "privy-node",
    "react",
    "server",
  ]);
  assert.ok(
    !results.index.packages.includes("@canton-network/core-ledger-proto"),
  );
});
