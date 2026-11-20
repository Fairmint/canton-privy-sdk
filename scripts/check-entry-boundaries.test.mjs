import assert from "node:assert/strict";
import test from "node:test";

import { readFileSync } from "node:fs";

import { assertSafeEntrySource } from "./check-entry-boundaries.mjs";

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
