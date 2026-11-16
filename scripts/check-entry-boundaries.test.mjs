import assert from "node:assert/strict";
import test from "node:test";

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
]) {
  test(`rejects ${name}`, () => {
    assert.throws(
      () => assertSafeEntrySource("browser", source),
      /browser entry contains forbidden server code/u,
    );
  });
}

for (const identifier of [
  "authorizationPrivateKey",
  "authorizationKeyRef",
  "rawSign",
]) {
  test(`rejects server-only identifier ${identifier}`, () => {
    assert.throws(
      () => assertSafeEntrySource("root", `const value = ${identifier};`),
      /root entry contains forbidden server code/u,
    );
  });
}
