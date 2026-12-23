import assert from "node:assert/strict";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import { snapshotProblems, updateSnapshots } from "./api-snapshot.mjs";

/** A small built package: two entries that share a type, one inlined dependency and one that is only named. */
const FILES = {
  "package.json": JSON.stringify({
    name: "fixture",
    version: "1.2.3",
    type: "module",
    exports: {
      ".": { types: "./dist/index.d.ts", default: "./dist/index.js" },
      "./server": { types: "./dist/server.d.ts", default: "./dist/server.js" },
      "./package.json": "./package.json",
    },
  }),
  "dist/index.js": `export const VERSION = "1.2.3";\nexport function connect() {}\n`,
  "dist/index.d.ts": [
    `export { connect, VERSION } from "./connect.js";`,
    `export type { Connection, CloseOptions, ConnectOptions, Status } from "./connect.js";`,
    "",
  ].join("\n"),
  "dist/connect.d.ts": [
    `import type { Command as LedgerCommand } from "@fairmint/canton-protocol/commands";`,
    `import type { Client } from "other";`,
    `export declare const VERSION = "1.2.3";`,
    "/** Whether it went through. */",
    `export type Status = "accepted" | "rejected" | "unknown";`,
    "interface Base {",
    "    readonly id: string;",
    "}",
    "/** How to connect. */",
    "export interface ConnectOptions extends Base {",
    "    readonly client: Client;",
    "    /** In milliseconds. */",
    "    readonly timeoutMs?: number;",
    "}",
    "export interface Connection {",
    "    /** Sends it. */",
    "    send(command: LedgerCommand): Promise<Status>;",
    "    close(): Promise<void>;",
    "}",
    "export interface CloseOptions {",
    "    readonly timeoutMs?: number;",
    "}",
    "/** Opens a connection. */",
    "export declare function connect(options: ConnectOptions): Connection;",
    "",
  ].join("\n"),
  "dist/server.js": "export function serve() {}\n",
  "dist/server.d.ts": [
    `import type { Connection } from "./connect.js";`,
    `export type { Connection } from "./connect.js";`,
    "export declare function serve(connection: Connection, signal?: AbortSignal): void;",
    "",
  ].join("\n"),
  "node_modules/@fairmint/canton-protocol/package.json": JSON.stringify({
    name: "@fairmint/canton-protocol",
    exports: { "./commands": { types: "./commands.d.ts" } },
  }),
  "node_modules/@fairmint/canton-protocol/commands.d.ts":
    "export interface Command {\n    readonly templateId: string;\n}\n",
  "node_modules/other/package.json": JSON.stringify({
    name: "other",
    types: "./index.d.ts",
  }),
  "node_modules/other/index.d.ts":
    "export interface Client {\n    secretShape: string;\n}\n",
};

const scratch = mkdtempSync(join(tmpdir(), "canton-privy-sdk-api-"));
after(() => rmSync(scratch, { force: true, recursive: true }));
const base = join(scratch, "base");
for (const [path, content] of Object.entries(FILES)) {
  mkdirSync(dirname(join(base, path)), { recursive: true });
  writeFileSync(join(base, path), content);
}
await updateSnapshots(base);

const snapshotOf = (name) =>
  readFileSync(join(base, "api", `${name}.api.md`), "utf8");

let copies = 0;
/** The check's answer after `from` becomes `to` in one file of the fixture, its snapshots left as they were. */
async function problemsAfter(file, from, to) {
  const root = join(scratch, `copy-${(copies += 1)}`);
  cpSync(base, root, { recursive: true });
  const source = readFileSync(join(root, file), "utf8");
  assert.ok(source.includes(from), `${file} holds ${from}`);
  writeFileSync(join(root, file), source.replace(from, to));
  return snapshotProblems(root);
}

test("an unchanged build matches its snapshots", async () => {
  assert.deepEqual(await snapshotProblems(base), []);
});

const BREAKING = [
  ["a removed method", "    close(): Promise<void>;\n", "", "close()"],
  [
    "a new required option",
    "    readonly timeoutMs?: number;\n",
    "    readonly timeoutMs?: number;\n    readonly region: string;\n",
    "region: string",
  ],
  ["an option made required", "timeoutMs?: number", "timeoutMs: number"],
  ["a renamed option", "timeoutMs?", "timeout?"],
  ["a narrowed union", ` | "unknown"`, ""],
  ["a changed return type", "Promise<void>", "Promise<boolean>"],
  [
    "a changed member of a type that no entry exports",
    "id: string",
    "id: number",
  ],
];
for (const [name, from, to, shown = to] of BREAKING) {
  test(`${name} fails the check`, async () => {
    const problems = await problemsAfter("dist/connect.d.ts", from, to);
    assert.equal(problems.length, 1);
    assert.match(problems[0], /^api\/index\.api\.md differs from the build\n/u);
    assert.ok(problems[0].includes(shown), problems[0]);
  });
}

test("a removed line that another type also has is still named", async () => {
  const line = "    readonly timeoutMs?: number;\n";
  const [problem, ...rest] = await problemsAfter(
    "dist/connect.d.ts",
    `CloseOptions {\n${line}`,
    "CloseOptions {\n",
  );
  assert.deepEqual(rest, []);
  assert.match(problem, /^ {2}- \d+: {3}readonly timeoutMs\?: number;$/mu);
});

test("a changed shape in canton-protocol fails the check", async () => {
  const [problem, ...rest] = await problemsAfter(
    "node_modules/@fairmint/canton-protocol/commands.d.ts",
    "templateId: string",
    "templateId: number",
  );
  assert.deepEqual(rest, []);
  assert.match(problem, /^api\/canton-protocol\.api\.md differs/u);
});

test("an edited, added or removed comment passes the check", async () => {
  for (const [from, to] of [
    ["/** How to connect. */", "/**\n * Everything it needs.\n */"],
    ["    close()", "    /** Ends it. */\n    close()"],
    ["    /** In milliseconds. */\n", ""],
  ]) {
    assert.deepEqual(await problemsAfter("dist/connect.d.ts", from, to), []);
  }
});

test("a new version passes the check", async () => {
  const root = join(scratch, "released");
  cpSync(base, root, { recursive: true });
  for (const file of ["package.json", "dist/index.js", "dist/connect.d.ts"]) {
    const path = join(root, file);
    writeFileSync(
      path,
      readFileSync(path, "utf8").replaceAll("1.2.3", "1.2.4"),
    );
  }
  assert.deepEqual(await snapshotProblems(root), []);
});

test("another package's type is named, not expanded", () => {
  assert.match(snapshotOf("index"), /^- `Client` from `other`$/mu);
  for (const file of readdirSync(join(base, "api")))
    assert.doesNotMatch(
      readFileSync(join(base, "api", file), "utf8"),
      /secretShape/u,
    );
});

test("a type two entries export is written once", () => {
  assert.match(snapshotOf("index"), /interface Connection/u);
  assert.doesNotMatch(snapshotOf("server"), /interface Connection/u);
  assert.match(
    snapshotOf("server"),
    /^- `Connection`: \[index\]\(index\.api\.md\)$/mu,
  );
});

test("a renamed import is written under the name of its declaration", () => {
  assert.match(snapshotOf("index"), /send\(command: Command\)/u);
});

test("this package has a snapshot for each of its entries", () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const entries = Object.values(pkg.exports)
    .filter((target) => typeof target === "object")
    .map(({ types }) => /([\w-]+)\.d\.ts$/u.exec(types)[1]);
  assert.equal(entries.length, 6);
  const present = readdirSync(join(root, "api"));
  assert.deepEqual(
    present.sort(),
    [...entries, "canton-protocol"].map((name) => `${name}.api.md`).sort(),
  );
});
