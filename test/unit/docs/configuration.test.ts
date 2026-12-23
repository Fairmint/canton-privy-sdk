/**
 * docs/configuration.md against the option types in src/: each table under `<!-- options: TypeName -->` lists exactly
 * that type's options, and says `required` exactly for the ones without `?`. An option whose type is an object of
 * optional members (`limits`, `policy.party`) is listed member by member, as `limits.readsPerMinute`.
 */
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

const read = (path: string) =>
  readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");

/** Every documented type and the file that exports it. */
const DOCUMENTED = {
  CantonPrivyServerCommonOptions: "src/server/backend/options.ts",
  CantonPrivyServerLedgerApiOptions: "src/server/backend/options.ts",
  CantonPrivyServerLedgerPortOptions: "src/server/backend/options.ts",
  CantonPrivyPartyListingOptions: "src/server/backend/options.ts",
  CantonPrivyServerOrganizationOptions: "src/server/backend/options.ts",
  CantonPrivyPolicy: "src/core/policy-types.ts",
  CantonLedgerApiFetchOptions: "src/server/ledger/transport.ts",
  InMemoryCantonPrivyRateLimiterOptions: "src/server/rate-limit.ts",
  VerifyPrivyRequestOptions: "src/privy-node/request.ts",
  PrivyServerWalletsOptions: "src/privy-node/wallet-adapter.ts",
  UseCantonPrivyOptions: "src/browser/session/hooks.ts",
  ConnectCantonPrivyOptions: "src/browser/connection.ts",
  CantonPrivyListPartiesOptions: "src/browser/connection.ts",
  CantonPrivyOnboardOptions: "src/browser/connection.ts",
  CantonPrivyConnectOptions: "src/browser/connection.ts",
  CantonPrivyUserWalletOptions: "src/browser/user-wallet.ts",
  CantonPrivyConfirmQueueOptions: "src/browser/confirm-queue.ts",
  CantonPrivyProviderOptions: "src/browser/user-wallet.ts",
  CantonPrivySessionOptions: "src/browser/session/types.ts",
  CantonPrivyHookState: "src/browser/session/types.ts",
} as const;

/** Option name to "is it required". */
type Options = Map<string, boolean>;

/** The end of the bracketed text that opens at `start` (exclusive). `=>` closes nothing. */
function closing(text: string, start: number): number {
  let depth = 0;
  for (let i = start; i < text.length; i += 1) {
    if ("{([<".includes(text[i]!)) depth += 1;
    else if ("})]>".includes(text[i]!) && text[i - 1] !== "=") {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
  }
  throw new Error("Unbalanced brackets.");
}

/** The members of one object type body (the text between its braces). */
function membersOf(body: string): Options {
  const options: Options = new Map();
  let start = 0;
  for (let i = 0; i <= body.length; i += 1) {
    if (i < body.length && "{([<".includes(body[i]!)) {
      i = closing(body, i) - 1;
      continue;
    }
    if (i < body.length && body[i] !== ";") continue;
    const member = body.slice(start, i).trim();
    start = i + 1;
    if (member === "") continue;
    const parsed = /^(?:readonly\s+)?(\w+)(\?)?\s*([:(<])([\s\S]*)$/u.exec(
      member,
    );
    if (parsed === null) throw new Error(`Unreadable member: ${member}`);
    const [, name, optional, separator, rest] = parsed;
    const type = separator === ":" ? rest!.trim() : "";
    if (optional && type === "never") continue;
    if (type.startsWith("{") && closing(type, 0) === type.length) {
      const nested = membersOf(type.slice(1, -1));
      if ([...nested.values()].every((required) => !required)) {
        for (const key of nested.keys()) options.set(`${name!}.${key}`, false);
        continue;
      }
    }
    options.set(name!, optional === undefined);
  }
  return options;
}

/** An exported interface's or object type alias's options, all branches of a union together. */
function optionsInSource(source: string, typeName: string): Options {
  const text = source.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gmu, "");
  const declaration = new RegExp(
    `^export (interface|type) ${typeName}\\b`,
    "mu",
  ).exec(text);
  if (declaration === null) throw new Error(`${typeName} is not exported.`);
  let from = declaration.index + declaration[0].length;
  if (text[from] === "<") from = closing(text, from);
  if (declaration[1] === "interface") {
    const open = text.indexOf("{", from);
    if (/\bextends\b/u.test(text.slice(from, open))) {
      throw new Error(`${typeName} extends another type: read it too.`);
    }
    return membersOf(text.slice(open + 1, closing(text, open) - 1));
  }
  const branches: Options[] = [];
  for (let i = from; text[i] !== ";"; i += 1) {
    if (text[i] !== "{") continue;
    const end = closing(text, i);
    branches.push(membersOf(text.slice(i + 1, end - 1)));
    i = end - 1;
  }
  // The first body is always there; an option only one union branch has is optional.
  const [common, ...union] = branches;
  const options: Options = new Map(common);
  for (const branch of union) {
    for (const [name, required] of branch) {
      options.set(
        name,
        required && union.every((other) => other.get(name) === true),
      );
    }
  }
  return options;
}

/** Each marked table of the page, by type name. */
function tablesInPage(markdown: string): Map<string, Options> {
  const tables = new Map<string, Options>();
  for (const [, typeName, table] of markdown.matchAll(
    /<!-- options: (\w+) -->\n\n((?:\|.*\n)+)/gu,
  )) {
    if (tables.has(typeName!)) throw new Error(`Two tables for ${typeName!}.`);
    const options: Options = new Map();
    for (const row of table!.trimEnd().split("\n").slice(2)) {
      const cells = row
        .split(/(?<!\\)\|/u)
        .slice(1, -1)
        .map((cell) => cell.trim());
      const name = /^`([\w.]+)`$/u.exec(cells[0] ?? "")?.[1];
      if (name === undefined || cells.length !== 4 || cells.includes("")) {
        throw new Error(`Unreadable row of ${typeName!}: ${row}`);
      }
      if (options.has(name)) throw new Error(`${name} is listed twice.`);
      options.set(name, cells[2] === "required");
    }
    tables.set(typeName!, options);
  }
  return tables;
}

const sorted = (options: Options | undefined) =>
  Object.fromEntries(
    [...(options ?? [])]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, required]) => [name, required ? "required" : "optional"]),
  );

describe("docs/configuration.md", () => {
  const page = read("docs/configuration.md");
  const tables = tablesInPage(page);

  it("has one table for each documented type, and no other", () => {
    expect([...tables.keys()].sort()).toEqual(Object.keys(DOCUMENTED).sort());
    expect(page.match(/<!-- options:/gu)).toHaveLength(tables.size);
  });

  it.each(Object.entries(DOCUMENTED))(
    "lists every option of %s, and only those",
    (typeName, file) => {
      const inSource = optionsInSource(read(file), typeName);
      expect(inSource.size).toBeGreaterThan(0);
      expect(sorted(tables.get(typeName))).toEqual(sorted(inSource));
    },
  );

  it("reads options as TypeScript declares them", () => {
    const source = `
      /** { not: a member } */
      export type Sample<T extends { x: 1 }> = {
        readonly url: string; // required
        readonly on?: (a: { b: string }) => void;
        readonly limits?: { readonly reads?: number; readonly writes?: number };
        readonly client: { utils(): T; other?: 1 };
      } & (
        | { readonly ledger?: never; readonly parties?: false }
        | { readonly ledger: () => Promise<string>; readonly parties?: never }
      );`;
    expect(
      sorted(optionsInSource(source.replace(/^ {6}/gmu, ""), "Sample")),
    ).toEqual({
      client: "required",
      "limits.reads": "optional",
      "limits.writes": "optional",
      ledger: "optional",
      on: "optional",
      parties: "optional",
      url: "required",
    });
  });
});
