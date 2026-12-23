/**
 * The declarations behind the public API, for `scripts/api-snapshot.mjs`: the text of every exported name, and of
 * every declaration that text refers to, read from the built `.d.ts` files. Comments are dropped.
 *
 * Each declaration appears once, in the first entry (in `package.json` order) that exports or reaches it. Those of
 * the packages in {@link INLINED_PACKAGES} go in a file of their own. A name from any other package is listed with
 * the module it comes from, not expanded. Names of the JavaScript and DOM libraries are left out.
 *
 * TypeScript 7, which builds this package, has no JavaScript API, so this uses the TypeScript 6 of `tools/docs-lint`.
 */
import { createRequire } from "node:module";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";

/** Dependencies whose shapes are part of this package's API, with the snapshot file that holds them. */
export const INLINED_PACKAGES = Object.freeze({
  "@fairmint/canton-protocol": "canton-protocol",
});

function loadTypeScript() {
  const tools = new URL("../tools/docs-lint/package.json", import.meta.url);
  try {
    return createRequire(fileURLToPath(tools))("typescript");
  } catch (cause) {
    throw new Error(
      "api-snapshot: TypeScript is not installed in tools/docs-lint; run npm --prefix tools/docs-lint install --package-lock=false",
      { cause },
    );
  }
}

/** The package a file belongs to (`@scope/name`), or null for one of this package's own files. */
function packageOf(root, fileName) {
  const inside = relative(root, fileName).split("\\").join("/");
  const at = inside.lastIndexOf("node_modules/");
  if (at === -1) {
    if (inside.startsWith(".."))
      throw new Error(`api-snapshot: ${fileName} is outside the package`);
    return null;
  }
  const [first, second] = inside.slice(at + "node_modules/".length).split("/");
  return first.startsWith("@") ? `${first}/${second}` : first;
}

/**
 * @param {{ root: string, entries: { name: string, types: string }[] }} input the package root, and each entry with the
 *   path of its `.d.ts`
 * @returns {Map<string, { exports: string[], declared: Declaration[], reached: Declaration[], elsewhere: { name: string,
 *   file: string }[], foreign: { name: string, module: string }[] }>} by snapshot file; a `Declaration` is
 *   `{ name, text }`
 */
export function readDeclarations({ root, entries }) {
  const ts = loadTypeScript();
  const program = ts.createProgram(
    entries.map((entry) => entry.types),
    {
      lib: ["lib.es2022.d.ts", "lib.dom.d.ts"],
      module: ts.ModuleKind.ES2022,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      noEmit: true,
      skipLibCheck: true,
      strict: true,
      target: ts.ScriptTarget.ES2022,
      types: [],
    },
  );
  const checker = program.getTypeChecker();
  const printer = ts.createPrinter({ removeComments: true });

  const resolveAlias = (symbol) =>
    symbol.flags & ts.SymbolFlags.Alias
      ? checker.getAliasedSymbol(symbol)
      : symbol;

  /** The statement (or variable) at the top level of a module that declares `node`, or null. */
  function topLevel(node) {
    const statement = ts.isVariableDeclaration(node)
      ? node.parent.parent
      : node;
    return statement.parent && ts.isSourceFile(statement.parent)
      ? statement
      : null;
  }

  /** What `name`, an identifier used in a declaration, refers to; null for a local, a member or a library name. */
  function targetOf(name) {
    const local = checker.getSymbolAtLocation(name);
    if (!local) return null;
    const specifier = local.declarations?.find(
      (node) => ts.findAncestor(node, ts.isImportDeclaration) !== undefined,
    );
    const imported = specifier && {
      name:
        (ts.isImportSpecifier(specifier) && specifier.propertyName?.text) ||
        name.text,
      module: ts.findAncestor(specifier, ts.isImportDeclaration).moduleSpecifier
        .text,
    };
    const symbol = resolveAlias(local);
    const declarations = symbol.declarations ?? [];
    if (declarations.length === 0) {
      if (!imported || imported.module.startsWith("."))
        throw new Error(`api-snapshot: cannot resolve ${name.text}`);
      const inlined = Object.keys(INLINED_PACKAGES).find(
        (each) =>
          imported.module === each || imported.module.startsWith(`${each}/`),
      );
      if (inlined)
        throw new Error(
          `api-snapshot: cannot resolve ${imported.name} of ${imported.module}; run npm install`,
        );
      return { foreign: imported };
    }
    if (
      declarations.some((node) =>
        program.isSourceFileDefaultLibrary(node.getSourceFile()),
      )
    )
      return null;
    const from = packageOf(root, declarations[0].getSourceFile().fileName);
    if (from !== null && !Object.hasOwn(INLINED_PACKAGES, from))
      return imported
        ? { foreign: imported }
        : topLevel(declarations[0])
          ? { foreign: { name: name.text, module: from } }
          : null;
    if (declarations.some(ts.isSourceFile))
      throw new Error(
        `api-snapshot: ${name.text} is a namespace import of ${from ?? "this package"}; import its names instead`,
      );
    return topLevel(declarations[0]) ? { symbol, from } : null;
  }

  // Every declaration that goes in a snapshot: which file holds it, and under which name.
  const placed = new Map();
  const files = new Map();
  const file = (name) => {
    if (!files.has(name))
      files.set(name, {
        exports: [],
        declared: [],
        reached: [],
        elsewhere: [],
        foreign: new Map(),
      });
    return files.get(name);
  };
  const queue = [];
  function place(symbol, from, name, entry, exported) {
    const known = placed.get(symbol);
    if (known) return known;
    const spot = {
      symbol,
      name,
      file: from === null ? entry : INLINED_PACKAGES[from],
      list: exported || from !== null ? "declared" : "reached",
    };
    placed.set(symbol, spot);
    queue.push(spot);
    return spot;
  }

  for (const entry of entries) {
    const source = program.getSourceFile(entry.types);
    const moduleSymbol = source && checker.getSymbolAtLocation(source);
    if (!moduleSymbol)
      throw new Error(`api-snapshot: ${entry.types} is not a module`);
    const target = file(entry.name);
    for (const exported of checker
      .getExportsOfModule(moduleSymbol)
      .sort((a, b) => compare(a.name, b.name))) {
      target.exports.push(exported.name);
      const symbol = resolveAlias(exported);
      const declaration = symbol.declarations?.[0];
      if (!declaration)
        throw new Error(
          `api-snapshot: cannot resolve ${exported.name} of ${entry.types}; run npm install`,
        );
      const from = packageOf(root, declaration.getSourceFile().fileName);
      if (from !== null && !Object.hasOwn(INLINED_PACKAGES, from)) {
        target.foreign.set(`${exported.name}\0${from}`, {
          name: exported.name,
          module: from,
        });
        continue;
      }
      const spot = place(symbol, from, exported.name, entry.name, true);
      if (spot.file !== entry.name || spot.name !== exported.name)
        target.elsewhere.push({
          name: exported.name,
          file: spot.file,
          as: spot.name,
        });
    }
  }

  for (let next = queue.shift(); next; next = queue.shift()) {
    const statements = new Set(
      next.symbol.declarations.map((node) => topLevel(node)).filter(Boolean),
    );
    const text = [...statements]
      .map((statement) => print(statement, next))
      .join("\n");
    file(next.file)[next.list].push({ name: next.name, text });
  }

  function print(statement, owner) {
    const source = statement.getSourceFile();
    const used = file(owner.file);
    /** The name to print for `identifier`; places what it refers to. */
    const printedName = (identifier) => {
      const target = targetOf(identifier);
      if (!target) return identifier.text;
      if (target.foreign) {
        const { name, module } = target.foreign;
        used.foreign.set(`${name}\0${module}`, target.foreign);
        return name;
      }
      return place(
        target.symbol,
        target.from,
        target.symbol.name,
        owner.file,
        false,
      ).name;
    };
    const { transformed, dispose } = ts.transform(statement, [
      (context) => {
        const { factory } = context;
        const visit = (node) => {
          if (ts.isImportTypeNode(node))
            throw new Error(
              `api-snapshot: ${source.fileName} has the inline type ${node.getText()}; give the source an explicit type`,
            );
          // Whether a module exports a name is the entry's list, not the declaration.
          if (
            node.kind === ts.SyntaxKind.ExportKeyword ||
            node.kind === ts.SyntaxKind.DefaultKeyword ||
            node.kind === ts.SyntaxKind.DeclareKeyword
          )
            return undefined;
          if (ts.isQualifiedName(node))
            return factory.updateQualifiedName(
              node,
              ts.visitNode(node.left, visit),
              node.right,
            );
          if (ts.isPropertyAccessExpression(node))
            return factory.updatePropertyAccessExpression(
              node,
              ts.visitNode(node.expression, visit),
              node.name,
            );
          if (ts.isVariableDeclarationList(node))
            return factory.updateVariableDeclarationList(
              node,
              node.declarations
                .filter(
                  (each) =>
                    checker.getSymbolAtLocation(each.name) === owner.symbol,
                )
                .map((each) => ts.visitNode(each, visit)),
            );
          if (ts.isIdentifier(node)) {
            const name = printedName(node);
            return name === node.text ? node : factory.createIdentifier(name);
          }
          return ts.visitEachChild(node, visit, context);
        };
        return (root) => ts.visitNode(root, visit);
      },
    ]);
    const text = printer.printNode(
      ts.EmitHint.Unspecified,
      transformed[0],
      source,
    );
    dispose();
    return text;
  }

  for (const [name, content] of files) {
    content.declared.sort(byName);
    content.reached.sort(byName);
    content.foreign = [...content.foreign.values()].sort(
      (a, b) => compare(a.name, b.name) || compare(a.module, b.module),
    );
    const seen = new Set();
    for (const each of [
      ...content.declared,
      ...content.reached,
      ...content.foreign,
    ]) {
      if (seen.has(each.name))
        throw new Error(
          `api-snapshot: two different declarations in ${name} are called ${each.name}`,
        );
      seen.add(each.name);
    }
  }
  return files;
}

/** By code unit, so the order does not depend on the machine's locale. */
function compare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function byName(a, b) {
  return compare(a.name, b.name);
}
