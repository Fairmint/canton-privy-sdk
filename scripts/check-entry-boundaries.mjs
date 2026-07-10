import { readFileSync } from "node:fs";

const browser = readFileSync(
  new URL("../dist/browser.js", import.meta.url),
  "utf8",
);
const root = readFileSync(new URL("../dist/index.js", import.meta.url), "utf8");

for (const [label, source] of [
  ["root", root],
  ["browser", browser],
]) {
  for (const forbidden of [
    /from ["']node:/u,
    /from ["']\.\/server\.js["']/u,
    /authorizationPrivateKey/u,
    /authorizationKeyRef/u,
    /rawSign/u,
  ]) {
    if (forbidden.test(source)) {
      throw new Error(
        `${label} entry contains forbidden server code: ${forbidden}`,
      );
    }
  }
}

console.log("Browser/server entry boundaries passed.");
