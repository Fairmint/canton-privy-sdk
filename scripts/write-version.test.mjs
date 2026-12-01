import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { versionSource } from "./write-version.mjs";

test("renders the version as a string constant", () => {
  assert.match(
    versionSource("1.2.3-rc.4"),
    /export const CANTON_PRIVY_SDK_VERSION = "1\.2\.3-rc\.4";\n$/,
  );
});

test("the committed file matches package.json", () => {
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  assert.equal(
    readFileSync(new URL("../src/core/version.ts", import.meta.url), "utf8"),
    versionSource(version),
  );
});
