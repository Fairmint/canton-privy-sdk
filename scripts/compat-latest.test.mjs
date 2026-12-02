import assert from "node:assert/strict";
import test from "node:test";

import { applyLatest } from "./compat-latest.mjs";

test("pins the latest Privy and hashing releases, and overrides hashing", () => {
  const pkg = { devDependencies: { "@privy-io/node": "0.42.0" } };
  const chosen = applyLatest(
    pkg,
    (name) => `9.9.9-${name.length}`,
    () => undefined,
  );
  assert.equal(pkg.devDependencies["@privy-io/node"], chosen["@privy-io/node"]);
  assert.deepEqual(Object.keys(chosen).sort(), [
    "@canton-network/core-tx-hashing",
    "@privy-io/expo",
    "@privy-io/node",
    "@privy-io/react-auth",
  ]);
  assert.equal(
    pkg.overrides["@canton-network/core-tx-hashing"],
    chosen["@canton-network/core-tx-hashing"],
  );
});

test("moves react-auth's companion pins to the chosen release's own", () => {
  const pkg = {
    devDependencies: {
      "@privy-io/react-auth": "3.52.1",
      "@privy-io/js-sdk-core": "0.81.0",
      "@privy-io/api-base": "2.1.1",
    },
  };
  const deps = {
    "@privy-io/react-auth@3.52.2 @privy-io/js-sdk-core": "0.82.0",
    "@privy-io/js-sdk-core@0.82.0 @privy-io/api-base": "2.1.2",
  };
  const chosen = applyLatest(
    pkg,
    (name) => (name === "@privy-io/react-auth" ? "3.52.2" : "1.0.0"),
    (name, version, dependency) => deps[`${name}@${version} ${dependency}`],
  );
  assert.equal(pkg.devDependencies["@privy-io/js-sdk-core"], "0.82.0");
  assert.equal(pkg.devDependencies["@privy-io/api-base"], "2.1.2");
  assert.equal(chosen["@privy-io/js-sdk-core"], "0.82.0");
});
