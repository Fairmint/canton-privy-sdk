import assert from "node:assert/strict";
import test from "node:test";

import { applyLatest } from "./compat-latest.mjs";

test("pins the latest Privy and hashing releases, and overrides hashing", () => {
  const pkg = { devDependencies: { "@privy-io/node": "0.42.0" } };
  const chosen = applyLatest(pkg, (name) => `9.9.9-${name.length}`);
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
