import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { applyLatest, outsidePeerRange } from "./compat-latest.mjs";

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

const peers = {
  peerDependencies: {
    "@privy-io/node": ">=0.42.0 <0.44.0",
    "@privy-io/react-auth": ">=3.51.4 <4",
  },
};

test("names the chosen releases outside the peer range", () => {
  assert.deepEqual(
    outsidePeerRange(peers, {
      "@privy-io/node": "0.44.0",
      "@privy-io/react-auth": "4.0.0",
      "@canton-network/core-tx-hashing": "9.0.0",
    }),
    [
      {
        name: "@privy-io/node",
        version: "0.44.0",
        range: ">=0.42.0 <0.44.0",
      },
      { name: "@privy-io/react-auth", version: "4.0.0", range: ">=3.51.4 <4" },
    ],
  );
  for (const [name, version] of [
    ["@privy-io/node", "0.41.9"],
    ["@privy-io/react-auth", "3.51.3"],
    // npm's ranges do not match a prerelease.
    ["@privy-io/node", "0.43.0-beta.1"],
  ]) {
    assert.equal(outsidePeerRange(peers, { [name]: version }).length, 1);
  }
});

test("accepts the chosen releases inside the peer range, both ends checked", () => {
  for (const [name, version] of [
    ["@privy-io/node", "0.42.0"],
    ["@privy-io/node", "0.43.12"],
    ["@privy-io/react-auth", "3.51.4"],
    ["@privy-io/react-auth", "3.100.0"],
  ]) {
    assert.deepEqual(outsidePeerRange(peers, { [name]: version }), []);
  }
});

test("reads every Privy peer range package.json declares, and refuses another form", () => {
  const pkg = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  assert.deepEqual(outsidePeerRange(pkg, pkg.devDependencies), []);
  assert.throws(
    () =>
      outsidePeerRange(
        { peerDependencies: { "@privy-io/node": "^0.42.0" } },
        { "@privy-io/node": "0.42.0" },
      ),
    /peer range of @privy-io\/node/u,
  );
});
