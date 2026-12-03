import assert from "node:assert/strict";
import test from "node:test";

import {
  assertReleaseTagIntegrity,
  nextPatch,
  planRelease,
} from "./prepare-release.mjs";

test("publishes and tags a new explicit release candidate", () => {
  assert.deepEqual(planRelease("0.1.0-rc.1", ["0.0.24"]), {
    version: "0.1.0-rc.1",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("publishes and tags an untagged version", () => {
  assert.deepEqual(planRelease("0.1.0-rc.1", []), {
    version: "0.1.0-rc.1",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("allows exact human-confirmed publish-before-tag recovery", () => {
  assert.deepEqual(
    planRelease("0.1.0-rc.1", [], {
      confirmedPublishedVersion: "0.1.0-rc.1",
    }),
    {
      version: "0.1.0-rc.1",
      shouldPublish: false,
      shouldTag: true,
    },
  );
});

test("rejects recovery confirmation for a different package version", () => {
  assert.throws(
    () =>
      planRelease("0.1.0-rc.1", [], {
        confirmedPublishedVersion: "0.1.0-rc.2",
      }),
    /does not match package version/u,
  );
});

test("accepts an explicitly advanced release candidate", () => {
  assert.deepEqual(planRelease("0.1.0-rc.2", ["0.1.0-rc.1"]), {
    version: "0.1.0-rc.2",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("promotes an explicit stable release after candidates", () => {
  assert.deepEqual(planRelease("0.1.0", ["0.1.0-rc.2"]), {
    version: "0.1.0",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("publishes the next patch when package.json's version is already released", () => {
  assert.deepEqual(planRelease("0.2.0", ["0.2.0-rc.0", "0.2.0"]), {
    version: "0.2.1",
    shouldPublish: true,
    shouldTag: true,
  });
  assert.deepEqual(planRelease("0.2.0", ["0.2.0", "0.2.1", "0.2.2"]), {
    version: "0.2.3",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("publishes the release a tagged candidate was for, then patches", () => {
  assert.deepEqual(planRelease("0.1.0-rc.1", ["0.1.0-rc.1", "0.1.0-rc.2"]), {
    version: "0.1.0",
    shouldPublish: true,
    shouldTag: true,
  });
  assert.equal(nextPatch("0.2.0-rc.0"), "0.2.0");
  assert.equal(nextPatch("0.2.0"), "0.2.1");
  assert.equal(nextPatch("0.2.0-rc.0", new Set(["0.2.0"])), "0.2.1");
});

test("publishes an explicit minor bump as it is", () => {
  assert.deepEqual(planRelease("0.3.0", ["0.2.0", "0.2.1"]), {
    version: "0.3.0",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("validates that an existing release tag points to the same package version", () => {
  assert.doesNotThrow(() =>
    assertReleaseTagIntegrity("0.1.0-rc.1", "0.1.0-rc.1", true),
  );
  // A tag made by an automatic patch release points at an older package.json version.
  assert.doesNotThrow(() => assertReleaseTagIntegrity("0.2.1", "0.2.0", true));
  assert.throws(
    () => assertReleaseTagIntegrity("0.1.0-rc.1", "0.2.0", true),
    /points to package version/u,
  );
  assert.throws(
    () => assertReleaseTagIntegrity("0.1.0-rc.1", "0.1.0-rc.1", false),
    /not an ancestor of HEAD/u,
  );
});
