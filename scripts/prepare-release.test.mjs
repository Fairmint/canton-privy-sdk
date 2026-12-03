import assert from "node:assert/strict";
import test from "node:test";

import {
  assertReleaseTagIntegrity,
  nextVersion,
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
    /does not match the version to release/u,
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

const auto = { autoPatch: true };

test("a push publishes the next patch when package.json's version is already released", () => {
  assert.deepEqual(planRelease("0.2.0", ["0.2.0-rc.0", "0.2.0"], auto), {
    version: "0.2.1",
    shouldPublish: true,
    shouldTag: true,
  });
  assert.deepEqual(planRelease("0.2.0", ["0.2.0", "0.2.1", "0.2.2"], auto), {
    version: "0.2.3",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("a push after a tagged candidate publishes the next candidate, never the stable release", () => {
  assert.deepEqual(planRelease("0.3.0-rc.0", ["0.2.5", "0.3.0-rc.0"], auto), {
    version: "0.3.0-rc.1",
    shouldPublish: true,
    shouldTag: true,
  });
  assert.equal(nextVersion("0.2.0"), "0.2.1");
  assert.equal(
    nextVersion("0.3.0-rc.0", new Set(["0.3.0-rc.1"])),
    "0.3.0-rc.2",
  );
});

test("an explicit minor bump is published as it is", () => {
  assert.deepEqual(planRelease("0.3.0", ["0.2.0", "0.2.1"], auto), {
    version: "0.3.0",
    shouldPublish: true,
    shouldTag: true,
  });
});

test("a manual run without a new version publishes nothing and targets the latest tagged release", () => {
  // The workflow's later steps then repair that release (an automatic patch's DAR, for instance).
  assert.deepEqual(planRelease("0.2.0", ["0.2.0", "0.2.1"]), {
    version: "0.2.1",
    shouldPublish: false,
    shouldTag: false,
  });
  assert.deepEqual(planRelease("0.1.0-rc.1", ["0.1.0-rc.2"]), {
    version: "0.1.0-rc.2",
    shouldPublish: false,
    shouldTag: false,
  });
});

test("an automatic patch npm has but whose tag push failed is tagged, not republished", () => {
  assert.deepEqual(
    planRelease("0.2.0", ["0.2.0"], { confirmedPublishedVersion: "0.2.1" }),
    { version: "0.2.1", shouldPublish: false, shouldTag: true },
  );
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
