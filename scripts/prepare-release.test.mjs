import assert from "node:assert/strict";
import test from "node:test";

import { assertReleaseTagIntegrity, planRelease } from "./prepare-release.mjs";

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

test("skips a release that is already published and tagged", () => {
  assert.deepEqual(planRelease("0.1.0", ["0.1.0"]), {
    version: "0.1.0",
    shouldPublish: false,
    shouldTag: false,
  });
});

test("requires an explicit version bump instead of mutating the runner", () => {
  assert.throws(
    () => planRelease("0.1.0-rc.1", ["0.1.0-rc.2"]),
    /set an explicit version newer/u,
  );
});

test("never republishes an older tagged candidate after a newer version", () => {
  assert.throws(
    () => planRelease("0.1.0-rc.1", ["0.1.0-rc.1", "0.1.0-rc.2"]),
    /set an explicit version newer/u,
  );
});

test("validates that an existing release tag points to the same package version", () => {
  assert.doesNotThrow(() =>
    assertReleaseTagIntegrity("0.1.0-rc.1", "0.1.0-rc.1", true),
  );
  assert.throws(
    () => assertReleaseTagIntegrity("0.1.0-rc.1", "0.0.24", true),
    /points to package version/u,
  );
  assert.throws(
    () => assertReleaseTagIntegrity("0.1.0-rc.1", "0.1.0-rc.1", false),
    /not an ancestor of HEAD/u,
  );
});
