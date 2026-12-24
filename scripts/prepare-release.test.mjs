import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  assertReleaseTagIntegrity,
  nextVersion,
  planRelease,
} from "./prepare-release.mjs";
import { versionSource } from "./write-version.mjs";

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

/** A git repository holding the release scripts at package version 0.2.0, tagged v0.2.0, then one commit per name. */
function releaseRepository(t, commits) {
  const root = mkdtempSync(join(tmpdir(), "canton-privy-sdk-release-"));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const git = (...args) =>
    execFileSync(
      "git",
      [
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@example.com",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "tag.gpgsign=false",
        ...args,
      ],
      { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    ).trim();
  mkdirSync(join(root, "scripts"));
  mkdirSync(join(root, "src", "core"), { recursive: true });
  for (const script of ["prepare-release.mjs", "write-version.mjs"]) {
    cpSync(
      fileURLToPath(new URL(script, import.meta.url)),
      join(root, "scripts", script),
    );
  }
  writeFileSync(
    join(root, "package.json"),
    JSON.stringify({ name: "example", version: "0.2.0", type: "module" }),
  );
  writeFileSync(
    join(root, "src", "core", "version.ts"),
    versionSource("0.2.0"),
  );
  git("init", "--quiet");
  git("add", ".");
  git("commit", "--quiet", "-m", "Release 0.2.0");
  git("tag", "-a", "v0.2.0", "-m", "Release v0.2.0");
  const shas = commits.map((name) => {
    git("commit", "--quiet", "--allow-empty", "-m", name);
    return git("rev-parse", "HEAD");
  });
  const prepare = (env = {}, ...args) =>
    spawnSync(process.execPath, ["scripts/prepare-release.mjs", ...args], {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env,
        GITHUB_OUTPUT: "",
        CONFIRM_PUBLISHED_VERSION: "",
        RELEASE_AUTO_PATCH: "true",
        ...env,
      },
    });
  const version = () =>
    JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
  return { git, prepare, root, shas, version };
}

test("refuses to publish from a commit that does not contain the latest release", (t) => {
  const { git, prepare, shas, version } = releaseRepository(t, ["old", "new"]);
  git("tag", "-a", "v0.2.1", "-m", "Release v0.2.1");
  // Re-running the old commit's failed run: a newer release came out meanwhile.
  git("checkout", "--quiet", shas[0]);
  const stale = prepare();
  assert.equal(stale.status, 1);
  assert.match(stale.stderr, /HEAD does not contain v0\.2\.1/u);
  assert.equal(version(), "0.2.0");
  // Confirming a published version would tag this commit, so it is refused too.
  const confirmed = prepare({
    RELEASE_AUTO_PATCH: "false",
    CONFIRM_PUBLISHED_VERSION: "0.2.2",
  });
  assert.equal(confirmed.status, 1);
  assert.match(confirmed.stderr, /HEAD does not contain v0\.2\.1/u);
  // A manual run that publishes nothing still targets the latest release, to repair it.
  const repair = prepare({ RELEASE_AUTO_PATCH: "false" });
  assert.equal(repair.status, 0, repair.stderr);
  assert.match(repair.stdout, /Already released example@0\.2\.1/u);
});

test("publishes from a commit that contains the latest release, or is it", (t) => {
  const { git, prepare, shas, version } = releaseRepository(t, ["one", "two"]);
  git("tag", "-a", "v0.2.1", "-m", "Release v0.2.1", shas[0]);
  assert.equal(prepare().status, 0);
  assert.equal(version(), "0.2.2");
  git("checkout", "--quiet", "--force", shas[0]);
  assert.equal(prepare().status, 0);
  assert.equal(version(), "0.2.2");
});

test("a public API change is never a patch", (t) => {
  const { git, prepare, root, version } = releaseRepository(t, []);
  const commit = (message) => {
    git("add", ".");
    git("commit", "--quiet", "-m", message);
  };
  const setVersion = (next) => {
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ name: "example", version: next, type: "module" }),
    );
    writeFileSync(join(root, "src", "core", "version.ts"), versionSource(next));
  };
  const check = () => prepare({}, "--check-api-version");
  mkdirSync(join(root, "api"));
  writeFileSync(join(root, "api", "server.api.md"), "one\n");
  commit("Change the API");
  for (const refused of [check(), prepare()]) {
    assert.equal(refused.status, 1);
    assert.match(
      refused.stderr,
      /changed since v0\.2\.0 \(api\/server\.api\.md\)/u,
    );
  }
  assert.equal(version(), "0.2.0");

  setVersion("0.2.1");
  commit("Set a patch version by hand");
  for (const refused of [check(), prepare()]) {
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /changed since v0\.2\.0/u);
  }

  setVersion("0.3.0");
  commit("Set the version");
  assert.equal(check().status, 0);
  const minor = prepare();
  assert.equal(minor.status, 0, minor.stderr);
  assert.match(minor.stdout, /Prepared example@0\.3\.0/u);
  git("tag", "-a", "v0.3.0", "-m", "Release v0.3.0");

  // Nothing in api/ since the release: the automatic patch goes out.
  git("commit", "--quiet", "--allow-empty", "-m", "Fix");
  assert.equal(check().status, 0);
  assert.equal(prepare().status, 0);
  assert.equal(version(), "0.3.1");
});

test("a public API change does not stop a repair, or a branch without it", (t) => {
  const { git, prepare, root, shas, version } = releaseRepository(t, ["fix"]);
  // An automatic patch: package.json still says 0.2.0.
  git("tag", "-a", "v0.2.1", "-m", "Release v0.2.1");
  mkdirSync(join(root, "api"));
  writeFileSync(join(root, "api", "server.api.md"), "one\n");
  git("add", ".");
  git("commit", "--quiet", "-m", "Change the API");
  assert.equal(prepare().status, 1);
  // The published patch had no API change, so this commit is not the one to tag.
  const confirmed = prepare({
    RELEASE_AUTO_PATCH: "false",
    CONFIRM_PUBLISHED_VERSION: "0.2.2",
  });
  assert.equal(confirmed.status, 1);
  assert.match(confirmed.stderr, /changed since v0\.2\.1/u);
  const repair = prepare({ RELEASE_AUTO_PATCH: "false" });
  assert.equal(repair.status, 0, repair.stderr);
  assert.equal(version(), "0.2.1");

  // A branch from before a release that changed the API.
  git("checkout", "--quiet", "--force", "HEAD");
  git("tag", "-a", "v0.3.0", "-m", "Release v0.3.0");
  git("checkout", "--quiet", shas[0]);
  const behind = prepare({}, "--check-api-version");
  assert.equal(behind.status, 0, behind.stderr);
});
