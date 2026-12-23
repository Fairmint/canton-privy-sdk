import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { versionSource } from "./write-version.mjs";

// Every push to main publishes (RELEASE_AUTO_PATCH=true). When package.json's version is already released, the next
// patch is published instead: package.json and src/core/version.ts are rewritten in the CI workspace only, never
// committed back.
export function prepareRelease() {
  const packageUrl = new URL("../package.json", import.meta.url);
  const packageJson = JSON.parse(readFileSync(packageUrl, "utf8"));
  const version = packageJson.version;
  // src/core/version.ts is generated from package.json at build; a release never edits it by hand.
  const versionFile = new URL("../src/core/version.ts", import.meta.url);
  if (readFileSync(versionFile, "utf8") !== versionSource(version)) {
    throw new Error(
      "src/core/version.ts does not match package.json: run `node scripts/write-version.mjs`.",
    );
  }
  const confirmedPublishedVersion =
    process.env.CONFIRM_PUBLISHED_VERSION?.trim() || undefined;
  const taggedVersions = getTaggedVersions();
  if (taggedVersions.includes(version)) {
    assertCurrentReleaseTag(version);
  }
  const plan = planRelease(version, taggedVersions, {
    confirmedPublishedVersion,
    // Only a push to main takes the next patch; a manual run releases package.json's version or nothing.
    autoPatch: process.env.RELEASE_AUTO_PATCH === "true",
  });
  const latest = latestVersion(taggedVersions);
  if (
    latest !== null &&
    (plan.shouldPublish || plan.shouldTag) &&
    !isAncestorOfHead(`v${latest}`)
  ) {
    // Re-running an old run after a newer release would publish the older code as the newest version.
    throw new Error(
      `HEAD does not contain v${latest}: a newer release is out, so nothing is published from this commit.`,
    );
  }
  // A manual run that only repairs the latest release releases nothing.
  if (plan.shouldPublish || plan.shouldTag) {
    assertApiVersion(plan.version, latest);
  }
  if (plan.version !== version) {
    packageJson.version = plan.version;
    writeFileSync(packageUrl, `${JSON.stringify(packageJson, null, 2)}\n`);
    writeFileSync(versionFile, versionSource(plan.version));
    console.log(
      `${packageJson.name}@${version} is already released: publishing ${plan.version}.`,
    );
  }
  const message =
    plan.shouldPublish || plan.shouldTag ? "Prepared" : "Already released";
  console.log(`${message} ${packageJson.name}@${plan.version}`);
  if (confirmedPublishedVersion === plan.version && plan.shouldTag) {
    console.log(
      `Human-confirmed ${packageJson.name}@${plan.version} is already published; the workflow will create only the missing tag.`,
    );
  }
  writeGitHubOutput("version", plan.version);
  writeGitHubOutput("should_publish", String(plan.shouldPublish));
  writeGitHubOutput("should_tag", String(plan.shouldTag));
  return plan;
}

/**
 * Refuses to let a change of the public API (`api/`) go out as a patch after a stable release, automatic or set by hand:
 * a person sets the minor or major version. Which of the two, and a break that `api/` does not show (a changed default),
 * stay a reviewer's call.
 */
function assertApiVersion(version, latest) {
  if (latest === null) return;
  const released = parseSemver(latest);
  if (released.prerelease !== null) return;
  const { core } = parseSemver(version);
  const advances =
    compareSemver(version, latest) > 0 &&
    (core[0] !== released.core[0] || core[1] !== released.core[1]);
  if (advances) return;
  const diff = spawnSync(
    "git",
    // From the merge base: a branch behind the release did not make the release's own changes.
    ["diff", "--name-only", `v${latest}^{commit}...HEAD`, "--", "api"],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  );
  if (diff.error) throw diff.error;
  if (diff.status !== 0) {
    throw new Error(`Could not compare api/ with v${latest}: ${diff.stderr}`);
  }
  const changed = diff.stdout.trim().split("\n").filter(Boolean);
  if (changed.length > 0) {
    throw new Error(
      `The public API changed since v${latest} (${changed.join(", ")}), so this is not a patch. Set the next minor or major version in package.json (docs/versioning.md) and run \`npm run build\`.`,
    );
  }
}

/** The pull request's check of the same rule, before a merge to main would fail to publish. Writes nothing. */
function checkApiVersion() {
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  const latest = latestVersion(getTaggedVersions());
  assertApiVersion(version, latest);
  console.log(
    `The version ${version} fits the public API changes since ${latest === null ? "the start" : `v${latest}`}.`,
  );
}

export function assertReleaseTagIntegrity(
  version,
  taggedPackageVersion,
  isAncestor,
) {
  // A tag made by an automatic patch release points at a commit whose package.json names an older version.
  if (compareSemver(taggedPackageVersion, version) > 0) {
    throw new Error(
      `Release tag v${version} points to package version ${String(taggedPackageVersion)}.`,
    );
  }
  if (!isAncestor) {
    throw new Error(`Release tag v${version} is not an ancestor of HEAD.`);
  }
}

export function planRelease(currentVersion, taggedVersions, options = {}) {
  parseSemver(currentVersion);
  const tagged = new Set(taggedVersions.filter(Boolean));
  const confirmedPublishedVersion = options.confirmedPublishedVersion?.trim();
  // Confirming a published version (a manual recovery) may name the patch an automatic release computed.
  const autoPatch = options.autoPatch || Boolean(confirmedPublishedVersion);
  const latest = latestVersion([...tagged]);
  if (
    latest !== null &&
    compareSemver(currentVersion, latest) <= 0 &&
    !autoPatch
  ) {
    // A manual run with nothing new to release targets the latest tagged release, so the workflow's later steps
    // repair that release (its GitHub release and example DAR), automatic patches included, and publish nothing.
    return { version: latest, shouldPublish: false, shouldTag: false };
  }
  const version =
    latest === null || compareSemver(currentVersion, latest) > 0
      ? currentVersion
      : nextVersion(latest, tagged);
  // Recovery: a version npm already has but that has no tag yet (its tag push failed) is tagged, not republished.
  // It may be package.json's version or the patch an automatic release computes.
  if (confirmedPublishedVersion && confirmedPublishedVersion !== version) {
    throw new Error(
      `Confirmed published version ${confirmedPublishedVersion} does not match the version to release, ${version}.`,
    );
  }
  return {
    version,
    shouldPublish:
      !tagged.has(version) && confirmedPublishedVersion !== version,
    shouldTag: !tagged.has(version),
  };
}

/** The highest of `versions`, or null when there is none. */
function latestVersion(versions) {
  return versions.reduce(
    (selected, version) =>
      !selected || compareSemver(version, selected) > 0 ? version : selected,
    null,
  );
}

/**
 * The automatic release after `latest`: the next patch (0.2.0 → 0.2.1), or the next candidate of a prerelease
 * (0.3.0-rc.0 → 0.3.0-rc.1), so a candidate never becomes a stable `latest` release without a person setting its
 * version. Versions already tagged are skipped.
 */
export function nextVersion(latest, tagged = new Set()) {
  const { core, prerelease } = parseSemver(latest);
  const [major, minor] = core;
  let patch = core[2];
  if (prerelease !== null) {
    const match = /^(.*?)(\d+)$/u.exec(prerelease);
    if (!match) {
      throw new Error(
        `Cannot pick the release after ${latest}; set an explicit version.`,
      );
    }
    let counter = Number.parseInt(match[2], 10);
    let next;
    do {
      counter += 1;
      next = `${major}.${minor}.${patch}-${match[1]}${counter}`;
    } while (tagged.has(next));
    return next;
  }
  let next;
  do {
    patch += 1;
    next = `${major}.${minor}.${patch}`;
  } while (tagged.has(next));
  return next;
}

function getTaggedVersions() {
  return execFileSync("git", ["tag", "--list", "v[0-9]*"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  })
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((tag) => tag.replace(/^v/, ""));
}

function assertCurrentReleaseTag(version) {
  const tag = `v${version}`;
  let taggedPackageVersion;
  try {
    taggedPackageVersion = JSON.parse(
      execFileSync("git", ["show", `${tag}:package.json`], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "inherit"],
      }),
    ).version;
  } catch (cause) {
    throw new Error(`Could not validate package.json at release tag ${tag}.`, {
      cause,
    });
  }
  assertReleaseTagIntegrity(
    version,
    taggedPackageVersion,
    isAncestorOfHead(tag),
  );
}

function isAncestorOfHead(tag) {
  const ancestor = spawnSync(
    "git",
    ["merge-base", "--is-ancestor", `${tag}^{commit}`, "HEAD"],
    {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    },
  );
  if (ancestor.error) throw ancestor.error;
  if (ancestor.status !== 0 && ancestor.status !== 1) {
    throw new Error(
      `Could not determine whether release tag ${tag} is an ancestor of HEAD.`,
    );
  }
  return ancestor.status === 0;
}

export function compareSemver(left, right) {
  const leftVersion = parseSemver(left);
  const rightVersion = parseSemver(right);
  for (let index = 0; index < 3; index += 1) {
    if (leftVersion.core[index] !== rightVersion.core[index]) {
      return leftVersion.core[index] > rightVersion.core[index] ? 1 : -1;
    }
  }
  if (leftVersion.prerelease === null && rightVersion.prerelease === null)
    return 0;
  if (leftVersion.prerelease === null) return 1;
  if (rightVersion.prerelease === null) return -1;
  return comparePrerelease(leftVersion.prerelease, rightVersion.prerelease);
}

function parseSemver(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(version);
  if (!match) throw new Error(`Expected a semver version, got ${version}`);
  return {
    core: match.slice(1, 4).map((part) => Number.parseInt(part, 10)),
    prerelease: match[4] ?? null,
  };
}

function comparePrerelease(left, right) {
  const leftParts = left.split(".");
  const rightParts = right.split(".");
  const length = Math.max(leftParts.length, rightParts.length);
  for (let index = 0; index < length; index += 1) {
    const leftPart = leftParts[index];
    const rightPart = rightParts[index];
    if (leftPart === undefined) return -1;
    if (rightPart === undefined) return 1;
    if (leftPart === rightPart) continue;
    const leftNumber = /^\d+$/.test(leftPart)
      ? Number.parseInt(leftPart, 10)
      : null;
    const rightNumber = /^\d+$/.test(rightPart)
      ? Number.parseInt(rightPart, 10)
      : null;
    if (leftNumber !== null && rightNumber !== null)
      return leftNumber > rightNumber ? 1 : -1;
    if (leftNumber !== null) return -1;
    if (rightNumber !== null) return 1;
    return leftPart > rightPart ? 1 : -1;
  }
  return 0;
}

function writeGitHubOutput(name, value) {
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  if (process.argv[2] === "--check-api-version") checkApiVersion();
  else prepareRelease();
}
