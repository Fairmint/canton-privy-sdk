import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { versionSource } from "./write-version.mjs";

// Every push to main publishes. When package.json's version is already released, the next patch is published instead:
// package.json and src/core/version.ts are rewritten in the CI workspace only, never committed back.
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
  });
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
  if (confirmedPublishedVersion === version && plan.shouldTag) {
    console.log(
      `Human-confirmed ${packageJson.name}@${version} is already published; the workflow will create only the missing tag.`,
    );
  }
  writeGitHubOutput("version", plan.version);
  writeGitHubOutput("should_publish", String(plan.shouldPublish));
  writeGitHubOutput("should_tag", String(plan.shouldTag));
  return plan;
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
  if (
    confirmedPublishedVersion &&
    confirmedPublishedVersion !== currentVersion
  ) {
    throw new Error(
      `Confirmed published version ${confirmedPublishedVersion} does not match package version ${currentVersion}.`,
    );
  }
  const latest = [...tagged].reduce(
    (selected, version) =>
      !selected || compareSemver(version, selected) > 0 ? version : selected,
    null,
  );
  if (
    confirmedPublishedVersion ||
    latest === null ||
    compareSemver(currentVersion, latest) > 0
  ) {
    return {
      version: currentVersion,
      shouldPublish:
        !tagged.has(currentVersion) &&
        confirmedPublishedVersion !== currentVersion,
      shouldTag: !tagged.has(currentVersion),
    };
  }
  return {
    version: nextPatch(latest, tagged),
    shouldPublish: true,
    shouldTag: true,
  };
}

/**
 * The release after `latest`: a prerelease's own version (0.2.0-rc.0 → 0.2.0), else the next patch (0.2.0 → 0.2.1),
 * skipping any version already tagged.
 */
export function nextPatch(latest, tagged = new Set()) {
  const { core, prerelease } = parseSemver(latest);
  let [major, minor, patch] = core;
  if (prerelease === null) patch += 1;
  let next = `${major}.${minor}.${patch}`;
  while (tagged.has(next)) {
    patch += 1;
    next = `${major}.${minor}.${patch}`;
  }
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
  assertReleaseTagIntegrity(
    version,
    taggedPackageVersion,
    ancestor.status === 0,
  );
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
  prepareRelease();
}
