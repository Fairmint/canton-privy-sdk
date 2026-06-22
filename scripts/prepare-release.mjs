import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

const packageJsonPath = new URL("../package.json", import.meta.url);
const packageJson = JSON.parse(readFileSync(packageJsonPath, "utf8"));
const packageName = packageJson.name;
const currentVersion = packageJson.version;
const publishedVersion = getLatestKnownVersion(packageName);

if (publishedVersion && compareSemver(currentVersion, publishedVersion) <= 0) {
  packageJson.version = incrementPatch(publishedVersion);
  writeFileSync(packageJsonPath, `${JSON.stringify(packageJson, null, 2)}\n`);
  console.log(`Prepared ${packageName}@${packageJson.version}`);
} else {
  console.log(`Prepared ${packageName}@${currentVersion}`);
}

function getLatestKnownVersion(name) {
  const versions = [getPublishedVersion(name), getLatestTaggedVersion()].filter(
    Boolean,
  );
  return versions.reduce(
    (latest, version) =>
      !latest || compareSemver(version, latest) > 0 ? version : latest,
    null,
  );
}

function getPublishedVersion(name) {
  try {
    const output = execFileSync("npm", ["view", name, "version", "--json"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    return JSON.parse(output);
  } catch {
    return null;
  }
}

function getLatestTaggedVersion() {
  try {
    const output = execFileSync(
      "git",
      ["tag", "--list", "v[0-9]*", "--sort=-v:refname"],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      },
    )
      .trim()
      .split("\n")
      .find(Boolean);
    return output ? output.replace(/^v/, "") : null;
  } catch {
    return null;
  }
}

function compareSemver(left, right) {
  const leftParts = parseSemver(left);
  const rightParts = parseSemver(right);

  for (let index = 0; index < 3; index += 1) {
    if (leftParts[index] !== rightParts[index]) {
      return leftParts[index] > rightParts[index] ? 1 : -1;
    }
  }
  return 0;
}

function incrementPatch(version) {
  const [major, minor, patch] = parseSemver(version);
  return `${major}.${minor}.${patch + 1}`;
}

function parseSemver(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-.+)?$/.exec(version);
  if (!match) {
    throw new Error(`Expected a semver version, got ${version}`);
  }
  return match.slice(1).map((part) => Number.parseInt(part, 10));
}
