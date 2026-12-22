/**
 * Steps of `.github/workflows/publish.yml`: the publish step against a stub `npm` and `sleep`, the tag steps against a
 * local repository. The workflow itself runs only on `main`, where a mistake would show up as a failed or wrong release.
 */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

const workflow = readFileSync(
  new URL("../.github/workflows/publish.yml", import.meta.url),
  "utf8",
);

/** The `run: |` script of the step called `name`. */
function stepScript(name) {
  const lines = workflow.split("\n");
  const start = lines.indexOf(`      - name: ${name}`);
  assert.notEqual(start, -1, `publish.yml has no step "${name}"`);
  const run = lines.indexOf("        run: |", start);
  const script = [];
  for (const line of lines.slice(run + 1)) {
    if (line !== "" && !line.startsWith(" ".repeat(10))) break;
    script.push(line.slice(10));
  }
  return script.join("\n");
}

const E409 = "npm error code E409\nnpm error 409 Conflict - PUT";
const EXISTS =
  "npm error code E403\nnpm error 403 You cannot publish over the previously published versions: 0.4.15.";

/** Runs the publish step; `answers` holds each attempt's error output, `null` for a publish that works. */
function publish(t, answers, version = "0.4.15") {
  const dir = mkdtempSync(join(tmpdir(), "canton-privy-sdk-publish-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  answers.forEach((answer, index) => {
    if (answer !== null)
      writeFileSync(join(dir, `answer-${index + 1}`), answer);
  });
  const stub = (name, lines) =>
    writeFileSync(join(dir, name), ["#!/bin/sh", ...lines, ""].join("\n"), {
      mode: 0o755,
    });
  stub("npm", [
    'echo "$@" >> "$STUB/npm.log"',
    'answer="$STUB/answer-$(wc -l < "$STUB/npm.log" | tr -d " ")"',
    'if [ -f "$answer" ]; then cat "$answer" >&2; exit 1; fi',
    "echo published",
  ]);
  stub("sleep", ['echo "$1" >> "$STUB/sleep.log"']);
  const result = spawnSync("bash", ["-e", "-c", stepScript("Publish to NPM")], {
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${dir}${delimiter}${process.env.PATH}`,
      RUNNER_TEMP: dir,
      STUB: dir,
      TARBALL: `example-${version}.tgz`,
      VERSION: version,
    },
  });
  const lines = (name) =>
    existsSync(join(dir, name))
      ? readFileSync(join(dir, name), "utf8").trim().split("\n")
      : [];
  return {
    status: result.status,
    output: result.stdout,
    calls: lines("npm.log"),
    waits: lines("sleep.log"),
  };
}

test("publishes the tarball once, as latest, or next for a prerelease", (t) => {
  const stable = publish(t, [null]);
  assert.equal(stable.status, 0, stable.output);
  assert.deepEqual(stable.calls, [
    "publish ./release/example-0.4.15.tgz --ignore-scripts --tag latest",
  ]);
  assert.deepEqual(stable.waits, []);
  assert.match(publish(t, [null], "0.5.0-rc.0").calls[0], /--tag next$/u);
});

test("retries E409 after 15, 30 and 60 seconds, then gives up", (t) => {
  const recovered = publish(t, [E409, null]);
  assert.equal(recovered.status, 0, recovered.output);
  assert.deepEqual(recovered.waits, ["15"]);
  const failed = publish(t, [E409, E409, E409, E409]);
  assert.equal(failed.status, 1);
  assert.equal(failed.calls.length, 4);
  assert.deepEqual(failed.waits, ["15", "30", "60"]);
});

test("a retry that finds the version published succeeds; a first attempt does not", (t) => {
  const landed = publish(t, [E409, EXISTS]);
  assert.equal(landed.status, 0, landed.output);
  assert.equal(landed.calls.length, 2);
  const taken = publish(t, [EXISTS]);
  assert.equal(taken.status, 1);
  assert.equal(taken.calls.length, 1);
});

test("does not retry another error", (t) => {
  const refused = publish(t, ["npm error code E404", null]);
  assert.equal(refused.status, 1);
  assert.equal(refused.calls.length, 1);
  assert.match(refused.output, /E404/u);
  assert.equal(publish(t, [E409, "npm error code E500"]).status, 1);
});

/** A checkout of one commit with `tags`, and the bare repository it was pushed to, served as `$GITHUB_SERVER_URL`. */
function repository(t, tags) {
  const dir = mkdtempSync(join(tmpdir(), "canton-privy-sdk-tags-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const checkout = join(dir, "checkout");
  mkdirSync(checkout);
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: join(dir, "gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
  };
  writeFileSync(
    env.GIT_CONFIG_GLOBAL,
    "[user]\nname = test\nemail = test@example.com\n",
  );
  const git = (...args) =>
    execFileSync("git", args, {
      cwd: checkout,
      encoding: "utf8",
      env,
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  const tag = (name) => {
    git("tag", "-a", name, "-m", name);
    git("push", "--quiet", "origin", `refs/tags/${name}`);
  };
  git("init", "--quiet");
  git("init", "--quiet", "--bare", join(dir, "example.git"));
  git("remote", "add", "origin", join(dir, "example.git"));
  const commit = () => {
    git("commit", "--quiet", "--allow-empty", "-m", "change");
    return git("rev-parse", "HEAD");
  };
  commit();
  tags.forEach(tag);
  const run = (name, cwd, stepEnv) => {
    const output = join(dir, "output");
    writeFileSync(output, "");
    const result = spawnSync("bash", ["-e", "-c", stepScript(name)], {
      cwd,
      encoding: "utf8",
      env: { ...env, GITHUB_OUTPUT: output, ...stepEnv },
    });
    return {
      status: result.status,
      output: result.stdout + result.stderr,
      set: readFileSync(output, "utf8").trim(),
    };
  };
  /** The build's digest step, in the checkout. */
  const digest = () =>
    run("Record the release tags the version was computed from", checkout, {})
      .set.split("=")
      .at(-1);
  /** The publish job's check, outside any checkout, as there. */
  const unchanged = (releaseTags) =>
    run("Check that no release came out since the build", dir, {
      RELEASE_TAGS: releaseTags,
      GITHUB_SERVER_URL: `file://${dir}`,
      GITHUB_REPOSITORY: "example",
    });
  const createTag = (name, sha) =>
    run("Create and push git tag", checkout, { TAG: name, GITHUB_SHA: sha });
  return { commit, createTag, digest, git, tag, unchanged };
}

test("the publish job sees the build's release tags, and stops after a newer release", (t) => {
  // Sorted differently by version and by byte; the last one is not a release tag.
  const { digest, tag, unchanged } = repository(t, [
    "v0.4.9",
    "v0.4.10",
    "v0.5.0-rc.0",
    "docs/v1",
  ]);
  const built = digest();
  const same = unchanged(built);
  assert.equal(same.status, 0, same.output);
  tag("v0.4.11");
  const stale = unchanged(built);
  assert.equal(stale.status, 1);
  assert.match(stale.output, /Re-run all jobs/u);
});

test("the tag step may run again for its commit, and never moves a tag", (t) => {
  const { commit, createTag, git } = repository(t, []);
  const released = git("rev-parse", "HEAD");
  assert.equal(createTag("v0.4.15", released).status, 0);
  git("tag", "-d", "v0.4.15"); // a new runner's checkout has no tags
  const again = createTag("v0.4.15", released);
  assert.equal(again.status, 0, again.output);
  assert.match(again.output, /already points to this commit/u);
  const other = createTag("v0.4.15", commit());
  assert.notEqual(other.status, 0);
  assert.match(
    git("ls-remote", "origin", "refs/tags/v0.4.15^{}"),
    new RegExp(`^${released}`, "u"),
  );
});
