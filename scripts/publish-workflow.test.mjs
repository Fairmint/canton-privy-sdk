/**
 * The publish step of `.github/workflows/publish.yml`, run against a stub `npm` and `sleep`: the workflow itself runs
 * only on `main`, where a mistake would show up as a failed or wrong release.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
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
