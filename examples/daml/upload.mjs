#!/usr/bin/env node
/**
 * Uploads the example DAR to a participant through its Ledger JSON API (`POST /v2/packages`, which also vets it), then
 * checks that the participant lists the package id (`GET /v2/packages`).
 *
 *   CANTON_LEDGER_API_URL=http://localhost:3975 CANTON_LEDGER_TOKEN=... node examples/daml/upload.mjs <path-to-dar>
 *
 * The DAR is the `canton-privy-note-0.1.0.dar` asset of a GitHub release, or `examples/daml/build.sh`'s output
 * (`examples/daml/.daml/dist/canton-privy-note-0.1.0.dar`). Its package id must be the one in `package-id`.
 *
 * The token needs participant-admin rights. It is read from the environment only, never from a file or an argument,
 * and is sent only over HTTPS or to this machine.
 */
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** The DAR's main package id (`dpm damlc inspect-dar --json`), as `build.sh` checks it. */
const PACKAGE_ID = (
  await readFile(
    join(dirname(fileURLToPath(import.meta.url)), "package-id"),
    "utf8",
  )
).trim();

function fail(message) {
  console.error(message);
  process.exit(1);
}

const darPath = process.argv[2];
if (!darPath)
  fail(
    "Usage: node examples/daml/upload.mjs <path-to-canton-privy-note-0.1.0.dar>",
  );

const apiUrl = process.env.CANTON_LEDGER_API_URL;
const token = process.env.CANTON_LEDGER_TOKEN;
if (!apiUrl)
  fail("Set CANTON_LEDGER_API_URL (for LocalNet: http://localhost:3975).");
if (!token)
  fail("Set CANTON_LEDGER_TOKEN to a participant-admin bearer token.");

let base;
try {
  base = new URL(apiUrl);
} catch {
  fail("CANTON_LEDGER_API_URL is not a URL.");
}
const local = ["localhost", "127.0.0.1", "[::1]"].includes(base.hostname);
if (base.protocol !== "https:" && !(base.protocol === "http:" && local)) {
  fail("CANTON_LEDGER_API_URL must be https:// (http:// only for localhost).");
}

// Keep a path prefix (a participant behind a gateway at https://host/api/json-api, for example).
const packages = new URL(
  `${base.pathname.replace(/\/+$/u, "")}/v2/packages`,
  base,
);
const headers = { authorization: `Bearer ${token}` };
const dar = await readFile(darPath);
// A DAR is a zip whose entry names are stored uncompressed; its main DALF is
// `<name>-<version>-<package id>/<name>-<version>-<package id>.dalf`. Refuse any other file before uploading, so a
// participant that already lists the package cannot make a wrong DAR look uploaded.
const mainDalf = `canton-privy-note-0.1.0-${PACKAGE_ID}/canton-privy-note-0.1.0-${PACKAGE_ID}.dalf`;
if (!dar.includes(Buffer.from(mainDalf))) {
  fail(
    `${darPath} is not canton-privy-note 0.1.0 with package id ${PACKAGE_ID}.`,
  );
}

const upload = await fetch(packages, {
  method: "POST",
  headers: { ...headers, "content-type": "application/octet-stream" },
  body: dar,
});
if (!upload.ok) {
  fail(`Upload refused: HTTP ${upload.status} ${await upload.text()}`);
}

const listed = await fetch(packages, { headers });
if (!listed.ok) {
  fail(`Package list refused: HTTP ${listed.status} ${await listed.text()}`);
}
const { packageIds } = await listed.json();
if (!Array.isArray(packageIds) || !packageIds.includes(PACKAGE_ID)) {
  fail(`Uploaded, but the participant does not list ${PACKAGE_ID}.`);
}
console.log(`Uploaded ${darPath}: package ${PACKAGE_ID} (#canton-privy-note).`);
