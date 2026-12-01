#!/usr/bin/env node
/**
 * Uploads the example DAR to a participant through its Ledger JSON API (`POST /v2/packages`, which also vets it), then
 * checks that the participant lists the package id (`GET /v2/packages`).
 *
 *   CANTON_LEDGER_API_URL=http://localhost:3975 CANTON_LEDGER_TOKEN=... node examples/daml/upload.mjs
 *
 * The token needs participant-admin rights. It is read from the environment only, never from a file or an argument,
 * and is sent only over HTTPS or to this machine.
 */
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** The built DAR and its main package id (`dpm damlc inspect-dar --json`), as committed next to this script. */
const DAR = "canton-privy-note-0.1.0.dar";
const PACKAGE_ID =
  "133bc832cb285d7bb32abf867caa692a77b4bb98bdd16da178895d8720aef550";

function fail(message) {
  console.error(message);
  process.exit(1);
}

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
const dar = await readFile(join(dirname(fileURLToPath(import.meta.url)), DAR));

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
console.log(`Uploaded ${DAR}: package ${PACKAGE_ID} (#canton-privy-note).`);
