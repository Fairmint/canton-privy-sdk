#!/usr/bin/env node
/**
 * One-off: give the live-checks test member a Privy `canton` embedded wallet, so `live-privy-user` can log that
 * account in. That check never creates a user or a wallet. This script does not create a user either: the email must
 * already be a Privy user. It is idempotent (`pregenerateCantonPrivyUserWallet` returns the existing `canton` wallet
 * and never makes a second). Run it against the SDK's Privy dev app only:
 *
 *   npm run build
 *   PRIVY_APP_SECRET=... PRIVY_TEST_EMAIL=... node scripts/pregenerate-test-canton-wallet.mjs
 *
 * Required: PRIVY_APP_SECRET. The user is `PRIVY_TEST_EMAIL` (resolved with Privy's server API), unless
 * `PRIVY_TEST_USER_ID` is set, in which case the email is not looked up. The app id is public and comes from
 * `test/live/config.json`; `PRIVY_APP_ID` overrides it. Optional: `PRIVY_API_URL`.
 *
 * It never prints the app secret, the email, an OTP, a key or a Privy error body: only the app id, the user id, the
 * wallet id and the Canton address (the party fingerprint). Do not run two for the same user at once. Exit codes:
 * 0 done, 1 a Privy or SDK failure, 2 a missing setting or an email Privy has no user for.
 */
import fs from "node:fs";

import { PrivyClient } from "@privy-io/node";

import {
  pregenerateCantonPrivyUserWallet,
  resolvePrivyUserIds,
} from "../dist/privy-node.js";

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    console.error(`Missing ${name}.`);
    process.exit(2);
  }
  return value;
}

function optional(name) {
  const value = process.env[name]?.trim();
  return value || undefined;
}

/** An id safe to print: no spaces, no `@` (an email pasted into the user-id input), bounded length. */
function printableId(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 200 &&
    !/[\s@]/u.test(value)
  );
}

/** The SDK error code and Privy's HTTP status: never a message or a body. */
function failure(error) {
  if (typeof error !== "object" || error === null) return "unknown error";
  const parts = [];
  if ("code" in error && printableId(error.code)) parts.push(error.code);
  let status;
  if ("status" in error && typeof error.status === "number") {
    status = error.status;
  }
  const context =
    "safeContext" in error &&
    typeof error.safeContext === "object" &&
    error.safeContext !== null
      ? error.safeContext
      : undefined;
  if (
    status === undefined &&
    context &&
    "privyStatus" in context &&
    typeof context.privyStatus === "number"
  ) {
    status = context.privyStatus;
  }
  if (status !== undefined) parts.push(`HTTP ${String(status)}`);
  if (context && "walletId" in context && printableId(context.walletId)) {
    parts.push(`wallet ${context.walletId}`);
  }
  if (parts.length === 0) {
    parts.push(error instanceof Error ? error.name : "unknown error");
  }
  return parts.join(", ");
}

function appId() {
  const fromEnv = optional("PRIVY_APP_ID");
  if (fromEnv !== undefined) return fromEnv;
  let config;
  try {
    config = JSON.parse(
      fs.readFileSync(
        new URL("../test/live/config.json", import.meta.url),
        "utf8",
      ),
    );
  } catch {
    console.error("Could not read test/live/config.json.");
    process.exit(2);
  }
  const id = config?.privy?.appId;
  if (typeof id !== "string" || !id.trim()) {
    console.error(
      "test/live/config.json names no Privy app (privy.appId is missing or null).",
    );
    process.exit(2);
  }
  return id.trim();
}

/** Privy user ids compare equal with or without the `did:privy:` prefix. */
function sameUser(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  const bare = (value) =>
    value.startsWith("did:privy:") ? value.slice("did:privy:".length) : value;
  return bare(left) === bare(right);
}

function logId(label, value) {
  if (!printableId(value)) {
    console.error(`${label} missing from Privy's answer.`);
    process.exit(1);
  }
  console.log(`${label} ${value}`);
}

async function main() {
  const id = appId();
  const secret = required("PRIVY_APP_SECRET");
  const userIdInput = optional("PRIVY_TEST_USER_ID");
  if (userIdInput !== undefined && !printableId(userIdInput)) {
    console.error("PRIVY_TEST_USER_ID must be a Privy user id.");
    process.exit(2);
  }
  const apiUrl = optional("PRIVY_API_URL");
  const client = new PrivyClient({
    appId: id,
    appSecret: secret,
    ...(apiUrl !== undefined ? { apiUrl } : {}),
    // Privy's debug logs print request headers.
    logLevel: "off",
  });

  let userId = userIdInput;
  if (userId === undefined) {
    const email = required("PRIVY_TEST_EMAIL");
    const resolved = await resolvePrivyUserIds({
      client,
      emails: [email],
    });
    userId = resolved.get(email);
    if (userId === undefined) {
      console.error("No Privy user has that email.");
      process.exit(2);
    }
  }

  // No delegated signer: `live-privy-user` needs the user's own linked embedded wallet.
  const wallet = await pregenerateCantonPrivyUserWallet({
    client,
    user: { userId },
  });
  if (!sameUser(wallet.userId, userId)) {
    console.error("Privy returned a canton wallet for another user.");
    process.exit(1);
  }

  if (printableId(id)) {
    console.log(`app ${id}`);
  }
  logId("user", wallet.userId);
  logId("canton wallet", wallet.walletId);
  logId("address", wallet.address);
  console.log("The address is the Canton party fingerprint.");
}

main().catch((error) => {
  console.error(`Failed (${failure(error)}).`);
  process.exit(1);
});
