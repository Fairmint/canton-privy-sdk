#!/usr/bin/env node
/**
 * One-off: give the live-checks test member a Privy `canton` embedded wallet, so `live-privy-user` can log that
 * account in. That check never creates a user or a wallet. This script does not create a user either: the email must
 * already be a Privy user. It is idempotent: the member's own embedded `canton` wallet is returned, and a second is
 * never made. Organization `canton` wallets linked to the member (what `live-privy-user` and `live-privy-browser`
 * create) are not that wallet: they are ignored, so a later run still finds or creates the personal one. The create
 * uses the same owner and idempotency key as `pregenerateCantonPrivyUserWallet` with no delegated signer. Run it
 * against the SDK's Privy dev app only:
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
  canonicalPrivyUserId,
  deriveCantonPrivyStableId,
  privyCantonWalletPublicKeyDer,
} from "../dist/index.js";
import {
  classifyPrivyCantonWallet,
  listPrivyCantonWallets,
  resolvePrivyUserIds,
} from "../dist/privy-node.js";

/** The most pages of one wallet listing read, matching `pregenerateCantonPrivyUserWallet`. */
const MAX_LISTED_PAGES = 10;

/** The most canton wallets read before the script stops, matching that helper. */
const MAX_USER_WALLETS = 100;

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

function stop(detail) {
  console.error(`Failed (${detail}).`);
  process.exit(1);
}

/**
 * Canton wallets linked to the user or listed for them. A linked organization wallet is included here and dropped
 * later by {@link classifyPrivyCantonWallet}: `pregenerateCantonPrivyUserWallet` would treat it as the user's own.
 */
async function cantonCandidates(client, userId) {
  const byAddress = new Map();
  const add = (address, walletId) => {
    if (typeof address !== "string" || !address) return;
    if (!byAddress.has(address) && byAddress.size >= MAX_USER_WALLETS) {
      stop("PRIVY_INVALID_RESPONSE");
    }
    const current = byAddress.get(address);
    if (current === undefined) {
      byAddress.set(address, walletId);
      return;
    }
    if (walletId && current && current !== walletId)
      stop("PRIVY_INVALID_RESPONSE");
    if (!current && walletId) byAddress.set(address, walletId);
  };

  const user = await client
    .users()
    ._get(`did:privy:${canonicalPrivyUserId(userId)}`);
  const accounts = Array.isArray(user?.linked_accounts)
    ? user.linked_accounts
    : [];
  for (const account of accounts) {
    if (
      !account ||
      account.type !== "wallet" ||
      account.chain_type !== "canton" ||
      account.wallet_client_type !== "privy" ||
      typeof account.address !== "string" ||
      !account.address
    ) {
      continue;
    }
    add(
      account.address,
      typeof account.id === "string" && account.id ? account.id : undefined,
    );
  }

  let cursor;
  for (let page = 0; page < MAX_LISTED_PAGES; page += 1) {
    const listed = await listPrivyCantonWallets({
      client,
      owner: { userId },
      includeArchived: true,
      ...(cursor !== undefined ? { cursor } : {}),
    });
    for (const wallet of listed.wallets) add(wallet.address, wallet.walletId);
    if (listed.next === undefined) return byAddress;
    if (listed.next === cursor) stop("PRIVY_INVALID_RESPONSE");
    cursor = listed.next;
  }
  stop("PRIVY_INVALID_RESPONSE");
}

/**
 * The member's own embedded wallet, if one exists. Organization wallets (a policy, an external id, or another owner)
 * are ignored. An archived wallet with neither a policy nor an external id is the personal one, and is never replaced.
 */
async function findPersonalWallet(client, userId) {
  const candidates = await cantonCandidates(client, userId);
  const personal = [];
  let archivedPersonal;
  let ignored = 0;
  for (const [address, walletId] of candidates) {
    const classification = await classifyPrivyCantonWallet({
      client,
      userId,
      wallet: walletId === undefined ? { address } : { address, walletId },
    });
    if (classification.personal) {
      personal.push(classification.walletId);
      continue;
    }
    ignored += 1;
    if (classification.reason !== "privy-archived" || walletId === undefined) {
      continue;
    }
    const record = await client.wallets().get(walletId);
    const policies = record?.policy_ids;
    const externalId = record?.external_id;
    const hasPolicy = Array.isArray(policies) && policies.length > 0;
    const hasExternalId = typeof externalId === "string" && externalId !== "";
    if (!hasPolicy && !hasExternalId) archivedPersonal = walletId;
  }
  if (personal.length > 1) stop("STATE_CONFLICT");
  if (personal.length === 1) {
    const walletId = personal[0];
    if (!walletId) stop("PRIVY_INVALID_RESPONSE");
    return { walletId, created: false, ignored };
  }
  if (archivedPersonal !== undefined) {
    stop(
      printableId(archivedPersonal)
        ? `WALLET_OWNERSHIP_MISMATCH, wallet ${archivedPersonal}`
        : "WALLET_OWNERSHIP_MISMATCH",
    );
  }
  return { walletId: undefined, created: true, ignored };
}

/** A new personal embedded wallet: the same request `pregenerateCantonPrivyUserWallet` sends with no delegated signer. */
async function createPersonalWallet(client, userId) {
  const canonical = canonicalPrivyUserId(userId);
  const created = await client.wallets().create({
    chain_type: "canton",
    owner: { user_id: `did:privy:${canonical}` },
    idempotency_key: deriveCantonPrivyStableId("privy_user_wallet", [
      canonical,
      "",
    ]),
  });
  if (
    !created ||
    created.chain_type !== "canton" ||
    created.archived_at != null ||
    typeof created.id !== "string" ||
    !created.id ||
    typeof created.address !== "string" ||
    !created.address
  ) {
    stop("PRIVY_INVALID_RESPONSE");
  }
  return created.id;
}

/** The wallet Privy stored, checked to be this user's own and to match its key. */
async function readPersonalWallet(client, userId, walletId) {
  const wallet = await client.wallets().get(walletId);
  if (
    !wallet ||
    wallet.id !== walletId ||
    wallet.chain_type !== "canton" ||
    wallet.archived_at != null ||
    typeof wallet.address !== "string" ||
    !wallet.address
  ) {
    stop("PRIVY_INVALID_RESPONSE");
  }
  const classification = await classifyPrivyCantonWallet({
    client,
    userId,
    wallet: { address: wallet.address, walletId },
  });
  if (!classification.personal || classification.walletId !== walletId) {
    stop("WALLET_OWNERSHIP_MISMATCH");
  }
  privyCantonWalletPublicKeyDer({
    address: wallet.address,
    publicKey:
      typeof wallet.public_key === "string" ? wallet.public_key : undefined,
  });
  return wallet;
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

  const found = await findPersonalWallet(client, userId);
  const walletId =
    found.walletId ?? (await createPersonalWallet(client, userId));
  const wallet = await readPersonalWallet(client, userId, walletId);

  if (printableId(id)) {
    console.log(`app ${id}`);
  }
  logId("user", canonicalPrivyUserId(userId));
  logId(
    found.walletId === undefined ? "created canton wallet" : "canton wallet",
    wallet.id,
  );
  logId("address", wallet.address);
  if (found.ignored > 0) {
    console.log(`ignored ${String(found.ignored)} other canton wallet(s)`);
  }
  console.log("The address is the Canton party fingerprint.");
}

main().catch((error) => {
  console.error(`Failed (${failure(error)}).`);
  process.exit(1);
});
