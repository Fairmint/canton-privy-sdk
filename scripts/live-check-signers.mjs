#!/usr/bin/env node
/**
 * Live checks of Privy's key-quorum behaviour that organization signer changes rely on. Not run by CI: it needs Privy's
 * dev app secret and three test users' access tokens, and it creates key quorums, a `canton` wallet and intents on that
 * app (they cannot all be deleted). Run it against Privy's DEV app only.
 *
 *   PRIVY_APP_ID=... PRIVY_APP_SECRET=... \
 *   PRIVY_TEST_USER_JWT_1=... PRIVY_TEST_USER_JWT_2=... PRIVY_TEST_USER_JWT_3=... \
 *   node scripts/live-check-signers.mjs
 *
 * Optional: PRIVY_API_URL (Privy's default otherwise). Run `npm run build` first: check 6 reads the executed update
 * through this package's `/privy-node` adapter.
 *
 * It never prints the app secret or a token: only Privy user IDs (the tokens' `sub`), resource IDs, statuses and HTTP
 * status codes. Privy's error bodies are not printed either (they can echo the request).
 *
 * What it answers (each printed as a finding):
 *   1. The app secret alone cannot update a key quorum, change a quorum-owned wallet's owner, or raw-sign with it.
 *   2. `intents.updateKeyQuorum` PATCH semantics: is a field the body omits kept or cleared, and are lists replaced?
 *   3. Whether a member's approval of an intent opened before a signers change still counts after Privy removed them
 *      (the SDK assumes it might, and supersedes such intents when it adopts a change).
 *   4. Whether an update goes through `processing` and whether an executed intent still carries `authorization_details`
 *      with `signed_at` (the SDK counts the current signers' approvals from them before it executes a signed intent).
 *   5. The longest `request_expiry` Privy accepts for a key-quorum update intent.
 *   6. That the app secret can reject a pending key-quorum, wallet-owned raw-sign intent (the SDK's superseding needs
 *      it), and that the adapter reads a live executed update.
 */
import { PrivyClient } from "@privy-io/node";

const HOUR = 60 * 60_000;
const DAY = 24 * HOUR;

function required(name) {
  const value = process.env[name];
  if (!value || !value.trim()) {
    console.error(`Missing ${name}.`);
    process.exit(2);
  }
  return value.trim();
}

/** A token's `sub` (the Privy user ID), read without verifying it. The token itself is never printed. */
function userIdOf(jwt, label) {
  try {
    const payload = JSON.parse(
      Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8"),
    );
    if (typeof payload.sub === "string" && payload.sub) return payload.sub;
  } catch {
    // fall through
  }
  console.error(`${label} is not a Privy access token with a sub.`);
  process.exit(2);
}

/** Privy's HTTP status of a failed call, or the error's name: never its message or body. */
function failure(error) {
  if (error && typeof error === "object" && typeof error.status === "number") {
    return `HTTP ${String(error.status)}`;
  }
  return error instanceof Error ? error.name : "unknown error";
}

async function outcome(call) {
  try {
    return { ok: true, value: await call() };
  } catch (error) {
    return { ok: false, error: failure(error) };
  }
}

const findings = [];
function finding(id, text) {
  findings.push(`${id}: ${text}`);
  console.log(`- ${id}: ${text}`);
}

const client = new PrivyClient({
  appId: required("PRIVY_APP_ID"),
  appSecret: required("PRIVY_APP_SECRET"),
  ...(process.env.PRIVY_API_URL ? { apiUrl: process.env.PRIVY_API_URL } : {}),
  logLevel: "off",
});
const jwts = [1, 2, 3].map((index) =>
  required(`PRIVY_TEST_USER_JWT_${String(index)}`),
);
const [alice, bob, carol] = jwts.map((jwt, index) =>
  userIdOf(jwt, `PRIVY_TEST_USER_JWT_${String(index + 1)}`),
);
const jwtOf = new Map([
  [alice, jwts[0]],
  [bob, jwts[1]],
  [carol, jwts[2]],
]);
const run = `live-${Date.now().toString(36)}`;
console.log(`Run ${run}: users ${alice}, ${bob}, ${carol}`);

async function approveAs(intentId, userId) {
  return client.intents().authorize(intentId, {
    authorization_context: { user_jwts: [jwtOf.get(userId)] },
  });
}

async function quorum(id) {
  const q = await client.keyQuorums().get(id);
  return {
    threshold: q.authorization_threshold ?? null,
    users: [...(q.user_ids ?? [])].sort(),
    keys: (q.authorization_keys ?? []).map((key) => key.public_key),
  };
}

async function createQuorum(name, userIds, threshold) {
  return client.keyQuorums().create({
    user_ids: userIds,
    authorization_threshold: threshold,
    display_name: `${name} ${run}`.slice(0, 50),
  });
}

async function main() {
  // A 2-of-3 quorum of the test users, owning a canton wallet.
  const kq = await createQuorum("signers", [alice, bob, carol], 2);
  const wallet = await client.wallets().create({
    chain_type: "canton",
    owner_id: kq.id,
    external_id: `${run}-wallet`,
    idempotency_key: `${run}-wallet`,
  });
  console.log(`Quorum ${kq.id}, wallet ${wallet.id}`);

  // 1. The app secret alone.
  const update = await outcome(() =>
    client.keyQuorums().update(kq.id, { authorization_threshold: 1 }),
  );
  finding(
    "1a keyQuorums.update with the app secret only",
    update.ok ? "ACCEPTED (unsafe)" : `refused (${update.error})`,
  );
  const other = await createQuorum("other", [alice], 1);
  const owner = await outcome(() =>
    client.wallets().update(wallet.id, { owner_id: other.id }),
  );
  finding(
    "1b wallets.update(owner_id) with the app secret only",
    owner.ok ? "ACCEPTED (unsafe)" : `refused (${owner.error})`,
  );
  const sign = await outcome(() =>
    client
      .wallets()
      .rawSign(wallet.id, { params: { hash: `0x${"11".repeat(32)}` } }),
  );
  finding(
    "1c wallets.rawSign with the app secret only",
    sign.ok ? "ACCEPTED (unsafe)" : `refused (${sign.error})`,
  );
  const unchanged = await quorum(kq.id);
  finding(
    "1d quorum after 1a",
    unchanged.threshold === 2 ? "unchanged" : "CHANGED (unsafe)",
  );

  // 3 (setup). A raw-sign intent Bob approves before he is removed.
  const early = await client.intents().rawSign(wallet.id, {
    params: { hash: `0x${"22".repeat(32)}` },
    request_expiry: Date.now() + DAY,
  });
  await approveAs(early.intent_id, bob);

  // 2. PATCH semantics: omit user_ids, change only the threshold to 3.
  const thresholdOnly = await client.intents().updateKeyQuorum(kq.id, {
    authorization_threshold: 3,
    request_expiry: Date.now() + HOUR,
  });
  await approveAs(thresholdOnly.intent_id, alice);
  const afterThreshold = await approveAs(thresholdOnly.intent_id, carol);
  finding(
    "4a update status after the threshold approval",
    String(afterThreshold.status),
  );
  const q2 = await quorum(kq.id);
  finding(
    "2a omitted user_ids",
    q2.users.length === 3 ? "kept" : `CLEARED or changed (${q2.users.length})`,
  );
  finding("2b threshold after the update", String(q2.threshold));

  // Back to 2-of-3, removing Bob: user_ids [alice, carol], explicit public_keys [], threshold 2.
  const removeBob = await client.intents().updateKeyQuorum(kq.id, {
    authorization_threshold: 2,
    user_ids: [alice, carol],
    public_keys: [],
    key_quorum_ids: [],
    request_expiry: Date.now() + HOUR,
  });
  for (const userId of [alice, bob, carol]) {
    const answer = await outcome(() => approveAs(removeBob.intent_id, userId));
    if (!answer.ok) {
      finding(`approve removeBob as ${userId}`, `refused (${answer.error})`);
    }
    if (answer.ok && answer.value.status === "executed") break;
  }
  const executed = await client.intents().get(removeBob.intent_id);
  const q3 = await quorum(kq.id);
  finding(
    "2c user_ids [alice, carol]",
    q3.users.join(",") === [alice, carol].sort().join(",")
      ? "replaced"
      : `NOT replaced (${q3.users.join(",")})`,
  );
  finding(
    "4b executed update carries authorization_details with signed_at",
    JSON.stringify(
      (executed.authorization_details ?? []).map((entry) =>
        (entry.members ?? []).map((member) =>
          member.type === "key_quorum"
            ? (member.members ?? []).map((inner) => Boolean(inner.signed_at))
            : Boolean(member.signed_at),
        ),
      ),
    ),
  );
  finding(
    "4c executed update action_result.status_code",
    String(executed.action_result?.status_code),
  );

  // 3. Does Bob's earlier approval still count? Alice approves the early intent now.
  const earlyBefore = await client.intents().get(early.intent_id);
  finding("3a early intent status after Bob's removal", earlyBefore.status);
  if (earlyBefore.status === "pending") {
    const earlyAfter = await outcome(() => approveAs(early.intent_id, alice));
    finding(
      "3b early intent after Alice's approval",
      earlyAfter.ok
        ? earlyAfter.value.status === "executed"
          ? "EXECUTED: a removed member's earlier approval still counts"
          : `${earlyAfter.value.status}: re-evaluated against the current quorum`
        : `approval refused (${earlyAfter.error})`,
    );
  }

  // 5. The longest request_expiry for a key-quorum update intent.
  for (const days of [1, 7, 8, 14, 30, 90]) {
    const created = await outcome(() =>
      client.intents().updateKeyQuorum(kq.id, {
        authorization_threshold: 1,
        request_expiry: Date.now() + days * DAY,
      }),
    );
    finding(
      `5 request_expiry +${String(days)} days`,
      created.ok
        ? `accepted (expires_at ${String(created.value.expires_at)})`
        : `refused (${created.error})`,
    );
    if (created.ok) {
      // 6. The app secret rejects a pending key-quorum intent.
      const rejected = await outcome(() =>
        client.intents().reject(created.value.intent_id),
      );
      finding(
        `6a app-secret reject of a key-quorum intent (+${String(days)} days)`,
        rejected.ok ? rejected.value.status : `refused (${rejected.error})`,
      );
    }
  }
  const raw = await client.intents().rawSign(wallet.id, {
    params: { hash: `0x${"33".repeat(32)}` },
    request_expiry: Date.now() + HOUR,
  });
  const rawRejected = await outcome(() =>
    client.intents().reject(raw.intent_id),
  );
  finding(
    "6b app-secret reject of a raw-sign intent",
    rawRejected.ok
      ? rawRejected.value.status
      : `refused (${rawRejected.error})`,
  );
  const listed = [];
  for await (const intent of client.intents().list({
    resource_id: kq.id,
    intent_type: "KEY_QUORUM",
  })) {
    listed.push(intent.intent_id);
  }
  finding(
    "6c intents.list by resource_id and intent_type",
    listed.includes(removeBob.intent_id)
      ? `lists the quorum's updates (${String(listed.length)})`
      : "MISSING the executed update",
  );

  // 6d. The adapter reads the executed update (needs `npm run build`).
  const adapterModule = await outcome(() => import("../dist/privy-node.js"));
  if (adapterModule.ok) {
    // A throwaway key: reading an intent signs nothing.
    const { generateKeyPairSync } = await import("node:crypto");
    const authorizationKey = generateKeyPairSync("ec", { namedCurve: "P-256" })
      .privateKey.export({ format: "der", type: "pkcs8" })
      .toString("base64");
    const adapter = adapterModule.value.privyServerWallets(client, {
      authorizationKey,
    });
    const record = await outcome(() =>
      adapter.getIntent({ intentId: removeBob.intent_id }),
    );
    finding(
      "6d adapter reads the executed update",
      record.ok
        ? `${record.value.intentType} ${record.value.status} ${JSON.stringify(record.value.update ?? {})}`
        : `refused (${record.error})`,
    );
  } else {
    finding("6d adapter", "skipped: run npm run build first");
  }

  console.log(`\n${String(findings.length)} findings for run ${run}.`);
}

main().catch((error) => {
  console.error(`Live check failed: ${failure(error)}`);
  process.exit(1);
});
