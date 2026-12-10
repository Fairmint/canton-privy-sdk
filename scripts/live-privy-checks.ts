#!/usr/bin/env node
/**
 * Live checks of Privy behaviour the SDK relies on but cannot prove with its fakes. It creates users, key quorums,
 * policies and `canton` wallets on the Privy app it is pointed at (Privy cannot delete them). Run it against Privy's DEV
 * app only, by hand or in CI: the manual job `live-privy-owner` ("Run workflow" on ci.yml) runs it with no check named
 * against the SDK's dev app. Node 24 (it runs as TypeScript with type stripping; `npx tsx` works too):
 *
 *   npm run build
 *   PRIVY_APP_ID=... PRIVY_APP_SECRET=... node scripts/live-privy-checks.ts [check ...]
 *
 * With no check named, it runs every check but the two `window-*` ones. Optional: PRIVY_API_URL (Privy's default
 * otherwise). Every check makes its own fresh P-256 authorization keys, except `window-open` and `window-approve`, which
 * need the same key a day apart: PRIVY_AUTHORIZATION_KEY (base64 PKCS#8).
 *
 * It never prints the app secret, a private key, a token or an exported key: only Privy IDs, booleans, statuses, SDK
 * error codes and HTTP status codes. Privy's error bodies are not printed either (they can echo the request).
 *
 * Exit codes: 0 done, 1 a check did not complete or a regression check below printed FAILED (the open questions are
 * reported, never failed), 2 a missing setting or an unknown check.
 *
 * Open questions it answers (each printed as a finding):
 *   delegated-owner  What `owner_id` a user's pregenerated canton wallet has, that another user's listing never includes
 *                    it, and whether the user's `linked_accounts` name it (the SDK's delegated ownership check).
 *   deny-export      Does `createPrivyCantonPolicy`'s DENY `exportPrivateKey` rule stop an export of a canton wallet?
 *   override-policy  Does Privy apply a delegated signer's `override_policy_ids` to its canton raw signing?
 *   reject-body      Does the adapter's reject (an empty JSON body) reach `rejected`? And does @privy-io/node's own
 *                    `intents().reject(id)` (no body) still get 415 (live fact 8)?
 *   window-open      With `window-approve` a day later: does an intent approved near the end of its 24-hour window
 *   window-approve   still execute at Privy? Open: prints the intent ID and its deadline. Approve (pass the ID as
 *                    `--intent <id>`), between 23 and 24 hours later: authorizes it and checks the signature. The Canton
 *                    side (a prepared transaction executed near the end of the record-time tolerance) is a LocalNet
 *                    check (CONTRIBUTING.md, Live checks); it needs a ledger, which this script does not drive.
 *
 * Regression checks of facts answered on 30 November 2026 (live facts 3 to 7):
 *   policy-enforced  A canton wallet whose Privy policy allows nothing yet: raw sign refused with 400
 *                    (`PRIVY_POLICY_DENIED`); any other error FAILS.
 *   quorum-keys-der  Key-quorum authorization keys come back as the DER SPKI sent, byte for byte.
 *   app-secret-alone The app secret alone cannot raw-sign with a key-quorum-owned wallet (401; any other error FAILS).
 *   quorum-patch     A key-quorum update is a `PATCH`: an update naming only the display name keeps keys and threshold.
 *   removed-member   A key removed from the quorum that first approves an intent opened before the change is refused
 *                    (400; any other error FAILS), and the intent then reads `pending`.
 *
 *   change-intents   Does each organization change's Privy intent (WALLET additional signers, POLICY update and owner,
 *                    RULE create, update and delete) read back as exactly the change the SDK asked for (`CHANGE`, not
 *                    `OTHER`: the adapter matches `request_details` exactly), the record's resource (a rule intent's is its
 *                    policy) beside Privy's raw `resource_id` (read with @privy-io/node), and does a listing
 *                    of the policy's intents include its rule intents? Each intent is rejected after it is read. A rule
 *                    create, update or delete Privy or the adapter refuses, or that does not read back as `CHANGE` on
 *                    its policy, or whose raw `resource_id` is not the rule (empty on a create), or a policy listing
 *                    the adapter cannot read or that lacks any of the three rule intents (by intent ID, as `CHANGE`),
 *                    FAILS (fixed after the 10 December 2026 run). A refused rule create or listing then prints
 *                    Privy's answer's shape (`shapeOf`:
 *                    field names, value types and which known ID `resource_id` is, never a value).
 *   rule-create-executed  A rule create on a throwaway policy whose one-key quorum the script holds, authorized to
 *                    execution, then read raw (`shapeOf`, which known ID `resource_id` is, the new rule included; whether
 *                    the intent's `policy` object lists the new rule) and through the adapter (`getIntent` and the
 *                    policy's executed listing). The adapter refusing the executed create FAILS.
 *
 * Also reported, not yet a live fact:
 *   removed-earlier-approval  Does an approval a key gave before its removal still count when another member approves?
 *   expiry-cap       An intent expiring in 72 hours is accepted; in 7 days, refused with 400.
 */
import { randomBytes } from "node:crypto";

import { generateP256KeyPair, PrivyClient } from "@privy-io/node";

import * as sdk from "../dist/privy-node.js";
import type { CantonPrivyServerWalletAdapter } from "../dist/server.js";

const HOUR = 60 * 60_000;
const DAY = 24 * HOUR;

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    console.error(`Missing ${name}.`);
    process.exit(2);
  }
  return value;
}

/** The SDK's error code of a failed call, if it has one. */
function codeOf(error: unknown): string | undefined {
  return typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string"
    ? error.code
    : undefined;
}

/** Privy's HTTP status of a failed call: @privy-io/node's `status`, or the SDK error's `safeContext.privyStatus`. */
function statusOf(error: unknown): number | undefined {
  if (typeof error !== "object" || error === null) return undefined;
  if ("status" in error && typeof error.status === "number") {
    return error.status;
  }
  return "safeContext" in error &&
    typeof error.safeContext === "object" &&
    error.safeContext !== null &&
    "privyStatus" in error.safeContext &&
    typeof error.safeContext.privyStatus === "number"
    ? error.safeContext.privyStatus
    : undefined;
}

/** Privy's HTTP status of a failed call, or the SDK's error code: never a message or a body. */
function failure(error: unknown): string {
  if (typeof error !== "object" || error === null) return "unknown error";
  const parts: string[] = [];
  const code = codeOf(error);
  if (code !== undefined) parts.push(code);
  const status = statusOf(error);
  if (status !== undefined) parts.push(`HTTP ${String(status)}`);
  if (parts.length === 0) {
    parts.push(error instanceof Error ? error.name : "unknown error");
  }
  return parts.join(", ");
}

/**
 * The shape of an answer of Privy's the SDK refused: its field names and value types, `intent_type` and `status` when
 * they are Privy's known words, which known ID `resource_id` is, the request's method and URL path with every ID
 * segment named or masked, and the body's and authorization entries' field names. Never a value.
 */
function shapeOf(raw: unknown, ids: Readonly<Record<string, string>>): string {
  const kind = (value: unknown): string =>
    value === null
      ? "null"
      : Array.isArray(value)
        ? `array(${String(value.length)})`
        : value === ""
          ? "empty string"
          : typeof value;
  const isObject = (value: unknown): value is Record<string, unknown> =>
    typeof value === "object" && value !== null && !Array.isArray(value);
  if (!isObject(raw)) return `not an object (${kind(raw)})`;
  const keys = (value: unknown): string =>
    isObject(value) ? `{${Object.keys(value).sort().join(",")}}` : kind(value);
  const word = (value: unknown, known: readonly string[]): string =>
    typeof value === "string" && known.includes(value)
      ? value
      : `unknown ${kind(value)}`;
  const idName = (value: unknown): string =>
    typeof value === "string" && value
      ? (Object.entries(ids).find(([, id]) => id === value)?.[0] ??
        "another ID")
      : kind(value);
  const details = raw.request_details;
  const url = isObject(details) ? details.url : undefined;
  let path = kind(url);
  if (typeof url === "string") {
    try {
      path = new URL(url, "https://privy.invalid").pathname
        .split("/")
        .map((part) =>
          ["", "v1", "intents", "wallets", "policies", "rules"].includes(part)
            ? part
            : `{${idName(decodeURIComponent(part))}}`,
        )
        .join("/");
    } catch {
      path = "unparsable URL";
    }
  }
  const authorization = raw.authorization_details;
  return [
    `fields ${Object.keys(raw)
      .sort()
      .map((key) => `${key}:${kind(raw[key])}`)
      .join(" ")}`,
    `intent_type ${word(raw.intent_type, ["WALLET", "POLICY", "RULE", "KEY_QUORUM", "RAW_SIGN", "RPC", "TRANSFER", "CONDITION_SET", "CONDITION_SET_ITEM"])}`,
    `status ${word(raw.status, ["pending", "processing", "executed", "failed", "expired", "rejected", "dismissed"])}`,
    `resource_id ${idName(raw.resource_id)}`,
    `request ${isObject(details) ? word(details.method, ["POST", "PUT", "PATCH", "DELETE"]) : kind(details)} ${path} body ${
      isObject(details) ? keys(details.body) : "none"
    }`,
    `authorization_details ${
      Array.isArray(authorization)
        ? `[${authorization.map(keys).join(" ")}]`
        : kind(authorization)
    }`,
  ].join("; ");
}

/** Set when a regression check (live facts 3 to 7) no longer holds; the run then exits 1. */
let regressed = false;

/** Prints a finding. `holds` is given by the regression checks only: `false` marks the line FAILED. */
function finding(id: string, text: string, holds?: boolean): void {
  if (holds === false) regressed = true;
  console.log(`- ${id}: ${holds === false ? "FAILED: " : ""}${text}`);
}

const did = (userId: string) =>
  userId.startsWith("did:privy:") ? userId : `did:privy:${userId}`;

const hash = () => randomBytes(32).toString("hex");

/** One run's context: the client, a name for what it creates, and helpers over the SDK's own adapter. */
interface Run {
  readonly client: PrivyClient;
  readonly name: string;
}

/** A fresh P-256 authorization key and the SDK's adapter signing with it. */
async function freshKey(run: Run): Promise<{
  readonly publicKeyDer: string;
  readonly privateKey: string;
  readonly adapter: CantonPrivyServerWalletAdapter;
}> {
  const pair = await generateP256KeyPair();
  return {
    publicKeyDer: pair.publicKey,
    privateKey: pair.privateKey,
    adapter: sdk.privyServerWallets(run.client, {
      authorizationKey: pair.privateKey,
    }),
  };
}

function method<K extends keyof CantonPrivyServerWalletAdapter>(
  adapter: CantonPrivyServerWalletAdapter,
  name: K,
): NonNullable<CantonPrivyServerWalletAdapter[K]> {
  const value = adapter[name];
  if (value === undefined) throw new Error(`The adapter has no ${name}.`);
  return value as NonNullable<CantonPrivyServerWalletAdapter[K]>;
}

/** A `canton` policy allowing every method (from `validFromMs`, when given) and denying export. */
async function policy(
  run: Run,
  ownerPublicKeyDer: string,
  label: string,
  validFromMs?: number,
): Promise<string> {
  const { policyId } = await sdk.createPrivyCantonPolicy({
    client: run.client,
    name: `${run.name} ${label}`,
    owner: { publicKeyDer: ownerPublicKeyDer },
    ...(validFromMs !== undefined ? { validFromMs } : {}),
  });
  return policyId;
}

/** A canton wallet owned by a key quorum of `keys` (public keys) with `threshold`, under `policyId`. */
async function quorumWallet(
  run: Run,
  adapter: CantonPrivyServerWalletAdapter,
  keys: readonly string[],
  threshold: number,
  policyId: string,
  label: string,
): Promise<{ readonly walletId: string; readonly keyQuorumId: string }> {
  const quorum = await sdk.createPrivyKeyQuorum({
    client: run.client,
    userIds: [],
    publicKeysDer: keys,
    threshold,
    displayName: `${run.name} ${label}`.slice(0, 50),
  });
  const wallet = await method(
    adapter,
    "createKeyQuorumWallet",
  )({
    externalId: `${run.name}-${label}`,
    displayName: `${run.name} ${label}`,
    ownerKeyQuorumId: quorum.keyQuorumId,
    additionalSignerIds: [],
    policyIds: [policyId],
    idempotencyKey: `${run.name}-${label}`,
  });
  return { walletId: wallet.walletId, keyQuorumId: quorum.keyQuorumId };
}

/** A canton wallet owned by a 2-of-3 quorum of fresh keys A, B and C, with a raw-sign intent opened before any change. */
async function removalSetup(run: Run, label: string) {
  const [a, b, c] = await Promise.all([
    freshKey(run),
    freshKey(run),
    freshKey(run),
  ]);
  const policyId = await policy(run, a.publicKeyDer, label);
  const { walletId, keyQuorumId } = await quorumWallet(
    run,
    a.adapter,
    [a.publicKeyDer, b.publicKeyDer, c.publicKeyDer],
    2,
    policyId,
    label,
  );
  const earlier = await method(
    a.adapter,
    "createRawSignIntent",
  )({
    walletId,
    payloadHex: hash(),
    expiresAtMs: Date.now() + HOUR,
    idempotencyKey: `${run.name}-${label}`,
  });
  return { a, b, c, keyQuorumId, earlier };
}

/** A and B approve a quorum update that removes C, and the update is reported. */
async function removeC(
  run: Run,
  setup: Awaited<ReturnType<typeof removalSetup>>,
  id: string,
): Promise<void> {
  const { a, b, keyQuorumId } = setup;
  const update = await method(
    a.adapter,
    "createKeyQuorumUpdateIntent",
  )({
    keyQuorumId,
    threshold: 2,
    userIds: [],
    authorizationPublicKeysDer: [a.publicKeyDer, b.publicKeyDer],
    expiresAtMs: Date.now() + HOUR,
  });
  for (const member of [a, b]) {
    await method(
      member.adapter,
      "authorizeIntent",
    )({
      intentId: update.intentId,
      authorizationKeyRef: await appKeyRef(member.adapter),
    });
  }
  const updated = await method(
    a.adapter,
    "getIntent",
  )({ intentId: update.intentId });
  const quorum = await run.client.keyQuorums().get(keyQuorumId);
  finding(
    `${id} update`,
    `${updated.status}; quorum now ${String(quorum.authorization_keys.length)} key(s), threshold ${String(
      quorum.authorization_threshold,
    )}`,
  );
}

async function appKeyRef(adapter: CantonPrivyServerWalletAdapter) {
  return (await method(adapter, "appAuthorizationKey")({})).keyRef;
}

const checks: Record<string, (run: Run, args: Args) => Promise<void>> = {
  async "change-intents"(run) {
    const a = await freshKey(run);
    const b = await freshKey(run);
    const policyId = await policy(run, a.publicKeyDer, "change");
    const { walletId, keyQuorumId } = await quorumWallet(
      run,
      a.adapter,
      [a.publicKeyDer, b.publicKeyDer],
      2,
      policyId,
      "change",
    );
    const held = await run.client.policies().get(policyId);
    const ruleId = held.rules[0]?.id;
    if (ruleId === undefined) throw new Error("the policy has no rule");
    const rule = {
      name: "Live check rule",
      method: "*",
      action: "DENY" as const,
      conditions: [
        {
          field_source: "system",
          field: "current_unix_timestamp",
          operator: "gte",
          value: "0",
        },
      ],
    };
    const changes = [
      {
        type: "wallet.additionalSigners" as const,
        walletId,
        signerIds: [keyQuorumId],
      },
      { type: "policy.update" as const, policyId, name: `${run.name} renamed` },
      { type: "policy.owner" as const, policyId, keyQuorumId },
      { type: "rule.create" as const, policyId, rule },
      { type: "rule.update" as const, policyId, ruleId, rule },
      { type: "rule.delete" as const, policyId, ruleId },
    ];
    const ids = {
      policy: policyId,
      wallet: walletId,
      rule: ruleId,
      keyQuorum: keyQuorumId,
    };
    const opened: string[] = [];
    /** The adapter's intent ID of each rule change it opened. */
    const ruleIntents = new Map<string, string>();
    for (const change of changes) {
      try {
        const record = await method(
          a.adapter,
          "createChangeIntent",
        )({ change, expiresAtMs: Date.now() + HOUR });
        opened.push(record.intentId);
        if (change.type.startsWith("rule.")) {
          ruleIntents.set(change.type, record.intentId);
        }
        const resource =
          record.intentType === "CHANGE" || record.intentType === "OTHER"
            ? record.resourceId
            : "";
        const expected =
          "walletId" in change ? change.walletId : change.policyId;
        // The record names a rule intent's policy; Privy's own resource_id is read raw (the rule, or empty on a create).
        const raw = await run.client
          .intents()
          .get(record.intentId)
          .then((intent) => intent.resource_id as unknown)
          .catch(() => undefined);
        const rawName =
          raw === undefined
            ? "unread"
            : raw === ""
              ? "empty"
              : (Object.entries(ids).find(([, id]) => id === raw)?.[0] ??
                "another ID");
        const expectedRaw =
          change.type === "rule.create"
            ? "empty"
            : "ruleId" in change
              ? "rule"
              : "walletId" in change
                ? "wallet"
                : "policy";
        finding(
          `change-intents ${change.type}`,
          `${record.intentType}${
            record.intentType === "CHANGE" || record.intentType === "OTHER"
              ? ` (${record.privyIntentType})`
              : ""
          }; record resource is ${
            resource === expected ? "the wallet or policy" : "something else"
          }; Privy's resource_id is ${rawName}`,
          // Rule intents (10 December 2026): Privy's resource_id is the rule (empty on a create), the record's the policy.
          change.type.startsWith("rule.")
            ? record.intentType === "CHANGE" &&
                resource === expected &&
                rawName === expectedRaw
            : undefined,
        );
      } catch (error) {
        finding(
          `change-intents ${change.type}`,
          `refused (${failure(error)})`,
          change.type.startsWith("rule.") ? false : undefined,
        );
        if (
          change.type === "rule.create" &&
          typeof error === "object" &&
          error !== null &&
          "code" in error &&
          error.code === "PRIVY_INVALID_RESPONSE"
        ) {
          // The adapter refused Privy's answer: open the same intent with @privy-io/node and print its shape.
          try {
            const raw: unknown = await run.client
              .intents()
              .createPolicyRule(policyId, {
                ...(rule as unknown as Omit<
                  Parameters<
                    ReturnType<PrivyClient["intents"]>["createPolicyRule"]
                  >[1],
                  "request_expiry"
                >),
                request_expiry: Date.now() + HOUR,
              });
            finding("change-intents rule.create answer", shapeOf(raw, ids));
            const intentId =
              typeof raw === "object" && raw !== null && "intent_id" in raw
                ? raw.intent_id
                : undefined;
            if (typeof intentId === "string") opened.push(intentId);
          } catch (rawError) {
            finding(
              "change-intents rule.create answer",
              `refused (${failure(rawError)})`,
            );
          }
        }
      }
    }
    let listingError: unknown;
    const listed = await method(
      a.adapter,
      "listIntents",
    )({ resourceId: policyId, status: "pending" }).catch((error: unknown) => {
      listingError = error;
      return undefined;
    });
    // Privy lists the policy's rule intents with it, which the SDK attributes to the policy (10 December 2026): each
    // rule intent opened must be listed as a CHANGE.
    const missing = ["rule.create", "rule.update", "rule.delete"].filter(
      (type) => {
        const intentId = ruleIntents.get(type);
        return !listed?.some(
          (intent) =>
            intent.intentId === intentId && intent.intentType === "CHANGE",
        );
      },
    );
    finding(
      "change-intents policy listing",
      listed === undefined
        ? `could not be read (${failure(listingError)})`
        : `${String(listed.length)} pending intent(s) on the policy, of ${String(opened.length)} opened; ${
            missing.length === 0
              ? "every rule intent listed as CHANGE"
              : `not listed as CHANGE: ${missing.join(", ")}`
          }`,
      listed !== undefined && missing.length === 0,
    );
    if (listed === undefined) {
      // What Privy listed, each intent's shape, read with @privy-io/node (at most 20).
      try {
        let count = 0;
        for await (const intent of run.client
          .intents()
          .list({ resource_id: policyId, status: "pending" })) {
          count += 1;
          if (count > 20) break;
          finding(
            `change-intents policy listing #${String(count)}`,
            shapeOf(intent, ids),
          );
        }
        if (count === 0) {
          finding("change-intents policy listing raw", "no intents");
        }
      } catch (rawError) {
        finding(
          "change-intents policy listing raw",
          `refused (${failure(rawError)})`,
        );
      }
    }
    for (const intentId of opened) {
      await method(
        a.adapter,
        "rejectIntent",
      )({ intentId }).catch(() => undefined);
    }
  },

  async "rule-create-executed"(run) {
    // A policy of its own, owned by a quorum of one fresh key, so the rule it adds stays on a throwaway policy.
    const a = await freshKey(run);
    const quorum = await sdk.createPrivyKeyQuorum({
      client: run.client,
      userIds: [],
      publicKeysDer: [a.publicKeyDer],
      threshold: 1,
      displayName: `${run.name} rule-exec`.slice(0, 50),
    });
    const { policyId } = await sdk.createPrivyCantonPolicy({
      client: run.client,
      name: `${run.name} rule-exec`,
      owner: { keyQuorumId: quorum.keyQuorumId },
    });
    const ruleIdsOf = async (): Promise<readonly string[]> =>
      (await run.client.policies().get(policyId)).rules.map((rule) => rule.id);
    const before = await ruleIdsOf();
    const rule = {
      name: "Live check executed rule",
      method: "exportPrivateKey",
      action: "DENY" as const,
      conditions: [
        {
          field_source: "system",
          field: "current_unix_timestamp",
          operator: "gte",
          value: "0",
        },
      ],
    };
    const opened = await method(
      a.adapter,
      "createChangeIntent",
    )({
      change: { type: "rule.create", policyId, rule },
      expiresAtMs: Date.now() + HOUR,
    });
    const intentId = opened.intentId;
    try {
      const answered = await method(
        a.adapter,
        "authorizeIntent",
      )({ intentId, authorizationKeyRef: await appKeyRef(a.adapter) });
      finding("rule-create-executed authorize", `answered ${answered.status}`);
    } catch (error) {
      finding(
        "rule-create-executed authorize",
        `refused (${failure(error)})`,
        false,
      );
    }
    const added = (await ruleIdsOf()).filter((id) => !before.includes(id));
    const ids: Record<string, string> = {
      policy: policyId,
      keyQuorum: quorum.keyQuorumId,
      ...Object.fromEntries(
        before.map((id, index) => [`oldRule${String(index)}`, id]),
      ),
      ...Object.fromEntries(
        added.map((id, index) => [`newRule${String(index)}`, id]),
      ),
    };
    finding(
      "rule-create-executed policy",
      `${String(added.length)} rule(s) added, ${String(before.length)} before`,
    );
    // Privy's executed intent, read raw: its shape and which known ID resource_id is (the new rule is now known).
    let status: unknown;
    try {
      const raw: unknown = await run.client.intents().get(intentId);
      finding("rule-create-executed raw", shapeOf(raw, ids));
      const record =
        typeof raw === "object" && raw !== null
          ? (raw as Record<string, unknown>)
          : {};
      status = record.status;
      const held = record.policy;
      const rules =
        typeof held === "object" && held !== null && "rules" in held
          ? held.rules
          : undefined;
      const result = record.action_result;
      finding(
        "rule-create-executed raw policy",
        `policy ${
          typeof held === "object" && held !== null
            ? `{${Object.keys(held).sort().join(",")}}`
            : held === null
              ? "null"
              : typeof held
        }; its rules ${
          Array.isArray(rules)
            ? `array(${String(rules.length)}), new rule listed: ${String(
                rules.some(
                  (entry: unknown) =>
                    typeof entry === "object" &&
                    entry !== null &&
                    "id" in entry &&
                    added.includes(entry.id as string),
                ),
              )}`
            : "absent"
        }; action_result ${
          typeof result === "object" && result !== null
            ? `{${Object.keys(result).sort().join(",")}}`
            : result === null
              ? "null"
              : typeof result
        }`,
      );
    } catch (error) {
      finding("rule-create-executed raw", `refused (${failure(error)})`);
    }
    // The SDK reads the executed rule create as the policy's change (records.ts accepts the new rule as its resource_id
    // only when the intent's policy object lists it).
    try {
      const record = await method(a.adapter, "getIntent")({ intentId });
      finding(
        "rule-create-executed getIntent",
        `${record.intentType}${
          record.intentType === "CHANGE" ? ` ${record.change.type}` : ""
        }, ${record.status}; record resource is ${
          record.intentType === "CHANGE" || record.intentType === "OTHER"
            ? record.resourceId === policyId
              ? "the policy"
              : "something else"
            : "none"
        }`,
        record.intentType === "CHANGE" &&
          record.change.type === "rule.create" &&
          record.resourceId === policyId,
      );
    } catch (error) {
      finding(
        "rule-create-executed getIntent",
        `refused (${failure(error)}); Privy's status ${
          typeof status === "string" ? status : "unread"
        }`,
        false,
      );
    }
    try {
      const listed = await method(
        a.adapter,
        "listIntents",
      )({ resourceId: policyId, status: "executed" });
      const found = listed.some((entry) => entry.intentId === intentId);
      finding(
        "rule-create-executed policy listing",
        `${String(listed.length)} executed intent(s) on the policy, the rule create among them: ${String(found)}`,
        found,
      );
    } catch (error) {
      finding(
        "rule-create-executed policy listing",
        `could not be read (${failure(error)})`,
        false,
      );
    }
  },

  async "delegated-owner"(run) {
    const app = await freshKey(run);
    const signer = await sdk.createPrivyKeyQuorum({
      client: run.client,
      userIds: [],
      includeAppKey: { publicKeyDer: app.publicKeyDer },
      threshold: 1,
      displayName: `app signer ${run.name}`.slice(0, 50),
    });
    const [ada, eve] = await Promise.all(
      ["ada", "eve"].map((name) =>
        sdk.pregenerateCantonPrivyUserWallet({
          client: run.client,
          user: { email: `${name}-${run.name}@example.com` },
          delegatedSigner: { signerId: signer.keyQuorumId },
        }),
      ),
    );
    if (ada === undefined || eve === undefined) throw new Error("no users");
    const listed = await run.client
      .wallets()
      .list({ user_id: did(ada.userId), chain_type: "canton" });
    const wallet = listed.data.find((entry) => entry.address === ada.address);
    finding(
      "delegated-owner listing",
      wallet === undefined
        ? "the user's listing does NOT include their canton wallet"
        : `listed under the user; owner_id ${wallet.owner_id === null ? "null" : "set"}`,
    );
    if (wallet?.owner_id) {
      try {
        const owner = await run.client.keyQuorums().get(wallet.owner_id);
        const users = owner.user_ids ?? [];
        finding(
          "delegated-owner quorum",
          `threshold ${String(owner.authorization_threshold)}, ${String(users.length)} user(s), the user alone: ${String(
            users.length === 1 && did(users[0] ?? "") === did(ada.userId),
          )}, ${String(owner.authorization_keys.length)} key(s)`,
        );
      } catch (error) {
        finding("delegated-owner quorum", `lookup failed: ${failure(error)}`);
      }
    }
    const others = await run.client
      .wallets()
      .list({ user_id: did(eve.userId), chain_type: "canton" });
    finding(
      "delegated-owner other user",
      `another user's listing includes the wallet: ${String(
        others.data.some((entry) => entry.address === ada.address),
      )}`,
    );
    try {
      const user = await run.client.users()._get(did(ada.userId));
      const linked = user.linked_accounts.some(
        (account) =>
          "address" in account &&
          account.address === ada.address &&
          "chain_type" in account &&
          account.chain_type === "canton",
      );
      finding(
        "delegated-owner linked account",
        `the user's linked_accounts name the canton wallet: ${String(linked)}`,
      );
    } catch (error) {
      finding(
        "delegated-owner linked account",
        `lookup failed: ${failure(error)}`,
      );
    }
  },

  async "deny-export"(run) {
    const owner = await freshKey(run);
    const policyId = await policy(run, owner.publicKeyDer, "deny export");
    const wallet = await owner.adapter.createWallet({
      externalId: `${run.name}-export`,
      displayName: `${run.name} export`,
      ownerAuthorizationPublicKeyDer: owner.publicKeyDer,
      policyIds: [policyId],
      idempotencyKey: `${run.name}-export`,
    });
    try {
      // The answer, if any, is a private key of a throwaway wallet: never read or printed.
      await run.client.wallets().exportPrivateKey(wallet.walletId, {
        authorization_context: {
          authorization_private_keys: [owner.privateKey],
        },
      });
      finding(
        "deny-export",
        "NOT enforced: Privy exported the canton wallet's key despite the DENY rule",
      );
    } catch (error) {
      finding("deny-export", `export refused (${failure(error)})`);
    }
  },

  async "override-policy"(run) {
    const signerKey = await freshKey(run);
    const signer = await sdk.createPrivyKeyQuorum({
      client: run.client,
      userIds: [],
      publicKeysDer: [signerKey.publicKeyDer],
      threshold: 1,
      displayName: `delegated signer ${run.name}`.slice(0, 50),
    });
    // Allows nothing for a year: if Privy applies it to the signer, the signer cannot sign.
    const denying = await policy(
      run,
      signerKey.publicKeyDer,
      "override deny",
      Date.now() + 365 * DAY,
    );
    const allowing = await policy(
      run,
      signerKey.publicKeyDer,
      "override allow",
    );
    const keyRef = await appKeyRef(signerKey.adapter);
    for (const [label, policyId] of [
      ["deny", denying],
      ["allow", allowing],
    ] as const) {
      const user = await sdk.pregenerateCantonPrivyUserWallet({
        client: run.client,
        user: { email: `override-${label}-${run.name}@example.com` },
        delegatedSigner: {
          signerId: signer.keyQuorumId,
          policyIds: [policyId],
        },
      });
      try {
        await signerKey.adapter.rawSign({
          walletId: user.walletId,
          authorizationKeyRef: keyRef,
          payloadHex: hash(),
          idempotencyKey: `${run.name}-override-${label}`,
          expiresAtMs: Date.now() + 2 * 60_000,
        });
        finding(`override-policy ${label}`, "the signer signed");
      } catch (error) {
        finding(`override-policy ${label}`, `refused (${failure(error)})`);
      }
    }
    console.log(
      "  Honoured when `deny` is refused with PRIVY_POLICY_DENIED and `allow` signed.",
    );
  },

  async "reject-body"(run) {
    const a = await freshKey(run);
    const b = await freshKey(run);
    const policyId = await policy(run, a.publicKeyDer, "reject");
    const { walletId } = await quorumWallet(
      run,
      a.adapter,
      [a.publicKeyDer, b.publicKeyDer],
      2,
      policyId,
      "reject",
    );
    const open = method(a.adapter, "createRawSignIntent");
    const first = await open({
      walletId,
      payloadHex: hash(),
      expiresAtMs: Date.now() + HOUR,
      idempotencyKey: `${run.name}-reject-1`,
    });
    try {
      const rejected = await method(
        a.adapter,
        "rejectIntent",
      )({
        intentId: first.intentId,
      });
      const read = await method(
        a.adapter,
        "getIntent",
      )({
        intentId: first.intentId,
      });
      finding(
        "reject-body adapter",
        `answered ${rejected.status}, reads ${read.status}`,
      );
    } catch (error) {
      finding("reject-body adapter", `failed (${failure(error)})`);
    }
    const second = await open({
      walletId,
      payloadHex: hash(),
      expiresAtMs: Date.now() + HOUR,
      idempotencyKey: `${run.name}-reject-2`,
    });
    try {
      const answer = await run.client.intents().reject(second.intentId);
      finding(
        "reject-body @privy-io/node without a body",
        `accepted (${answer.status}): the 415 is gone`,
      );
    } catch (error) {
      finding(
        "reject-body @privy-io/node without a body",
        `refused (${failure(error)})`,
      );
    }
  },

  async "window-open"(run) {
    const adapter = sdk.privyServerWallets(run.client, {
      authorizationKey: required("PRIVY_AUTHORIZATION_KEY"),
    });
    const appKey = await method(adapter, "appAuthorizationKey")({});
    const policyId = await policy(run, appKey.publicKeyDer, "window");
    // A quorum of the app's key alone: the intent waits for its one approval, which `window-approve` gives.
    const { walletId } = await quorumWallet(
      run,
      adapter,
      [appKey.publicKeyDer],
      1,
      policyId,
      "window",
    );
    const expiresAtMs = Date.now() + DAY;
    const intent = await method(
      adapter,
      "createRawSignIntent",
    )({
      walletId,
      payloadHex: hash(),
      expiresAtMs,
      idempotencyKey: `${run.name}-window`,
    });
    finding(
      "window-open",
      `intent ${intent.intentId} (${intent.status}) expires ${new Date(expiresAtMs).toISOString()}`,
    );
    console.log(
      `  Approve between ${new Date(expiresAtMs - HOUR).toISOString()} and ${new Date(expiresAtMs - 60_000).toISOString()}:`,
    );
    console.log(
      `  node scripts/live-privy-checks.ts window-approve --intent ${intent.intentId}`,
    );
  },

  async "window-approve"(run, args) {
    if (args.intent === undefined) {
      console.error("window-approve needs --intent <id> from window-open.");
      process.exit(2);
    }
    const adapter = sdk.privyServerWallets(run.client, {
      authorizationKey: required("PRIVY_AUTHORIZATION_KEY"),
    });
    const before = await method(
      adapter,
      "getIntent",
    )({ intentId: args.intent });
    const leftMs = before.expiresAtMs - Date.now();
    finding(
      "window-approve before",
      `${before.status}, ${String(Math.round(leftMs / 60_000))} minute(s) left`,
    );
    try {
      const after = await method(
        adapter,
        "authorizeIntent",
      )({
        intentId: args.intent,
        authorizationKeyRef: await appKeyRef(adapter),
      });
      const read = await method(
        adapter,
        "getIntent",
      )({ intentId: args.intent });
      finding(
        "window-approve",
        `answered ${after.status}, reads ${read.status}${
          read.intentType === "RAW_SIGN"
            ? `, signature ${read.signatureHex === undefined ? "absent" : "present"}`
            : ""
        }`,
      );
    } catch (error) {
      finding("window-approve", `failed (${failure(error)})`);
    }
  },

  async "policy-enforced"(run) {
    const owner = await freshKey(run);
    const policyId = await policy(
      run,
      owner.publicKeyDer,
      "not yet",
      Date.now() + 365 * DAY,
    );
    const wallet = await owner.adapter.createWallet({
      externalId: `${run.name}-policy`,
      displayName: `${run.name} policy`,
      ownerAuthorizationPublicKeyDer: owner.publicKeyDer,
      policyIds: [policyId],
      idempotencyKey: `${run.name}-policy`,
    });
    try {
      await owner.adapter.rawSign({
        walletId: wallet.walletId,
        authorizationKeyRef: await appKeyRef(owner.adapter),
        payloadHex: hash(),
        idempotencyKey: `${run.name}-policy`,
        expiresAtMs: Date.now() + 2 * 60_000,
      });
      finding("policy-enforced", "NOT enforced: Privy signed", false);
    } catch (error) {
      finding(
        "policy-enforced",
        `refused (${failure(error)}; expected PRIVY_POLICY_DENIED, HTTP 400)`,
        codeOf(error) === "PRIVY_POLICY_DENIED" && statusOf(error) === 400,
      );
    }
  },

  async "quorum-keys-der"(run) {
    const keys = await Promise.all([freshKey(run), freshKey(run)]);
    const sent = keys.map((key) => key.publicKeyDer);
    const quorum = await sdk.createPrivyKeyQuorum({
      client: run.client,
      userIds: [],
      publicKeysDer: sent,
      threshold: 2,
      displayName: `${run.name} der`.slice(0, 50),
    });
    const read = await run.client.keyQuorums().get(quorum.keyQuorumId);
    const back = read.authorization_keys.map((key) => key.public_key);
    const same =
      sent.length === back.length && sent.every((key) => back.includes(key));
    finding("quorum-keys-der", `returned byte for byte: ${String(same)}`, same);
  },

  async "app-secret-alone"(run) {
    const a = await freshKey(run);
    const policyId = await policy(run, a.publicKeyDer, "secret alone");
    const { walletId } = await quorumWallet(
      run,
      a.adapter,
      [a.publicKeyDer],
      1,
      policyId,
      "secret",
    );
    try {
      await run.client
        .wallets()
        .rawSign(walletId, { params: { hash: `0x${hash()}` } });
      finding(
        "app-secret-alone",
        "NOT refused: the app secret alone signed",
        false,
      );
    } catch (error) {
      finding(
        "app-secret-alone",
        `refused (${failure(error)}; expected HTTP 401)`,
        statusOf(error) === 401,
      );
    }
  },

  async "removed-member"(run) {
    // Live fact 6: C never approved before the change. Open the intent, remove C, then C approves for the first time.
    const setup = await removalSetup(run, "removed");
    const { a, c, earlier } = setup;
    await removeC(run, setup, "removed-member");
    let refusedAs400 = false;
    try {
      await method(
        c.adapter,
        "authorizeIntent",
      )({
        intentId: earlier.intentId,
        authorizationKeyRef: await appKeyRef(c.adapter),
      });
      finding(
        "removed-member",
        "NOT refused: the removed key authorized",
        false,
      );
    } catch (error) {
      refusedAs400 = statusOf(error) === 400;
      finding(
        "removed-member",
        `the removed key's first approval is refused (${failure(error)}; expected HTTP 400)`,
        refusedAs400,
      );
    }
    if (!refusedAs400) return;
    const read = await method(
      a.adapter,
      "getIntent",
    )({ intentId: earlier.intentId });
    finding(
      "removed-member intent",
      `${read.status} (expected pending)`,
      read.status === "pending",
    );
  },

  async "removed-earlier-approval"(run) {
    // Not a live fact yet: does an approval C gave BEFORE its removal still count toward the old threshold?
    const setup = await removalSetup(run, "earlier");
    const { a, c, earlier } = setup;
    try {
      await method(
        c.adapter,
        "authorizeIntent",
      )({
        intentId: earlier.intentId,
        authorizationKeyRef: await appKeyRef(c.adapter),
      });
    } catch (error) {
      finding(
        "removed-earlier-approval",
        `C's approval before the change failed (${failure(error)}); nothing to report`,
      );
      return;
    }
    await removeC(run, setup, "removed-earlier-approval");
    try {
      const after = await method(
        a.adapter,
        "authorizeIntent",
      )({
        intentId: earlier.intentId,
        authorizationKeyRef: await appKeyRef(a.adapter),
      });
      finding(
        "removed-earlier-approval",
        `after A's approval: ${after.status} (executed means C's earlier approval still counted)`,
      );
    } catch (error) {
      finding(
        "removed-earlier-approval",
        `A's approval refused (${failure(error)})`,
      );
    }
  },

  async "quorum-patch"(run) {
    // Live fact 4: a key-quorum update is a PATCH. Send only a new display name; the keys and threshold must stay.
    const [a, b] = await Promise.all([freshKey(run), freshKey(run)]);
    const sent = [a.publicKeyDer, b.publicKeyDer];
    const quorum = await sdk.createPrivyKeyQuorum({
      client: run.client,
      userIds: [],
      publicKeysDer: sent,
      threshold: 2,
      displayName: `${run.name} patch`.slice(0, 50),
    });
    try {
      await run.client.keyQuorums().update(quorum.keyQuorumId, {
        display_name: `${run.name} patched`.slice(0, 50),
        authorization_context: {
          authorization_private_keys: [a.privateKey, b.privateKey],
        },
      });
    } catch (error) {
      finding("quorum-patch", `update failed (${failure(error)})`, false);
      return;
    }
    const read = await run.client.keyQuorums().get(quorum.keyQuorumId);
    const keys = read.authorization_keys.map((key) => key.public_key);
    const kept =
      read.authorization_threshold === 2 &&
      keys.length === sent.length &&
      sent.every((key) => keys.includes(key));
    finding("quorum-patch", `omitted fields kept: ${String(kept)}`, kept);
  },

  async "expiry-cap"(run) {
    const a = await freshKey(run);
    const b = await freshKey(run);
    const policyId = await policy(run, a.publicKeyDer, "expiry");
    const { walletId } = await quorumWallet(
      run,
      a.adapter,
      [a.publicKeyDer, b.publicKeyDer],
      2,
      policyId,
      "expiry",
    );
    for (const [label, ms] of [
      ["72 hours", 72 * HOUR],
      ["7 days", 7 * DAY],
    ] as const) {
      try {
        // Directly through @privy-io/node: the adapter refuses more than 72 hours before asking Privy.
        const intent = await run.client.intents().rawSign(walletId, {
          params: { hash: `0x${hash()}` },
          request_expiry: Date.now() + ms,
        });
        finding(`expiry-cap ${label}`, `accepted (${intent.status})`);
        await method(
          a.adapter,
          "rejectIntent",
        )({
          intentId: intent.intent_id,
        }).catch(() => undefined);
      } catch (error) {
        finding(`expiry-cap ${label}`, `refused (${failure(error)})`);
      }
    }
  },
};

const DEFAULT_CHECKS = Object.keys(checks).filter(
  (name) => !name.startsWith("window-"),
);

interface Args {
  readonly names: readonly string[];
  readonly intent?: string;
}

function parseArgs(argv: readonly string[]): Args {
  const names: string[] = [];
  let intent: string | undefined;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] ?? "";
    if (arg === "--intent") {
      intent = argv[index + 1];
      index += 1;
    } else if (arg in checks) {
      names.push(arg);
    } else {
      console.error(
        `Unknown check ${arg}. Checks: ${Object.keys(checks).join(", ")}.`,
      );
      process.exit(2);
    }
  }
  return {
    names: names.length > 0 ? names : DEFAULT_CHECKS,
    ...(intent !== undefined ? { intent } : {}),
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const run: Run = {
    client: new PrivyClient({
      appId: required("PRIVY_APP_ID"),
      appSecret: required("PRIVY_APP_SECRET"),
      ...(process.env["PRIVY_API_URL"]
        ? { apiUrl: process.env["PRIVY_API_URL"] }
        : {}),
      // Privy's debug logs print the authorization-signature header.
      logLevel: "off",
    }),
    name: `live-${Date.now().toString(36)}`,
  };
  console.log(`Run ${run.name}`);
  let failed = false;
  for (const name of args.names) {
    const check = checks[name];
    if (check === undefined) continue;
    try {
      await check(run, args);
    } catch (error) {
      failed = true;
      finding(name, `did not complete (${failure(error)})`);
    }
  }
  if (failed || regressed) process.exitCode = 1;
}

main().catch((error: unknown) => {
  console.error(`Failed: ${failure(error)}`);
  process.exit(1);
});
