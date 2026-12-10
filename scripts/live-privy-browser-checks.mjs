#!/usr/bin/env node
/**
 * Live checks of the member's browser half of an organization approval, in a real browser (Chromium, by Playwright)
 * running Privy's React SDK against the SDK's Privy dev app:
 *
 *   npm run build && npm --prefix examples/react-user-wallet install --package-lock=false
 *   PRIVY_TEST_EMAIL=... PRIVY_TEST_OTP=... PRIVY_APP_SECRET=... npm run live:privy-browser
 *
 * It serves `examples/organization-approvals/browser/live-check/` with Vite on http://127.0.0.1:5173 (an origin the
 * dev app allows), logs the test account in with Privy's own `useLoginWithEmail` (email OTP), and checks:
 *
 *   a) The member's browser reads `GET https://api.privy.io/v1/intents/<id>` with its own access token, through
 *      `readPrivyIntent` (`privy-intent.ts`): whether CORS lets the page read the answer, and its status. Without the
 *      app secret, for a made-up intent ID (the answer's status only); with it, for a pending raw-sign intent on a
 *      wallet a 1-of-1 key quorum of the test user owns (Privy must return it), and a second account outside the
 *      quorum must be refused it (404 or 403). The outsider is the dev app's documented "Playground" test account
 *      (`privy.outsiderTestAccount` in `test/live/config.json`, not a secret); PRIVY_TEST_OUTSIDER_EMAIL and
 *      PRIVY_TEST_OUTSIDER_OTP override it, together. It only logs in (the page creates no embedded wallet) and reads.
 *   b) `useAuthorizationSignature().generateAuthorizationSignature` as the source of the SDK browser helper's
 *      signature: without the app secret, `signCantonPrivyOrganizationApproval` over a request for a made-up intent
 *      (only that Privy's hook signs headless, and the shape of what it returns); with it, the server's approval
 *      request (`intentAuthorizationRequest`, as `server.organization(spec).approvalRequest` builds it) checked by
 *      `checkApprovalRequest` against the intent read from Privy, signed in the browser, relayed by the server
 *      (`authorizeIntent` with `{ signature, timestamp }`), and Privy executes the intent, its signature verifies under
 *      the wallet's key, and Privy counts the test user as the approver.
 *
 * Required: PRIVY_TEST_EMAIL, PRIVY_TEST_OTP. PRIVY_APP_SECRET adds the server side (the quorum wallet and its intent);
 * without it those checks are reported as skipped, and the run does not prove the two open items. The Privy app id is
 * public, from `test/live/config.json` (PRIVY_APP_ID overrides it). Like `live-privy-user-checks.mjs`, every run reuses
 * the fixed-name 1-of-1 quorum and policy `cpsdk-live-caller` of the test user and makes one wallet
 * (`cpsdk-live-browser-<run id>`) and one intent. Privy rate-limits logins: do not run it while another live job logs
 * the same account in. Exit codes: 0 all passed, 1 a failure, 2 missing env.
 *
 * It prints findings only: booleans, statuses, IDs and SDK error codes; never a token, the OTP, a key or a signature.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

import { PrivyClient } from "@privy-io/node";

import { canonicalPrivyUserId } from "../dist/index.js";
import * as privyNode from "../dist/privy-node.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const PAGE_DIR = fileURLToPath(
  new URL(
    "../examples/organization-approvals/browser/live-check/",
    import.meta.url,
  ),
);
const HOST = "127.0.0.1";
const PORT = 5173;
const CONFIG = JSON.parse(
  fs.readFileSync(new URL("../test/live/config.json", import.meta.url), "utf8"),
);

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    console.error(`Missing ${name}.`);
    process.exit(2);
  }
  return value;
}
const APP_ID =
  process.env.PRIVY_APP_ID?.trim() ||
  CONFIG.privy?.appId ||
  required("PRIVY_APP_ID");
const EMAIL = required("PRIVY_TEST_EMAIL");
const OTP = required("PRIVY_TEST_OTP");
const APP_SECRET = process.env.PRIVY_APP_SECRET?.trim();
// The outsider: a documented test account of the dev app (not a secret), unless the environment names
// another as a pair (an email or OTP alone would mix two accounts).
const OUTSIDER_ENV = {
  email: process.env.PRIVY_TEST_OUTSIDER_EMAIL?.trim(),
  otp: process.env.PRIVY_TEST_OUTSIDER_OTP?.trim(),
};
const OUTSIDER =
  OUTSIDER_ENV.email && OUTSIDER_ENV.otp
    ? OUTSIDER_ENV
    : CONFIG.privy?.outsiderTestAccount;
const OUTSIDER_EMAIL = OUTSIDER?.email;
const OUTSIDER_OTP = OUTSIDER?.otp;

const results = [];
let failures = 0;
function result(id, ok, detail = "") {
  if (!ok) failures += 1;
  const line = `${ok ? "PASS" : "FAIL"} ${id}${detail ? `: ${detail}` : ""}`;
  results.push(line);
  console.log(line);
}
const info = (id, detail) => console.log(`info ${id}: ${detail}`);
const skip = (id, why) => console.log(`SKIP ${id}: ${why}`);
/** An error's SDK code (and Privy's status), else its name: never its message, which may quote input. */
function codeOf(error) {
  let code = error instanceof Error ? error.name : "unknown";
  if (typeof error?.code === "string") code = error.code;
  const status = error?.safeContext?.privyStatus ?? error?.status;
  return typeof status === "number" ? `${code} (HTTP ${String(status)})` : code;
}
/** What a page call threw: Playwright wraps it, so only the first line, with anything token-like cut. */
function pageError(error) {
  const text = error instanceof Error ? error.message : String(error);
  return text
    .split("\n")[0]
    .replace(/eyJ[\w-]+\.[\w-]+\.[\w-]+/gu, "<jwt>")
    .slice(0, 300);
}
/** A read's findings, for the result line. */
const readDetail = (read) =>
  `status ${String(read.status)}, CORS blocked ${String(read.corsBlocked)}${read.ok ? "" : `, refused: ${read.error ?? "?"}`}`;

// ---- The page: Vite (the react-user-wallet example's pinned install) on the dev app's allowed origin ----
const viteEntry = createRequire(
  new URL("../examples/react-user-wallet/package.json", import.meta.url),
).resolve("vite");
const { createServer } = await import(pathToFileURL(viteEntry).href);
const vite = await createServer({
  configFile: false,
  root: PAGE_DIR,
  logLevel: "warn",
  clearScreen: false,
  server: { host: HOST, port: PORT, strictPort: true },
  resolve: {
    // The page imports the built package, as an app does (`npm run build` first).
    alias: {
      "@fairmint/canton-privy-sdk/browser": `${ROOT}dist/browser.js`,
    },
    dedupe: ["react", "react-dom", "@privy-io/react-auth"],
  },
});
await vite.listen();
const pageUrl = `http://${HOST}:${String(PORT)}/?appId=${encodeURIComponent(APP_ID)}`;
info("page", `${pageUrl.split("?")[0]} served`);

let playwright;
try {
  playwright = await import("playwright");
} catch {
  console.error(
    "Install Playwright (npm install) and Chromium (npx playwright install chromium).",
  );
  await vite.close();
  process.exit(2);
}
const browser = await playwright.chromium.launch();
let page;

async function cleanup() {
  try {
    if (page) {
      await page.evaluate(() =>
        window.liveCheck?.userId() ? window.liveCheck.logout() : undefined,
      );
    }
  } catch {
    // best effort
  }
  await browser.close().catch(() => {});
  await vite.close().catch(() => {});
}

/** Opens a fresh page and context (no session left from another login) and waits for Privy to be ready. */
async function openPage() {
  if (page) await page.context().close();
  const context = await browser.newContext();
  page = await context.newPage();
  page.on("pageerror", (error) =>
    info("page error", pageError(error).slice(0, 200)),
  );
  await page.goto(pageUrl);
  await page.waitForFunction(() => window.liveCheck?.ready() === true, null, {
    timeout: 60_000,
  });
}

/** Logs an account in with Privy's own email OTP hooks; returns its user ID, or null. */
async function login(email, code) {
  await page.evaluate(([e, c]) => window.liveCheck.login(e, c), [email, code]);
  await page.waitForFunction(() => window.liveCheck?.userId() !== null, null, {
    timeout: 30_000,
  });
  return page.evaluate(() => window.liveCheck.userId());
}

try {
  // ---- 1. The page and the member's login ----
  await openPage();
  result("page loads Privy's React SDK on the allowed origin", true, HOST);
  let memberId;
  try {
    memberId = await login(EMAIL, OTP);
    result(
      "member logs in by email OTP (useLoginWithEmail)",
      !!memberId,
      `user ${String(memberId)}`,
    );
  } catch (error) {
    result(
      "member logs in by email OTP (useLoginWithEmail)",
      false,
      pageError(error),
    );
    throw new Error("stop");
  }
  const member = canonicalPrivyUserId(memberId);

  // ---- a) Without a real intent: CORS and the token's acceptance on GET /v1/intents/<id> ----
  {
    const read = await page.evaluate(
      (id) => window.liveCheck.readIntent(id),
      `cpsdk-live-browser-${crypto.randomUUID()}`,
    );
    result(
      "a. the browser reads Privy's answer to GET /v1/intents/<made-up id> (CORS allows the page)",
      !read.corsBlocked && typeof read.status === "number",
      readDetail(read),
    );
    // The control: a made-up token on the same route. A different answer means Privy accepted the member's token.
    const control = await page.evaluate(
      (id) => window.liveCheck.readIntent(id, true),
      `cpsdk-live-browser-${crypto.randomUUID()}`,
    );
    result(
      "a. Privy accepts the member's token on GET /v1/intents (a made-up token is answered differently)",
      !control.corsBlocked &&
        typeof control.status === "number" &&
        read.status === 404 &&
        control.status !== read.status,
      `member token ${String(read.status)}, made-up token ${String(control.status)}`,
    );
  }

  // ---- b) Without a real intent: Privy's generateAuthorizationSignature through the SDK helper ----
  // A PrivyClient with a dummy secret builds the request offline (utils().requestFormatter), as part d of
  // live-privy-user-checks.mjs does.
  {
    const offline = new PrivyClient({
      appId: APP_ID,
      appSecret: "offline-dummy-secret",
      logLevel: "off",
    });
    const intentId = `cpsdk-live-browser-${crypto.randomUUID()}`;
    const hashHex = crypto.randomBytes(32).toString("hex");
    const walletId = "cpsdk-live-browser-made-up-wallet";
    const now = Date.now();
    const madeUp = {
      intent_id: intentId,
      intent_type: "RAW_SIGN",
      resource_id: walletId,
      status: "pending",
      created_at: now,
      expires_at: now + 60 * 60_000,
      authorization_details: [],
      request_details: {
        method: "POST",
        url: `https://api.privy.io/v1/wallets/${walletId}/raw_sign`,
        body: { params: { hash: `0x${hashHex}` } },
      },
    };
    const adapter = privyNode.privyServerWallets(
      {
        utils: () => offline.utils(),
        wallets: () => offline.wallets(),
        keyQuorums: () => offline.keyQuorums(),
        intents: () => ({
          get: async (id) => {
            if (id !== intentId) throw new Error("unknown intent");
            return madeUp;
          },
        }),
      },
      {
        authorizationKey: crypto
          .generateKeyPairSync("ec", { namedCurve: "P-256" })
          .privateKey.export({ format: "der", type: "pkcs8" })
          .toString("base64"),
        appId: APP_ID,
      },
    );
    const { request } = await adapter.intentAuthorizationRequest({
      intentId,
      timestamp: now,
    });
    try {
      const signed = await page.evaluate(
        ([r, v]) => window.liveCheck.signUnchecked(r, v),
        [request, { intentId, hashHex, expiresAtMs: now + 60 * 60_000 }],
      );
      result(
        "b. Privy's generateAuthorizationSignature signs the SDK helper's request headless",
        signed.isDer && signed.timestamp === now,
        `DER ${String(signed.isDer)}, bytes ${String(signed.derBytes)} (made-up intent: Privy does not check it here)`,
      );
    } catch (error) {
      result(
        "b. Privy's generateAuthorizationSignature signs the SDK helper's request headless",
        false,
        pageError(error),
      );
    }
  }

  // ---- With the app secret: a real quorum wallet and intent ----
  if (!APP_SECRET) {
    skip(
      "a. member reads its pending intent / b. Privy accepts the browser's approval",
      "PRIVY_APP_SECRET is not set: the quorum wallet and its intent cannot be made",
    );
  } else {
    const appClient = new PrivyClient({
      appId: APP_ID,
      appSecret: APP_SECRET,
      logLevel: "off",
    });
    // The adapter needs the app's key even for a quorum's wallet: a throwaway one, never a quorum member.
    const adapter = privyNode.privyServerWallets(appClient, {
      authorizationKey: crypto
        .generateKeyPairSync("ec", { namedCurve: "P-256" })
        .privateKey.export({ format: "der", type: "pkcs8" })
        .toString("base64"),
      appId: APP_ID,
    });
    const STABLE_NAME = "cpsdk-live-caller";
    let wallet;
    try {
      let existingQuorumId;
      for await (const quorum of appClient.keyQuorums().list()) {
        if (
          quorum.display_name === STABLE_NAME &&
          quorum.authorization_threshold === 1 &&
          (quorum.authorization_keys ?? []).length === 0 &&
          (quorum.key_quorum_ids ?? []).length === 0 &&
          (quorum.user_ids ?? []).length === 1 &&
          canonicalPrivyUserId(quorum.user_ids[0]) === member
        ) {
          existingQuorumId = quorum.id;
          break;
        }
      }
      const quorum = await privyNode.createPrivyKeyQuorum({
        client: appClient,
        userIds: [memberId],
        threshold: 1,
        displayName: STABLE_NAME,
        ...(existingQuorumId === undefined
          ? {}
          : { keyQuorumId: existingQuorumId }),
      });
      const { policyId } = await privyNode.createPrivyCantonPolicy({
        client: appClient,
        name: STABLE_NAME,
        owner: { keyQuorumId: quorum.keyQuorumId },
      });
      wallet = await adapter.createKeyQuorumWallet({
        externalId: `cpsdk-live-browser-${crypto.randomBytes(4).toString("hex")}`,
        displayName: STABLE_NAME,
        ownerKeyQuorumId: quorum.keyQuorumId,
        additionalSignerIds: [],
        policyIds: [policyId],
        idempotencyKey: crypto.randomUUID(),
      });
      result(
        "setup. a 1-of-1 key quorum of the member owns a new canton wallet",
        wallet.ownerKeyQuorum?.keyQuorumId === quorum.keyQuorumId,
        `quorum ${quorum.keyQuorumId}, wallet ${wallet.walletId}`,
      );
    } catch (error) {
      result(
        "setup. a 1-of-1 key quorum of the member owns a new canton wallet",
        false,
        codeOf(error),
      );
    }

    if (wallet) {
      const hashHex = crypto
        .createHash("sha256")
        .update(`cpsdk-live-browser-${crypto.randomUUID()}`)
        .digest("hex");
      let intentId;
      try {
        intentId = (
          await adapter.createRawSignIntent({
            walletId: wallet.walletId,
            payloadHex: hashHex,
            expiresAtMs: Date.now() + 10 * 60_000,
            idempotencyKey: crypto.randomUUID(),
          })
        ).intentId;
        info("setup. intent", `${intentId} (pending raw sign)`);
      } catch (error) {
        result("setup. a pending raw-sign intent", false, codeOf(error));
      }

      if (intentId) {
        // a) The member's own token reads the pending intent, from the browser.
        const read = await page.evaluate(
          (id) => window.liveCheck.readIntent(id),
          intentId,
        );
        result(
          "a. the member's browser reads its pending intent from Privy with its own token",
          read.ok &&
            read.status === 200 &&
            !read.corsBlocked &&
            read.walletId === wallet.walletId &&
            read.hashHex === hashHex,
          `${readDetail(read)}, wallet matches ${String(read.walletId === wallet.walletId)}, hash matches ${String(read.hashHex === hashHex)}`,
        );

        // a) A user outside the quorum is refused the same intent while it is still pending, then the member
        // logs back in to approve it.
        if (!OUTSIDER_EMAIL || !OUTSIDER_OTP) {
          skip(
            "a. a user outside the quorum is refused the pending intent",
            "no outsider account: set privy.outsiderTestAccount in test/live/config.json or PRIVY_TEST_OUTSIDER_EMAIL and PRIVY_TEST_OUTSIDER_OTP",
          );
        } else {
          try {
            await page.evaluate(() => window.liveCheck.logout());
            await openPage();
            const outsiderId = await login(OUTSIDER_EMAIL, OUTSIDER_OTP);
            if (canonicalPrivyUserId(outsiderId) === member) {
              result(
                "a. a user outside the quorum is refused the pending intent",
                false,
                "the outsider is the member",
              );
            } else {
              const outsider = await page.evaluate(
                (id) => window.liveCheck.readIntent(id),
                intentId,
              );
              result(
                "a. a user outside the quorum is refused the pending intent",
                !outsider.ok &&
                  !outsider.corsBlocked &&
                  (outsider.status === 404 || outsider.status === 403),
                `user ${String(outsiderId)}, ${readDetail(outsider)}`,
              );
            }
          } catch (error) {
            result(
              "a. a user outside the quorum is refused the pending intent",
              false,
              pageError(error),
            );
          }
        }
        if (OUTSIDER_EMAIL && OUTSIDER_OTP) {
          await page.evaluate(() => window.liveCheck.logout());
          await openPage();
          const again = await login(EMAIL, OTP);
          if (canonicalPrivyUserId(again) !== member) {
            result("member logs back in", false, `user ${String(again)}`);
            throw new Error("stop");
          }
        }

        // b) The server's approval request, checked and signed in the browser, relayed by the server.
        try {
          const { request } = await adapter.intentAuthorizationRequest({
            intentId,
            timestamp: Date.now(),
          });
          const signed = await page.evaluate(
            ([id, r]) => window.liveCheck.approve(id, r),
            [intentId, request],
          );
          result(
            "b. the browser signs the server's request (checkApprovalRequest, then useAuthorizationSignature)",
            canonicalPrivyUserId(signed.userId) === member &&
              typeof signed.signature === "string",
            `approver is the member ${String(canonicalPrivyUserId(signed.userId) === member)}`,
          );
          const authorized = await adapter.authorizeIntent({
            intentId,
            signature: {
              signature: signed.signature,
              timestamp: signed.timestamp,
            },
          });
          const intent =
            authorized.status === "executed"
              ? authorized
              : await adapter.getIntent({ intentId });
          const signatureHex =
            intent.intentType === "RAW_SIGN"
              ? (intent.signatureHex ?? null)
              : null;
          let verifies = false;
          try {
            verifies =
              signatureHex !== null &&
              crypto.verify(
                null,
                Buffer.from(hashHex, "hex"),
                crypto.createPublicKey({
                  key: Buffer.from(wallet.publicKeyDer, "base64"),
                  format: "der",
                  type: "spki",
                }),
                Buffer.from(signatureHex.replace(/^0x/u, ""), "hex"),
              );
          } catch {
            verifies = false;
          }
          const counted = [
            ...new Set(
              (intent.approvals ?? []).flatMap((approval) =>
                approval.signedUserIds.map(canonicalPrivyUserId),
              ),
            ),
          ];
          result(
            "b. Privy accepts the browser's signature: the intent executes and its signature verifies",
            intent.status === "executed" && verifies,
            `status ${intent.status}, signature verifies under the wallet key ${String(verifies)}`,
          );
          result(
            "b. Privy counts the member as the approver",
            counted.includes(member),
            `counted ${String(counted.length)}, includes the member ${String(counted.includes(member))}`,
          );
        } catch (error) {
          result(
            "b. Privy accepts the browser's approval",
            false,
            error instanceof Error && error.name === "Error"
              ? pageError(error)
              : codeOf(error),
          );
        }
      }
    }
  }
} catch (error) {
  if (!(error instanceof Error && error.message === "stop")) {
    result("run", false, pageError(error));
  }
} finally {
  await cleanup();
}

console.log(
  `\n${String(results.length - failures)}/${String(results.length)} passed.`,
);
process.exit(failures === 0 ? 0 : 1);
