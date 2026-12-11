#!/usr/bin/env node
/**
 * Live checks of the user-wallet paths against the SDK's Privy dev app, headless: no browser. It logs a Privy
 * test account in by email OTP over Privy's REST API (what Privy's browser SDK does), takes the session authorization
 * key Privy's embedded-wallet iframe would hold, and drives this package's REAL code (the built `dist/`) with callbacks
 * backed by those live calls:
 *
 *   npm run build
 *   PRIVY_TEST_EMAIL=... PRIVY_TEST_OTP=... npm run live:privy-user
 *
 * Required: PRIVY_TEST_EMAIL, PRIVY_TEST_OTP (environment only: login credentials). The Privy app id is public and
 * comes from `test/live/config.json` (`privy.appId`); set PRIVY_APP_ID to point a local run at another dev app. Optional:
 * PRIVY_APP_SECRET (adds part e: the checks that need the logged-in user's access token AND the app, see below),
 * PRIVY_API_URL (part e only), PRIVY_TEST_WALLET_ID (the linked `canton` wallet to use; default the first). Parts a to d
 * need no app secret. The login never creates a user or a wallet: it logs in with Privy's `no-signup` mode, stops if Privy still reports a
 * new user, and the account must already have a linked Privy `canton` embedded wallet. Each run opens one Privy session
 * and one session authorization key, and logs the session out at the end. Privy rate-limits (429): space runs out. Exit
 * codes: 0 all passed, 1 a failure, 2 missing env, 3 a 429 from any Privy call.
 *
 * Privy's side is a headless imitation of Privy's browser SDK and embedded-wallet iframe, not Privy's own browser code:
 * the script signs each raw_sign request with the session key itself and sends the headers Privy's SDK sends (Origin
 * auth.privy.io, privy-client), since the wallet routes refuse other origins (invalid_origin). Part d) calls no Privy
 * endpoint: its generateAuthorizationSignature is the script's own P-256 signer. The SDK code under test is the real
 * `dist/`.
 *
 * It never prints a token, a key, the OTP or a signature: only booleans, ids, lengths, SDK error codes and HTTP status
 * codes. Privy's error bodies are not printed (they can echo the request).
 *
 * What it proves (one line per result):
 *   a) createCantonPrivyBrowserSigner over a live raw_sign: signTopology (a party-onboarding topology built here for the
 *      wallet's key, on a made-up participant: nothing reaches a ledger) and signMessage, each verified by the SDK
 *      against the wallet's key; a tampered multi-hash, another key's party, another participant and a declined confirm
 *      are refused before Privy is called, with their SDK code and outcome not-submitted.
 *   b) The browser user wallet: the linked-account helpers over Privy's live user, and a CIP-0103 provider's
 *      `signMessage` (the one provider request that needs no ledger) through the same live raw_sign.
 *   c) Token verification with @privy-io/node and a dummy app secret, keys from Privy's JWKS (a result of its own; no
 *      fallback): the adapter's `verifyUserJwt` and `verifyPrivyRequest` accept the real access and identity tokens
 *      and bind them to the user; Privy's own token (another audience; a FAIL if the login did not return it), a
 *      tampered one and an expired one signed by another key are refused.
 *   d) signCantonPrivyOrganizationApproval over an approval request the SDK's adapter built for a made-up raw-sign
 *      intent: the SDK hands generateAuthorizationSignature an input whose canonical form equals the request's
 *      payloadBase64, and the result, signed here with the live session key, verifies over that payload. It does not
 *      prove Privy's useAuthorizationSignature signs the same bytes. A request for another hash is refused before
 *      anything is signed.
 *   e) (with PRIVY_APP_SECRET) The caller's access token against a live quorum wallet: a 1-of-1 key quorum of the
 *      logged-in user owns a canton wallet; a raw-sign intent authorized with the user's access token executes and its
 *      signature verifies under the wallet key; a second intent is rejected (the reject sends a JSON body: Privy answers
 *      415 without one) and reads back rejected; and the user Privy counts as the approver is exactly the token's
 *      subject (`verifyUserJwt`), the logged-in user. Privy cannot delete what it makes, and the app's policies are
 *      capped: every run reuses one 1-of-1 key quorum of the test user and one policy it owns, both named
 *      `cpsdk-live-caller` (found by name, made on the first run), and makes only a wallet (external id
 *      `cpsdk-live-caller-<run id>`) and its intents; the throwaway authorization key is made for the run.
 */
import crypto from "node:crypto";
import fs from "node:fs";

import { PrivyClient } from "@privy-io/node";

import { canonicalPrivyUserId } from "../dist/index.js";
import * as browser from "../dist/browser.js";
import * as privyNode from "../dist/privy-node.js";
import { computeTopologyMultiHash } from "@fairmint/canton-protocol/topology";

// The Privy app is the SDK's own dev app: its public id is in test/live/config.json, and PRIVY_APP_ID overrides it for
// a local run against another dev app. Exits 2 when neither is set.
const CONFIG = JSON.parse(
  fs.readFileSync(new URL("../test/live/config.json", import.meta.url), "utf8"),
);
const APP_ID =
  process.env.PRIVY_APP_ID?.trim() ||
  CONFIG.privy?.appId ||
  required("PRIVY_APP_ID");
const AUTH = "https://auth.privy.io";
// Privy's own embedded-wallet origin: the wallet routes refuse other origins (invalid_origin) on the dev app.
const WALLET_ORIGIN = "https://auth.privy.io";
const PARTICIPANT = `live-check-participant::1220${"ab".repeat(32)}`;
const PARTY_HINT = "cpsdk-live-check";

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    console.error(`Missing ${name}.`);
    process.exit(2);
  }
  return value;
}
const EMAIL = required("PRIVY_TEST_EMAIL");
const OTP = required("PRIVY_TEST_OTP");

const results = [];
let failures = 0;
/** One result line. `ok` false counts as a failure; `detail` is ids, booleans, codes or lengths only. */
function result(id, ok, detail = "") {
  if (!ok) failures += 1;
  const line = `${ok ? "PASS" : "FAIL"} ${id}${detail ? `: ${detail}` : ""}`;
  results.push(line);
  console.log(line);
}
function info(id, detail) {
  console.log(`info ${id}: ${detail}`);
}
/** An SDK error's code, or the error's name: never its message (it may quote input). */
function codeOf(error) {
  let code = error instanceof Error ? error.name : "unknown";
  if (error && typeof error === "object") {
    if (typeof error.code === "string" || typeof error.code === "number") {
      code = String(error.code);
    }
  }
  // Privy's HTTP status, when the SDK error wraps a failed raw_sign (its `cause`).
  const status = error?.cause?.status ?? error?.status;
  return typeof status === "number" ? `${code} (HTTP ${String(status)})` : code;
}
/**
 * A refusal before Privy: refused with `code` and outcome `not-submitted`, and no Privy call (`calls` 0). The detail
 * prints the measured values.
 */
function refusedBeforePrivy(id, refused, code, calls, extra = "") {
  result(
    id,
    refused.refused &&
      refused.code === code &&
      refused.outcome === "not-submitted" &&
      calls === 0,
    `${refused.code}, outcome ${String(refused.outcome)}, Privy calls ${String(calls)}${extra}`,
  );
}
async function refusal(call) {
  try {
    await call();
    return { refused: false, code: "none" };
  } catch (error) {
    return {
      refused: true,
      code: codeOf(error),
      outcome: error?.outcome,
    };
  }
}

/** Stop on a Privy HTTP failure: exit 3 on a 429 (rate limit), else 1. Privy's body is never printed. */
async function stopOnHttp(what, status) {
  console.error(`Privy ${what} answered HTTP ${String(status)}.`);
  await logout();
  process.exit(status === 429 ? 3 : 1);
}
/** Set once the login answered: logs the session out (best effort) so a run leaves no live session behind. */
let logout = async () => {};

// ---- Privy REST (what Privy's browser SDK calls) ----
const baseHeaders = {
  "privy-app-id": APP_ID,
  "Content-Type": "application/json",
  "privy-client": "js-sdk-core:0.81.0",
};
async function call(path, { method = "POST", body, headers = {} } = {}) {
  const response = await fetch(AUTH + path, {
    method,
    headers: { ...baseHeaders, ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: response.status, json };
}

/** RFC 8785 canonical JSON, as Privy's authorization signatures use. */
function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value)
    .sort()
    .filter((key) => value[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
    .join(",")}}`;
}

// ---- 1. Login ----
const init = await call("/api/v1/passwordless/init", {
  body: { email: EMAIL },
});
if (init.status !== 200) {
  await stopOnHttp("login init", init.status);
}
// `no-signup`: an email Privy does not know is refused instead of creating a user.
const login = await call("/api/v1/passwordless/authenticate", {
  body: { email: EMAIL, code: OTP, mode: "no-signup" },
});
if (login.status !== 200 || !login.json) {
  await stopOnHttp("login", login.status);
}
const accessToken = login.json.token; // aud = the app: what getAccessToken() returns and app servers verify
const privyToken = login.json.privy_access_token; // aud = auth.privy.io: what Privy's own routes take
const identityToken = login.json.identity_token;
const userId = login.json.user.id;
logout = async () => {
  try {
    const answer = await call("/api/v1/sessions/logout", {
      body: { refresh_token: login.json.refresh_token },
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    info("logout", `HTTP ${String(answer.status)}`);
  } catch (error) {
    info(
      "logout",
      `failed (${error instanceof Error ? error.name : "unknown"})`,
    );
  }
};
result(
  "login",
  typeof accessToken === "string" && typeof identityToken === "string",
  `user ${userId}, new user ${String(login.json.is_new_user)}`,
);
if (login.json.is_new_user !== false) {
  console.error(
    "Privy reports a new (or unknown) user: this script never signs a user up. Check PRIVY_TEST_EMAIL.",
  );
  await logout();
  process.exit(1);
}

const linkedCanton = login.json.user.linked_accounts.filter(
  (account) =>
    account.type === "wallet" &&
    account.chain_type === "canton" &&
    account.wallet_client_type === "privy",
);
info(
  "linkedCantonWallets",
  linkedCanton.map((account) => account.id).join(", ") || "none",
);
if (linkedCanton.length === 0) {
  console.error(
    "The account has no linked Privy canton wallet; this script never creates one.",
  );
  await logout();
  process.exit(1);
}

// ---- 2. The session authorization key (what Privy's embedded-wallet iframe holds) ----
const bearer = {
  Authorization: `Bearer ${privyToken ?? accessToken}`,
  Origin: WALLET_ORIGIN,
};
const walletAuth = await call("/api/v1/wallets/authenticate", {
  body: { user_jwt: privyToken ?? accessToken },
  headers: bearer,
});
if (walletAuth.status !== 200 || !walletAuth.json) {
  await stopOnHttp("wallet authenticate", walletAuth.status);
}
const sessionKey = crypto.createPrivateKey({
  key: Buffer.from(
    walletAuth.json.authorization_key.replace(/^wallet-auth:/u, ""),
    "base64",
  ),
  format: "der",
  type: "pkcs8",
});
const sessionPublicKey = crypto.createPublicKey(sessionKey);
result(
  "session authorization key",
  sessionKey.asymmetricKeyDetails?.namedCurve === "prime256v1",
  `P-256 ${String(sessionKey.asymmetricKeyDetails?.namedCurve === "prime256v1")}, expires in ${String(Math.round((walletAuth.json.expires_at - Date.now()) / 60_000))} min`,
);

const walletId = process.env.PRIVY_TEST_WALLET_ID?.trim() || linkedCanton[0].id;
const linked = linkedCanton.find((account) => account.id === walletId);
const sessionWallet = walletAuth.json.wallets.find(
  (wallet) => wallet.id === walletId,
);
if (!linked || !sessionWallet) {
  console.error(
    `Wallet ${walletId} is not one of the user's linked canton wallets.`,
  );
  await logout();
  process.exit(1);
}
info(
  "wallet",
  `${walletId} address ${linked.address}, linked account carries public key ${String(typeof linked.public_key === "string")}`,
);

/** Privy's linked account in react-auth's camel case (what `usePrivy().user.linkedAccounts` holds). */
const camelAccounts = login.json.user.linked_accounts.map((account) => ({
  type: account.type,
  id: account.id ?? null,
  address: account.address,
  publicKey:
    account.public_key ??
    (account.id === walletId ? sessionWallet.public_key : null),
  chainType: account.chain_type,
  walletClientType: account.wallet_client_type,
}));
const privyUser = { id: userId, linkedAccounts: camelAccounts };

// ---- 3. Live raw_sign: Privy's useSignRawHash().signRawHash, headless ----
let rawSignCalls = 0;
/** Whether Privy rate-limited a raw_sign: the run then exits 3, like a 429 on login. */
let rawSignRateLimited = false;
async function signRawHash(input) {
  rawSignCalls += 1;
  if (input.address !== linked.address || input.chainType !== "canton") {
    throw new Error("signRawHash asked for another wallet");
  }
  const path = `/api/v1/wallets/${walletId}/raw_sign`;
  const body = { params: { hash: input.hash } };
  const expiry = String(Date.now() + 15 * 60_000);
  const signature = crypto
    .sign(
      "sha256",
      Buffer.from(
        canonical({
          version: 1,
          url: AUTH + path,
          method: "POST",
          headers: { "privy-app-id": APP_ID, "privy-request-expiry": expiry },
          body,
        }),
      ),
      sessionKey,
    )
    .toString("base64");
  const answer = await call(path, {
    body,
    headers: {
      ...bearer,
      "privy-authorization-signature": signature,
      "privy-request-expiry": expiry,
    },
  });
  if (answer.status !== 200) {
    if (answer.status === 429) rawSignRateLimited = true;
    // `status` is what the SDK reads to classify Privy's failure (429: PRIVY_RATE_LIMITED).
    const error = new Error(`raw_sign answered HTTP ${String(answer.status)}`);
    error.status = answer.status;
    throw error;
  }
  return { signature: answer.json?.data?.signature };
}

// ---- Local Ed25519 verification, independent of the SDK ----
const walletRawKey = Buffer.from(
  sessionWallet.public_key.replace(/^0x/u, ""),
  "hex",
).subarray(-32);
const walletKeyDer = Buffer.concat([
  Buffer.from("302a300506032b6570032100", "hex"),
  walletRawKey,
]);
const walletKey = crypto.createPublicKey({
  key: walletKeyDer,
  format: "der",
  type: "spki",
});
const ed25519Verifies = (bytes, signatureBase64) =>
  crypto.verify(null, bytes, walletKey, Buffer.from(signatureBase64, "base64"));

// ---- Party-onboarding topology for a key (a Canton 3.7 participant's generate-topology bytes) ----
function varint(value) {
  const bytes = [];
  let rest = value;
  while (rest >= 0x80) {
    bytes.push((rest % 0x80) | 0x80);
    rest = Math.floor(rest / 0x80);
  }
  bytes.push(rest);
  return bytes;
}
function message(fields) {
  const out = [];
  for (const [field, wire, value] of fields) {
    out.push(...varint(field * 8 + wire));
    if (wire === 0) out.push(...varint(value));
    else out.push(...varint(value.length), ...value);
  }
  return Uint8Array.from(out);
}
const utf8 = (text) => new TextEncoder().encode(text);
function partyTopology(partyId, keyDer, participantUid) {
  const key = message([
    [2, 0, 4], // format DER
    [3, 2, keyDer],
    [5, 2, Uint8Array.from([1, 5, 4])], // usages, packed
    [6, 0, 1], // key spec Ed25519
  ]);
  const keys = message([
    [1, 2, key],
    [2, 0, 1],
  ]);
  const participant = message([
    [1, 2, utf8(participantUid)],
    [2, 0, 2],
    [3, 0, 4],
  ]);
  const p2p = message([
    [1, 2, utf8(partyId)],
    [2, 0, 1],
    [3, 2, participant],
    [4, 2, keys],
  ]);
  const transaction = message([
    [1, 0, 1],
    [2, 0, 1],
    [3, 2, message([[9, 2, p2p]])],
  ]);
  return Buffer.from(
    message([
      [1, 2, transaction],
      [2, 0, 31],
    ]),
  ).toString("base64");
}
const fingerprintOf = (rawKey) =>
  `1220${crypto
    .createHash("sha256")
    .update(Buffer.concat([Buffer.from("0000000c", "hex"), rawKey]))
    .digest("hex")}`;

result(
  "wallet address is its key's Canton fingerprint",
  fingerprintOf(walletRawKey) === linked.address,
);

// ---- a) createCantonPrivyBrowserSigner ----
const confirmed = [];
const browserWallet = {
  id: walletId,
  address: linked.address,
  publicKey: sessionWallet.public_key,
  chainType: "canton",
  walletClientType: "privy",
};
const signer = browser.createCantonPrivyBrowserSigner({
  wallet: browserWallet,
  signRawHash,
  confirm: async (intent) => {
    confirmed.push(intent.kind);
    return true;
  },
  participantId: PARTICIPANT,
});
result(
  "a. signer key is the wallet's key",
  signer.publicKeyBase64 === walletKeyDer.toString("base64"),
);

const partyId = `${PARTY_HINT}::${linked.address}`;
const topology = partyTopology(partyId, walletKeyDer, PARTICIPANT);
const multiHashHex = computeTopologyMultiHash([topology]);
const multiHash = Buffer.from(multiHashHex, "hex").toString("base64");
{
  const before = rawSignCalls;
  try {
    const signature = await signer.signTopology({
      partyId,
      topologyTransactions: [topology],
      multiHash,
    });
    const calls = rawSignCalls - before;
    const verified = ed25519Verifies(
      Buffer.from(multiHashHex, "hex"),
      signature,
    );
    result(
      "a. signTopology over a live raw_sign",
      calls === 1 && verified,
      `party ${partyId}, confirm asked ${confirmed.at(-1)}, Privy calls ${String(calls)}, signature bytes ${String(Buffer.from(signature, "base64").length)}, verified locally ${String(verified)}`,
    );
  } catch (error) {
    result("a. signTopology over a live raw_sign", false, codeOf(error));
  }
}
{
  const text = `canton-privy-sdk live check ${new Date().toISOString()}`;
  const before = rawSignCalls;
  try {
    const signature = await signer.signMessage(text);
    const calls = rawSignCalls - before;
    const verified = ed25519Verifies(Buffer.from(text, "utf8"), signature);
    result(
      "a. signMessage over a live raw_sign",
      calls === 1 && verified,
      `confirm asked ${confirmed.at(-1)}, Privy calls ${String(calls)}, verified locally ${String(verified)}`,
    );
  } catch (error) {
    result("a. signMessage over a live raw_sign", false, codeOf(error));
  }
}
{
  // The participant's multi-hash with one byte flipped: the SDK recomputes it from the bytes and refuses.
  const tampered = Buffer.from(multiHashHex, "hex");
  tampered[tampered.length - 1] ^= 0x01;
  const before = rawSignCalls;
  const confirms = confirmed.length;
  const refused = await refusal(() =>
    signer.signTopology({
      partyId,
      topologyTransactions: [topology],
      multiHash: tampered.toString("base64"),
    }),
  );
  const asked = confirmed.length - confirms;
  refusedBeforePrivy(
    "a. tampered multi-hash refused before Privy",
    asked === 0 ? refused : { ...refused, refused: false },
    "HASH_MISMATCH",
    rawSignCalls - before,
    `, confirms asked ${String(asked)}`,
  );
}
{
  // A topology onboarding another key's party: never signed with this wallet.
  const otherRaw = crypto
    .generateKeyPairSync("ed25519")
    .publicKey.export({ format: "der", type: "spki" })
    .subarray(-32);
  const otherDer = Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"),
    otherRaw,
  ]);
  const otherParty = `${PARTY_HINT}::${fingerprintOf(otherRaw)}`;
  const otherTopology = partyTopology(otherParty, otherDer, PARTICIPANT);
  const before = rawSignCalls;
  const refused = await refusal(() =>
    signer.signTopology({
      partyId: otherParty,
      topologyTransactions: [otherTopology],
      multiHash: Buffer.from(
        computeTopologyMultiHash([otherTopology]),
        "hex",
      ).toString("base64"),
    }),
  );
  refusedBeforePrivy(
    "a. another key's party refused before Privy",
    refused,
    "SIGNER_PARTY_MISMATCH",
    rawSignCalls - before,
  );
}
{
  // Hosted on another participant than the signer's: refused.
  const elsewhere = partyTopology(
    partyId,
    walletKeyDer,
    `elsewhere::1220${"cd".repeat(32)}`,
  );
  const before = rawSignCalls;
  const refused = await refusal(() =>
    signer.signTopology({
      partyId,
      topologyTransactions: [elsewhere],
      multiHash: Buffer.from(
        computeTopologyMultiHash([elsewhere]),
        "hex",
      ).toString("base64"),
    }),
  );
  refusedBeforePrivy(
    "a. another participant refused before Privy",
    refused,
    "HASH_MISMATCH",
    rawSignCalls - before,
  );
}
{
  const declining = browser.createCantonPrivyBrowserSigner({
    wallet: browserWallet,
    signRawHash,
    confirm: async () => false,
    participantId: PARTICIPANT,
  });
  const before = rawSignCalls;
  const refused = await refusal(() =>
    declining.signMessage("declined live check message"),
  );
  refusedBeforePrivy(
    "a. declined confirm refused before Privy",
    refused,
    "USER_REJECTED",
    rawSignCalls - before,
  );
}

// ---- b) The browser user wallet ----
{
  // userWallet finds the user's canton wallet in usePrivy().user's linked accounts (the first, or the one at `address`).
  const first = browser.userWallet({
    user: privyUser,
    signRawHash,
    confirm: async () => true,
  });
  const userWallet = browser.userWallet({
    user: privyUser,
    address: linked.address,
    signRawHash,
    confirm: async () => true,
  });
  result(
    "b. userWallet over the live user",
    first.privyWallet.address === linkedCanton[0].address &&
      userWallet.privyWallet.address === linked.address &&
      userWallet.walletId === walletId,
    `first ${String(first.walletId)}, chosen ${String(userWallet.walletId)}`,
  );
  let transportCalls = 0;
  const provider = await browser.createCantonPrivyProvider({
    wallet: userWallet,
    audience: "canton-privy-sdk-live-check",
    partyId,
    networkId: "canton:devnet",
    transport: {
      call: async () => {
        transportCalls += 1;
        throw new Error("No ledger in this check.");
      },
    },
  });
  const status = await provider.request({ method: "status" });
  result(
    "b. provider status",
    status?.provider?.walletKind === "user" &&
      status?.network?.networkId === "canton:devnet",
    `walletKind ${String(status?.provider?.walletKind)}`,
  );
  {
    // The provider signs only text of 64 to 8192 bytes: a shorter message is refused (-32602) before Privy.
    const before = rawSignCalls;
    const refused = await refusal(() =>
      provider.request({
        method: "signMessage",
        params: { message: "too short" },
      }),
    );
    refusedBeforePrivy(
      "b. provider refuses a short message before Privy",
      refused,
      "-32602",
      rawSignCalls - before,
    );
  }
  const text = `canton-privy-sdk CIP-0103 provider live check of the user wallet path at ${new Date().toISOString()}`;
  const before = rawSignCalls;
  try {
    const answer = await provider.request({
      method: "signMessage",
      params: { message: text },
    });
    const calls = rawSignCalls - before;
    const verified = ed25519Verifies(
      Buffer.from(text, "utf8"),
      answer.signature,
    );
    result(
      "b. provider signMessage over a live raw_sign",
      calls === 1 && transportCalls === 0 && verified,
      `Privy calls ${String(calls)}, verified locally ${String(verified)}, ledger calls ${String(transportCalls)}`,
    );
  } catch (error) {
    result(
      "b. provider signMessage over a live raw_sign",
      false,
      codeOf(error),
    );
  }
  info(
    "b. not checked",
    "prepareExecute, onboardCantonPrivyParty and listCantonPrivyParties need the backend and a ledger",
  );
}

// ---- c) Token verification without the app secret ----
const DUMMY_SECRET = "not-the-app-secret";
// No jwtVerificationKey: the client fetches Privy's JWKS. There is no fallback, so the cases below prove the JWKS path.
const client = new PrivyClient({ appId: APP_ID, appSecret: DUMMY_SECRET });
try {
  await client.utils().auth().verifyAccessToken(accessToken);
  result("c. Privy's JWKS verifies the access token with a dummy secret", true);
} catch (error) {
  result(
    "c. Privy's JWKS verifies the access token with a dummy secret",
    false,
    `${error instanceof Error ? error.name : "unknown"}${typeof error?.status === "number" ? ` (HTTP ${String(error.status)})` : ""}`,
  );
}
const throwawayAppKey = crypto
  .generateKeyPairSync("ec", { namedCurve: "P-256" })
  .privateKey.export({ format: "der", type: "pkcs8" })
  .toString("base64");
const adapter = privyNode.privyServerWallets(client, {
  authorizationKey: throwawayAppKey,
  appId: APP_ID,
});
const canonicalUser = canonicalPrivyUserId(userId);

/** A JWT with its claims changed and the original signature kept. */
function tamperedJwt(jwt, change) {
  const [header, payload, signature] = jwt.split(".");
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  return `${header}.${Buffer.from(JSON.stringify(change(claims))).toString("base64url")}.${signature}`;
}
/** A JWT with the same header and claims, `exp` in the past, signed by a key that is not Privy's. */
function expiredForeignJwt(jwt) {
  const [header, payload] = jwt.split(".");
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  const body = `${header}.${Buffer.from(JSON.stringify({ ...claims, iat: claims.iat - 7200, exp: Math.floor(Date.now() / 1000) - 3600 })).toString("base64url")}`;
  const key = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  }).privateKey;
  const signature = crypto
    .sign("sha256", Buffer.from(body), { key, dsaEncoding: "ieee-p1363" })
    .toString("base64url");
  return `${body}.${signature}`;
}

{
  try {
    const verified = await adapter.verifyUserJwt({ jwt: accessToken });
    result(
      "c. verifyUserJwt binds the real access token to its user",
      canonicalPrivyUserId(verified.userId) === canonicalUser,
      `user ${verified.userId}`,
    );
  } catch (error) {
    result(
      "c. verifyUserJwt binds the real access token to its user",
      false,
      codeOf(error),
    );
  }
  const cases = [
    ["Privy's own token (another audience)", privyToken],
    ["the identity token (not an access token)", identityToken],
    [
      "a tampered token (sub changed, signature kept)",
      tamperedJwt(accessToken, (claims) => ({
        ...claims,
        sub: "did:privy:cl0000000000000000000000",
      })),
    ],
    ["an expired token signed by another key", expiredForeignJwt(accessToken)],
  ];
  for (const [label, jwt] of cases) {
    if (typeof jwt !== "string") {
      result(
        `c. verifyUserJwt refuses ${label}`,
        false,
        "the token is missing from Privy's login answer",
      );
      continue;
    }
    const refused = await refusal(() => adapter.verifyUserJwt({ jwt }));
    result(
      `c. verifyUserJwt refuses ${label}`,
      refused.refused &&
        refused.code === "INVALID_SIGNING_REQUEST" &&
        refused.outcome === "not-submitted",
      `${refused.code}, outcome ${String(refused.outcome)}`,
    );
  }
}
{
  const authenticate = privyNode.verifyPrivyRequest({ client });
  const request = (access, identity) =>
    new Request("https://app.example/api", {
      headers: {
        ...(access ? { authorization: `Bearer ${access}` } : {}),
        ...(identity ? { "privy-id-token": identity } : {}),
      },
    });
  try {
    const caller = await authenticate(request(accessToken, identityToken));
    result(
      "c. verifyPrivyRequest binds both real tokens to the user and their canton wallet",
      caller?.subject === canonicalUser &&
        caller.identity.cantonWallets.some(
          (wallet) => wallet.address === linked.address,
        ),
      `subject ${String(caller?.subject)}, canton wallets ${String(caller?.identity.cantonWallets.length)} (from the identity token, no wallet listing)`,
    );
  } catch (error) {
    result(
      "c. verifyPrivyRequest binds both real tokens to the user and their canton wallet",
      false,
      codeOf(error),
    );
  }
  const cases = [
    ["no identity token", request(accessToken, undefined)],
    [
      "a tampered identity token",
      request(
        accessToken,
        tamperedJwt(identityToken, (claims) => ({
          ...claims,
          sub: "did:privy:cl0000000000000000000000",
        })),
      ),
    ],
    [
      "Privy's own token as the access token",
      typeof privyToken === "string"
        ? request(privyToken, identityToken)
        : undefined,
    ],
    [
      "an expired access token signed by another key",
      request(expiredForeignJwt(accessToken), identityToken),
    ],
  ];
  for (const [label, req] of cases) {
    if (req === undefined) {
      result(
        `c. verifyPrivyRequest refuses ${label}`,
        false,
        "the token is missing from Privy's login answer",
      );
      continue;
    }
    let caller;
    try {
      caller = await authenticate(req);
    } catch (error) {
      caller = `threw ${codeOf(error)}`;
    }
    result(
      `c. verifyPrivyRequest refuses ${label}`,
      caller === null,
      caller === null ? "null (401)" : String(caller),
    );
  }
  // What needs the app secret: Privy's server reads (users().get, wallets().list) answer 401 with a dummy secret.
  try {
    await client.wallets().list({ user_id: userId, chain_type: "canton" });
    info("c. wallets().list with a dummy secret", "answered (unexpected)");
  } catch (error) {
    info(
      "c. wallets().list with a dummy secret",
      `refused HTTP ${String(error?.status ?? codeOf(error))}: verifyPrivyRequest's listing fallback (identity token without canton wallets) needs the app secret`,
    );
  }
}

// ---- d) signCantonPrivyOrganizationApproval with the session authorization key ----
{
  const intentId = `live-check-${crypto.randomUUID()}`;
  const hashHex = crypto.randomBytes(32).toString("hex");
  const now = Date.now();
  // A made-up pending raw-sign intent on the user's wallet, as Privy's `intents().get` returns one: the adapter builds
  // the approval request from it exactly as `server.organization(spec).approvalRequest(ticket)` does.
  const madeUpIntent = {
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
  const offlineClient = {
    utils: () => client.utils(),
    wallets: () => client.wallets(),
    keyQuorums: () => client.keyQuorums(),
    intents: () => ({
      get: async (id) => {
        if (id !== intentId) throw new Error("unknown intent");
        return madeUpIntent;
      },
    }),
  };
  const offlineAdapter = privyNode.privyServerWallets(offlineClient, {
    authorizationKey: throwawayAppKey,
    appId: APP_ID,
  });
  const { request } = await offlineAdapter.intentAuthorizationRequest({
    intentId,
    timestamp: now,
  });
  const verified = {
    kind: "transaction",
    intentId,
    hashHex,
    expiresAtMs: now + 60 * 60_000,
  };
  // The intent's request as the member would read it from Privy (no custom expiry, so no expiry header).
  const intentRequest = { ...madeUpIntent.request_details };
  // Privy's useAuthorizationSignature().generateAuthorizationSignature: ECDSA P-256 / SHA-256 over the canonical
  // request, with the member's session authorization key.
  let generated = 0;
  const generateAuthorizationSignature = async (input) => {
    generated += 1;
    return {
      signature: crypto
        .sign("sha256", Buffer.from(canonical(input)), sessionKey)
        .toString("base64"),
    };
  };
  const payload = Buffer.from(request.payloadBase64, "base64");
  const payloadIsCanonical =
    payload.toString("utf8") === canonical(request.input);
  result(
    "d. the SDK's request payload is the canonical request",
    payloadIsCanonical,
    `payload bytes ${String(payload.length)}, equals canonical input ${String(payloadIsCanonical)}`,
  );
  try {
    const approval = await browser.signCantonPrivyOrganizationApproval({
      request,
      verified,
      intentRequest,
      appId: APP_ID,
      generateAuthorizationSignature,
      userId,
    });
    const der = Buffer.from(approval.signature, "base64");
    const verifiedBySessionKey = crypto.verify(
      "sha256",
      payload,
      sessionPublicKey,
      der,
    );
    result(
      "d. approval signed with the session key is a P-256 signature over the payload",
      approval.userId === userId &&
        approval.timestamp === now &&
        verifiedBySessionKey &&
        der[0] === 0x30,
      `DER signature bytes ${String(der.length)}, verified with the session key's public key ${String(verifiedBySessionKey)}, signatures made ${String(generated)}`,
    );
  } catch (error) {
    result(
      "d. approval signed with the session key is a P-256 signature over the payload",
      false,
      codeOf(error),
    );
  }
  const before = generated;
  const refused = await refusal(() =>
    browser.signCantonPrivyOrganizationApproval({
      request,
      verified: {
        ...verified,
        hashHex: crypto.randomBytes(32).toString("hex"),
      },
      intentRequest,
      appId: APP_ID,
      generateAuthorizationSignature,
      userId,
    }),
  );
  const made = generated - before;
  result(
    "d. a request for another hash is refused before signing",
    refused.refused &&
      refused.code === "SIGNER_PARTY_MISMATCH" &&
      refused.outcome === "not-submitted" &&
      made === 0,
    `${refused.code}, outcome ${String(refused.outcome)}, signatures made ${String(made)}`,
  );
  info(
    "d. not checked",
    "verifyCantonPrivyOrganizationTicket needs a server ticket; Privy's own generateAuthorizationSignature and Privy counting the approval need a browser, a key-quorum wallet and the app secret",
  );
}

// ---- e) The caller's access token against a live quorum wallet (needs the app secret) ----
const APP_SECRET = process.env.PRIVY_APP_SECRET?.trim();
if (!APP_SECRET) {
  info("e. skipped", "PRIVY_APP_SECRET is not set");
} else {
  const run = crypto.randomBytes(4).toString("hex");
  const nameOf = (check) => `cpsdk-live-${check}-${run}`;
  const fixedHash = (label) =>
    crypto.createHash("sha256").update(`cpsdk-live-${label}`).digest("hex");
  const verifiesUnderWallet = (publicKeyDer, hashHex, signatureHex) => {
    try {
      return crypto.verify(
        null,
        Buffer.from(hashHex.replace(/^0x/u, ""), "hex"),
        crypto.createPublicKey({
          key: Buffer.from(publicKeyDer, "base64"),
          format: "der",
          type: "spki",
        }),
        Buffer.from(signatureHex.replace(/^0x/u, ""), "hex"),
      );
    } catch {
      return false;
    }
  };
  /** Users who signed the intent, canonical, over every approval entry. */
  const signedUsers = (intent) => [
    ...new Set(
      (intent.approvals ?? []).flatMap((approval) =>
        approval.signedUserIds.map(canonicalPrivyUserId),
      ),
    ),
  ];
  /** Notes a Privy 429 (the run then exits 3) and returns the SDK error code with Privy's status: never the message. */
  const failed = (error) => {
    if (error?.safeContext?.privyStatus === 429) rawSignRateLimited = true;
    const status = error?.safeContext?.privyStatus;
    return `${codeOf(error)}${typeof status === "number" ? ` (Privy HTTP ${String(status)})` : ""}`;
  };
  const appClient = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    ...(process.env.PRIVY_API_URL ? { apiUrl: process.env.PRIVY_API_URL } : {}),
    // Privy's debug logs print the authorization-signature header.
    logLevel: "off",
  });
  // The adapter needs the app's key even for a quorum's wallet: a throwaway one, never a quorum member here.
  const runKey = crypto
    .generateKeyPairSync("ec", { namedCurve: "P-256" })
    .privateKey.export({ format: "der", type: "pkcs8" })
    .toString("base64");
  const quorumAdapter = privyNode.privyServerWallets(appClient, {
    authorizationKey: runKey,
    appId: APP_ID,
  });

  // The quorum and the policy are permanent at Privy and the app's policies are capped, so every run reuses one
  // fixed-name 1-of-1 quorum of the test user and one fixed-name policy it owns; only the wallet and the intents are
  // per run. An existing quorum is found by display name, exact user and threshold (else created once: Privy answers
  // an identical create with the earlier quorum); `createPrivyCantonPolicy` finds the policy by name and owner.
  const STABLE_NAME = "cpsdk-live-caller";
  const findCallerQuorum = async () => {
    for await (const quorum of appClient.keyQuorums().list()) {
      if (
        quorum.display_name === STABLE_NAME &&
        quorum.authorization_threshold === 1 &&
        (quorum.authorization_keys ?? []).length === 0 &&
        (quorum.key_quorum_ids ?? []).length === 0 &&
        (quorum.user_ids ?? []).length === 1 &&
        canonicalPrivyUserId(quorum.user_ids[0]) === canonicalUser
      ) {
        return quorum.id;
      }
    }
    return undefined;
  };

  let setup;
  try {
    const existingQuorumId = await findCallerQuorum();
    const quorum = await privyNode.createPrivyKeyQuorum({
      client: appClient,
      userIds: [userId],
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
    const wallet = await quorumAdapter.createKeyQuorumWallet({
      externalId: nameOf("caller"),
      displayName: STABLE_NAME,
      ownerKeyQuorumId: quorum.keyQuorumId,
      additionalSignerIds: [],
      policyIds: [policyId],
      idempotencyKey: crypto.randomUUID(),
    });
    setup = { wallet };
    result(
      "e. a 1-of-1 key quorum of the caller owns a new canton wallet",
      wallet.ownerKeyQuorum?.keyQuorumId === quorum.keyQuorumId &&
        wallet.ownerKeyQuorum.threshold === 1 &&
        wallet.ownerKeyQuorum.userIds.length === 1,
      `quorum ${quorum.keyQuorumId}, wallet ${wallet.walletId}`,
    );
  } catch (error) {
    result(
      "e. a 1-of-1 key quorum of the caller owns a new canton wallet",
      false,
      failed(error),
    );
  }

  if (setup) {
    const { wallet } = setup;
    const open = (label) =>
      quorumAdapter.createRawSignIntent({
        walletId: wallet.walletId,
        payloadHex: fixedHash(label),
        expiresAtMs: Date.now() + 10 * 60_000,
        idempotencyKey: crypto.randomUUID(),
      });

    // Authorize with the access token (what `approve(ticket, { userId, jwt })` relays once the SDK verified it).
    try {
      const subject = (await quorumAdapter.verifyUserJwt({ jwt: accessToken }))
        .userId;
      const created = await open("approve");
      const before = signedUsers(created);
      const authorized = await quorumAdapter.authorizeIntent({
        intentId: created.intentId,
        userJwt: accessToken,
      });
      const read =
        authorized.status === "executed"
          ? authorized
          : await quorumAdapter.getIntent({ intentId: created.intentId });
      const signatureHex =
        read.intentType === "RAW_SIGN" ? (read.signatureHex ?? null) : null;
      result(
        "e. an intent authorized with the caller's access token executes and signs",
        read.status === "executed" &&
          signatureHex !== null &&
          verifiesUnderWallet(
            wallet.publicKeyDer,
            fixedHash("approve"),
            signatureHex,
          ),
        `status ${read.status}, signature present ${String(signatureHex !== null)}`,
      );
      const counted = signedUsers(authorized).filter(
        (user) => !before.includes(user),
      );
      result(
        "e. the member Privy counts is the access token's subject, the logged-in user",
        canonicalPrivyUserId(subject) === canonicalUser &&
          counted.length === 1 &&
          counted[0] === canonicalUser,
        `subject is the caller ${String(canonicalPrivyUserId(subject) === canonicalUser)}, counted ${String(counted.length)}, counted is the caller ${String(counted[0] === canonicalUser)}`,
      );
    } catch (error) {
      result(
        "e. an intent authorized with the caller's access token executes and signs",
        false,
        failed(error),
      );
    }

    // Reject: the adapter sends a JSON body (Privy answers 415 without one).
    try {
      const created = await open("reject");
      await quorumAdapter.rejectIntent({ intentId: created.intentId });
      const read = await quorumAdapter.getIntent({
        intentId: created.intentId,
      });
      const raw = await appClient.intents().get(created.intentId);
      result(
        "e. a second intent is rejected and reads back rejected",
        read.status === "rejected" && raw.status === "rejected",
        `adapter ${read.status}, Privy ${String(raw.status)}`,
      );
    } catch (error) {
      result(
        "e. a second intent is rejected and reads back rejected",
        false,
        failed(error),
      );
    }
  }
}

await logout();
console.log(
  `\n${String(results.length - failures)}/${String(results.length)} passed.`,
);
if (rawSignRateLimited) {
  console.error("Privy rate-limited a raw_sign (HTTP 429).");
  process.exit(3);
}
process.exit(failures === 0 ? 0 : 1);
