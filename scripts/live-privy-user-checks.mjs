#!/usr/bin/env node
/**
 * Live checks of the user-wallet paths against Privy's DEV app, headless: no browser, no app secret. It logs a Privy
 * test account in by email OTP over Privy's REST API (what Privy's browser SDK does), takes the session authorization
 * key Privy's embedded-wallet iframe would hold, and drives this package's REAL code (the built `dist/`) with callbacks
 * backed by those live calls:
 *
 *   npm run build
 *   PRIVY_TEST_EMAIL=... PRIVY_TEST_OTP=... npm run live:privy-user
 *
 * Optional: PRIVY_APP_ID (the dev app otherwise), PRIVY_TEST_WALLET_ID (the linked `canton` wallet to use; default the
 * first). It never creates a wallet: the account must already have a linked Privy `canton` embedded wallet. Privy's
 * login rate-limits (429): space runs out.
 *
 * It never prints a token, a key, the OTP or a signature: only booleans, ids, lengths, SDK error codes and HTTP status
 * codes. Privy's error bodies are not printed (they can echo the request).
 *
 * What it proves (one line per result):
 *   a) createCantonPrivyBrowserSigner over a live raw_sign: signTopology (a party-onboarding topology built here for the
 *      wallet's key, on a made-up participant: nothing reaches a ledger) and signMessage, each verified by the SDK
 *      against the wallet's key; a tampered multi-hash, another key's party and a declined confirm are refused before
 *      Privy is called.
 *   b) The browser user wallet: the linked-account helpers over Privy's live user, and a CIP-0103 provider's
 *      `signMessage` (the one provider request that needs no ledger) through the same live raw_sign.
 *   c) Token verification with @privy-io/node and a dummy app secret: the adapter's `verifyUserJwt` and
 *      `verifyPrivyRequest` accept the real access and identity tokens and bind them to the user; a token for another
 *      audience, a tampered one and an expired one signed by another key are refused.
 *   d) signCantonPrivyOrganizationApproval over an approval request the SDK's adapter built for a made-up raw-sign
 *      intent, signed with the live session authorization key: a well-formed P-256 signature over the request's
 *      canonical payload; a request for another hash is refused before anything is signed.
 */
import crypto from "node:crypto";

import { PrivyClient } from "@privy-io/node";

import { canonicalPrivyUserId } from "../dist/index.js";
import * as browser from "../dist/browser.js";
import * as privyNode from "../dist/privy-node.js";
import { computeTopologyMultiHash } from "@fairmint/canton-protocol/topology";

const APP_ID = process.env.PRIVY_APP_ID?.trim() || "clge6cxv5001ajy08n329vdx7";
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
  if (error && typeof error === "object") {
    if (typeof error.code === "string" || typeof error.code === "number") {
      return String(error.code);
    }
  }
  return error instanceof Error ? error.name : "unknown";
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
  console.error(`Privy login init answered HTTP ${String(init.status)}.`);
  process.exit(init.status === 429 ? 3 : 1);
}
const login = await call("/api/v1/passwordless/authenticate", {
  body: { email: EMAIL, code: OTP, mode: "login-or-sign-up" },
});
if (login.status !== 200 || !login.json) {
  console.error(`Privy login answered HTTP ${String(login.status)}.`);
  process.exit(login.status === 429 ? 3 : 1);
}
const accessToken = login.json.token; // aud = the app: what getAccessToken() returns and app servers verify
const privyToken = login.json.privy_access_token; // aud = auth.privy.io: what Privy's own routes take
const identityToken = login.json.identity_token;
const userId = login.json.user.id;
result(
  "login",
  typeof accessToken === "string" && typeof identityToken === "string",
  `user ${userId}, new user ${String(login.json.is_new_user)}`,
);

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
  console.error(
    `Privy wallet authenticate answered HTTP ${String(walletAuth.status)}.`,
  );
  process.exit(1);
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
    result(
      "a. signTopology over a live raw_sign",
      rawSignCalls === before + 1 &&
        ed25519Verifies(Buffer.from(multiHashHex, "hex"), signature),
      `party ${partyId}, confirm asked ${confirmed.at(-1)}, signature bytes ${String(Buffer.from(signature, "base64").length)}, verified locally true`,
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
    result(
      "a. signMessage over a live raw_sign",
      rawSignCalls === before + 1 &&
        ed25519Verifies(Buffer.from(text, "utf8"), signature),
      `confirm asked ${confirmed.at(-1)}, verified locally true`,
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
  result(
    "a. tampered multi-hash refused before Privy",
    refused.refused && rawSignCalls === before && confirmed.length === confirms,
    `${refused.code}, Privy calls 0, confirm not asked`,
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
  result(
    "a. another key's party refused before Privy",
    refused.refused && rawSignCalls === before,
    `${refused.code}, Privy calls 0`,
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
  result(
    "a. another participant refused before Privy",
    refused.refused && rawSignCalls === before,
    `${refused.code}, Privy calls 0`,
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
  result(
    "a. declined confirm refused before Privy",
    refused.refused &&
      refused.code === "USER_REJECTED" &&
      rawSignCalls === before,
    `${refused.code}, Privy calls 0`,
  );
}

// ---- b) The browser user wallet ----
{
  const wallets = browser.privyCantonEmbeddedWallets(privyUser);
  const picked = browser.pickPrivyCantonWallet(wallets);
  result(
    "b. linked-account helpers over the live user",
    browser.hasLinkedPrivyCantonEmbeddedWallet(privyUser) &&
      wallets.length === linkedCanton.length &&
      picked?.address === linkedCanton[0].address,
    `canton wallets ${String(wallets.length)}, picked ${picked?.id ?? "none"}`,
  );
  const userWallet = browser.createCantonPrivyUserWallet({
    privyWallet: wallets.find((wallet) => wallet.id === walletId),
    signRawHash,
    appConfirm: async () => true,
  });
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
    result(
      "b. provider refuses a short message before Privy",
      refused.refused && refused.code === "-32602" && rawSignCalls === before,
      `${refused.code}, Privy calls 0`,
    );
  }
  const text = `canton-privy-sdk CIP-0103 provider live check of the user wallet path at ${new Date().toISOString()}`;
  const before = rawSignCalls;
  try {
    const answer = await provider.request({
      method: "signMessage",
      params: { message: text },
    });
    result(
      "b. provider signMessage over a live raw_sign",
      rawSignCalls === before + 1 &&
        transportCalls === 0 &&
        ed25519Verifies(Buffer.from(text, "utf8"), answer.signature),
      "verified locally true, ledger calls 0",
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
let client = new PrivyClient({ appId: APP_ID, appSecret: DUMMY_SECRET });
let verificationSource = "Privy's JWKS (api.privy.io/v1/apps/<app>/jwks.json)";
try {
  await client.utils().auth().verifyAccessToken(accessToken);
} catch (error) {
  // The JWKS fetch may need the secret: fall back to the app's published verification key (public app config).
  info(
    "c. JWKS with a dummy secret",
    `refused (${error instanceof Error ? error.name : "unknown"}); using the app's published verification key`,
  );
  const app = await call(`/api/v1/apps/${APP_ID}`, { method: "GET" });
  const pem = String(app.json?.verification_key ?? "")
    .replace("-----BEGIN PUBLIC KEY-----", "-----BEGIN PUBLIC KEY-----\n")
    .replace("-----END PUBLIC KEY-----", "\n-----END PUBLIC KEY-----");
  client = new PrivyClient({
    appId: APP_ID,
    appSecret: DUMMY_SECRET,
    jwtVerificationKey: pem,
  });
  verificationSource =
    "the app's published verification key (jwtVerificationKey)";
}
info("c. verification key source", verificationSource);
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
      info(`c. verifyUserJwt ${label}`, "not available from this login");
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
      request(privyToken, identityToken),
    ],
    [
      "an expired access token signed by another key",
      request(expiredForeignJwt(accessToken), identityToken),
    ],
  ];
  for (const [label, req] of cases) {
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
  result(
    "d. the SDK's request payload is the canonical request",
    payload.toString("utf8") === canonical(request.input),
    `payload bytes ${String(payload.length)}`,
  );
  try {
    const approval = await browser.signCantonPrivyOrganizationApproval({
      request,
      verified,
      generateAuthorizationSignature,
      userId,
    });
    const der = Buffer.from(approval.signature, "base64");
    result(
      "d. approval signed with the session key is a P-256 signature over the payload",
      approval.userId === userId &&
        approval.timestamp === now &&
        crypto.verify("sha256", payload, sessionPublicKey, der) &&
        der[0] === 0x30,
      `DER signature bytes ${String(der.length)}, verified with the session key's public key true`,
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
      generateAuthorizationSignature,
      userId,
    }),
  );
  result(
    "d. a request for another hash is refused before signing",
    refused.refused &&
      refused.code === "SIGNER_PARTY_MISMATCH" &&
      generated === before,
    `${refused.code}, signatures made 0`,
  );
  info(
    "d. not checked",
    "verifyCantonPrivyOrganizationTicket needs a server ticket; Privy counting the approval needs a key-quorum wallet and the app secret",
  );
}

console.log(
  `\n${String(results.length - failures)}/${String(results.length)} passed.`,
);
process.exit(failures === 0 ? 0 : 1);
