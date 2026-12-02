/**
 * Live checks against Privy's DEV app: skipped unless PRIVY_APP_ID, PRIVY_APP_SECRET and PRIVY_AUTHORIZATION_KEY (the
 * app's P-256 authorization key, base64 PKCS#8) are set, so the default run never reaches the network. CI runs them in
 * the `live-privy` job (push to main; skipped with a warning while the secrets are unset). They create a policy, key quorums and `canton` wallets on that
 * app (Privy cannot delete them): never point them at production.
 *
 * Optional: PRIVY_API_URL, PRIVY_WEBHOOK_SECRET. The webhook check signs its own delivery with that secret: it proves the
 * configured secret and the verifier work with the installed @privy-io/node, not Privy's real delivery format (a real
 * delivery cannot be replayed later: the signature's timestamp is only accepted for a few minutes).
 *
 * Nothing here prints a secret, a key, a token or a Privy error body.
 */
import { randomBytes, webcrypto } from "node:crypto";

import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { describe, expect, it } from "vitest";

import {
  createPrivyCantonPolicy,
  createPrivyCantonSigner,
  createPrivyKeyQuorum,
  privyNodeAuthorizationKey,
  privyServerWallets,
  verifyPrivyWebhook,
} from "../../src/privy-node.js";
import type { PrivyAuthorizationKeyRef } from "../../src/server.js";
import { signWebhook } from "../support/privy-tokens.js";

const APP_ID = process.env["PRIVY_APP_ID"] ?? "";
const APP_SECRET = process.env["PRIVY_APP_SECRET"] ?? "";
const AUTHORIZATION_KEY = process.env["PRIVY_AUTHORIZATION_KEY"] ?? "";
const WEBHOOK_SECRET = process.env["PRIVY_WEBHOOK_SECRET"] ?? "";
const live = APP_ID !== "" && APP_SECRET !== "" && AUTHORIZATION_KEY !== "";

const TIMEOUT_MS = 120_000;
/** One run's name: every resource it creates carries it. */
const RUN = `sdk-live-${Date.now().toString(36)}`;

function client(): PrivyClient {
  return new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    ...(process.env["PRIVY_API_URL"]
      ? { apiUrl: process.env["PRIVY_API_URL"] }
      : {}),
    // Privy's debug logs print the authorization-signature header.
    logLevel: "off",
  });
}

const denyAll = async () => ({ allow: false as const, reason: "live check" });

/** The app's `canton` policy for these checks (idempotent by name and owner). */
async function livePolicy(
  privy: PrivyClient,
  appKey: PrivyAuthorizationKeyRef,
): Promise<string> {
  const { policyId } = await createPrivyCantonPolicy({
    client: privy,
    name: "canton-privy-sdk live checks",
    owner: { publicKeyDer: appKey.publicKeyDer },
  });
  return policyId;
}

/** Ed25519 verification with Node's own WebCrypto, independent of the SDK's check. */
async function verifies(
  publicKeyDer: string,
  signatureBase64: string,
  message: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  const key = await webcrypto.subtle.importKey(
    "spki",
    Buffer.from(publicKeyDer, "base64"),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  return webcrypto.subtle.verify(
    { name: "Ed25519" },
    key,
    Buffer.from(signatureBase64, "base64"),
    message,
  );
}

describe.skipIf(!live)("live Privy", () => {
  it(
    "creates a managed canton wallet, raw-signs with it, and the signature verifies against its key",
    async () => {
      const privy = client();
      const appKey = await privyNodeAuthorizationKey({
        keyRef: "app",
        privateKey: AUTHORIZATION_KEY,
      });
      const policyId = await livePolicy(privy, appKey);
      const signer = await createPrivyCantonSigner({
        client: privy,
        authorizationKey: AUTHORIZATION_KEY,
        wallet: { resourceKey: "canton-privy-sdk/live/managed", create: true },
        policy: {
          id: "live-managed-v1",
          privyPolicyIds: [policyId],
          authorize: denyAll,
          allowMessage: (message) => message.startsWith(RUN),
        },
      });
      expect(signer.kind).toBe("key");
      if (signer.kind !== "key") return;

      const message = `${RUN} raw sign`;
      const signature = await signer.signMessage(message);
      expect(
        await verifies(
          signer.publicKey.der,
          signature,
          new TextEncoder().encode(message),
        ),
      ).toBe(true);
      // The policy hook is asked before Privy: a message it does not allow never reaches the wallet.
      await expect(signer.signMessage("not this run")).rejects.toMatchObject({
        code: "MANAGED_POLICY_DENIED",
      });
    },
    TIMEOUT_MS,
  );

  it(
    "opens a quorum intent, authorizes it with one of two keys, and rejects it (Privy answers rejected)",
    async () => {
      const privy = client();
      const appKey = await privyNodeAuthorizationKey({
        keyRef: "app",
        privateKey: AUTHORIZATION_KEY,
      });
      const policyId = await livePolicy(privy, appKey);
      // A second member key that never signs: the intent stays pending at one of two approvals.
      const other = await generateP256KeyPair();
      const quorum = await createPrivyKeyQuorum({
        client: privy,
        userIds: [],
        includeAppKey: { publicKeyDer: appKey.publicKeyDer },
        publicKeysDer: [other.publicKey],
        threshold: 2,
        displayName: RUN,
      });
      const adapter = privyServerWallets(privy, {
        authorizationKey: AUTHORIZATION_KEY,
      });
      const {
        createKeyQuorumWallet,
        createRawSignIntent,
        authorizeIntent,
        rejectIntent,
        getIntent,
        appAuthorizationKey,
      } = adapter;
      if (
        !createKeyQuorumWallet ||
        !createRawSignIntent ||
        !authorizeIntent ||
        !rejectIntent ||
        !getIntent ||
        !appAuthorizationKey
      ) {
        throw new Error("privyServerWallets lacks the intent methods");
      }
      const wallet = await createKeyQuorumWallet({
        externalId: RUN,
        displayName: RUN,
        ownerKeyQuorumId: quorum.keyQuorumId,
        additionalSignerIds: [],
        policyIds: [policyId],
        idempotencyKey: RUN,
      });
      const opened = await createRawSignIntent({
        walletId: wallet.walletId,
        payloadHex: randomBytes(32).toString("hex"),
        expiresAtMs: Date.now() + 60 * 60_000,
        idempotencyKey: `${RUN}-intent`,
      });
      expect(opened.status).toBe("pending");

      const { keyRef } = await appAuthorizationKey({});
      const authorized = await authorizeIntent({
        intentId: opened.intentId,
        authorizationKeyRef: keyRef,
      });
      expect(authorized.status).toBe("pending");
      expect(authorized.intentType).toBe("RAW_SIGN");
      if (authorized.intentType === "RAW_SIGN") {
        expect(
          authorized.approvals.flatMap(
            (approval) => approval.signedAuthorizationPublicKeysDer,
          ),
        ).toContain(appKey.publicKeyDer);
      }

      // Live fact 8: the reject goes through the adapter, which sends a JSON body.
      const rejected = await rejectIntent({ intentId: opened.intentId });
      expect(rejected.status).toBe("rejected");
      expect((await getIntent({ intentId: opened.intentId })).status).toBe(
        "rejected",
      );
    },
    TIMEOUT_MS,
  );

  it.skipIf(WEBHOOK_SECRET === "")(
    "checks the webhook secret (a self-signed delivery, not one from Privy) and refuses a tampered one without echoing it",
    () => {
      // Signed here, not by Privy: this checks the secret and the verifier, not Privy's delivery format or headers.
      const privy = client();
      const payload = JSON.stringify({
        type: "intent.rejected",
        event_id: `${RUN}-event`,
        intent_id: `${RUN}-intent`,
        intent_type: "RAW_SIGN",
        status: "rejected",
      });
      const headers = signWebhook(payload, { secret: WEBHOOK_SECRET });
      expect(
        verifyPrivyWebhook({
          client: privy,
          signingSecret: WEBHOOK_SECRET,
          payload,
          headers,
        }),
      ).toMatchObject({ type: "intent.rejected", intentId: `${RUN}-intent` });

      const tampered = payload.replace("rejected", "executed");
      let failure: unknown;
      try {
        verifyPrivyWebhook({
          client: privy,
          signingSecret: WEBHOOK_SECRET,
          payload: tampered,
          headers,
        });
      } catch (error) {
        failure = error;
      }
      expect(failure).toMatchObject({ code: "WEBHOOK_INVALID" });
      expect(String((failure as Error).message)).not.toContain(RUN);
    },
  );
});
