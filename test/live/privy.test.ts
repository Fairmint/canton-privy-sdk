/**
 * Live checks against the SDK's Privy dev app (the app's own authorization key): skipped unless PRIVY_APP_SECRET
 * and PRIVY_AUTHORIZATION_KEY (see support.ts) are set (the app id comes from config.json), so the default run never reaches the network.
 * CI runs them in the `live-privy` job together with the other files in this folder (server-wallet, delegated, webhook).
 * They create a policy, key quorums and `canton` wallets on that app (Privy cannot delete them): never point them at
 * production.
 *
 * Optional: PRIVY_API_URL, PRIVY_WEBHOOK_SECRET. The webhook check signs its own delivery with that secret: it proves the
 * configured secret and the verifier work with the installed @privy-io/node, not Privy's real delivery format (a real
 * delivery cannot be replayed later: the signature's timestamp is only accepted for a few minutes).
 *
 * Nothing here prints a secret, a key, a token or a Privy error body.
 */
import { randomBytes, randomUUID, webcrypto } from "node:crypto";

import { generateP256KeyPair } from "@privy-io/node";
import { describe, expect, it } from "vitest";

import {
  createPrivyCantonSigner,
  createPrivyKeyQuorum,
  privyNodeAuthorizationKey,
  privyServerWallets,
  verifyPrivyWebhook,
} from "../../src/privy-node.js";
import { signWebhook } from "../support/privy-tokens.js";
import {
  AUTHORIZATION_KEY,
  live,
  liveClient,
  RUN,
  SHARED_POLICY_NAME,
  sharedPolicy,
  TIMEOUT_MS,
  WEBHOOK_SECRET,
} from "./support.js";

const client = liveClient;

/**
 * The signer's policy hook: asked for every request, a message included (`allowMessage` only opts a message in). It
 * allows message intents and denies every transaction.
 */
const messagesOnly = async (intent: { readonly kind: string }) =>
  intent.kind === "message"
    ? { allow: true as const, decisionId: randomUUID() }
    : { allow: false as const, reason: "live check: messages only" };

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
      const policyId = await sharedPolicy(privy, SHARED_POLICY_NAME);
      const signer = await createPrivyCantonSigner({
        client: privy,
        authorizationKey: AUTHORIZATION_KEY,
        wallet: { resourceKey: "canton-privy-sdk/live/managed", create: true },
        policy: {
          id: "live-managed-v1",
          privyPolicyIds: [policyId],
          authorize: messagesOnly,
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
      const policyId = await sharedPolicy(privy, SHARED_POLICY_NAME);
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
        // Temporary diagnostic (public keys only, throwaway): the shape of the keys Privy reports.
        const shape = (key: string) =>
          `len=${key.length} head=${key.slice(0, 30)} tail=${key.slice(-8)} ws=${/\s/u.test(key)} dash=${key.includes("-")}`;
        console.info("expected app key", shape(appKey.publicKeyDer));
        console.info("other member key", shape(other.publicKey));
        for (const approval of authorized.approvals) {
          console.info(
            "approval",
            JSON.stringify({
              threshold: approval.threshold,
              approved: approval.approved,
              members: (approval.memberAuthorizationPublicKeysDer ?? []).map(
                shape,
              ),
              signed: approval.signedAuthorizationPublicKeysDer.map(shape),
              signedUsers: approval.signedUserIds.length,
            }),
          );
        }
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
