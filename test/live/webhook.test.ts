/**
 * Live check of `verifyPrivyWebhook` over self-signed svix deliveries with a secret made for the run. Privy's own
 * delivery format and the app's configured secret are checked in privy.test.ts (PRIVY_WEBHOOK_SECRET). Verification is
 * local (`webhooks().verify`): no Privy API call is made, but the `@privy-io/node` client is the installed one.
 */
import { randomBytes } from "node:crypto";

import { describe, expect, it } from "vitest";

import { verifyPrivyWebhook } from "../../src/privy-node.js";
import { signWebhook } from "../support/privy-tokens.js";
import { failureOf, live, liveClient, RUN } from "./support.js";

describe.skipIf(!live)("live Privy: webhook verification", () => {
  it("verifies and narrows valid deliveries, and refuses a tampered, stale, wrongly keyed or unsigned one", async () => {
    const privy = liveClient();
    const secret = `whsec_${randomBytes(24).toString("base64")}`;
    const other = `whsec_${randomBytes(24).toString("base64")}`;
    const intentPayload = JSON.stringify({
      type: "intent.authorized",
      event_id: `${RUN}-intent`,
      intent_id: `${RUN}-intent-id`,
      intent_type: "RAW_SIGN",
      status: "pending",
    });
    const walletPayload = JSON.stringify({
      type: "wallet.private_key_export",
      event_id: `${RUN}-wallet`,
      wallet_id: `${RUN}-wallet-id`,
      wallet_address: "1220".padEnd(68, "0"),
      chain_type: "canton",
    });
    const verify = (
      payload: string,
      headers: Record<string, string>,
      signingSecret = secret,
    ) => verifyPrivyWebhook({ client: privy, signingSecret, payload, headers });

    expect(
      verify(intentPayload, signWebhook(intentPayload, { secret })),
    ).toMatchObject({
      type: "intent.authorized",
      intentId: `${RUN}-intent-id`,
    });
    expect(
      verify(walletPayload, signWebhook(walletPayload, { secret })),
    ).toMatchObject({
      type: "wallet.private_key_export",
      walletId: `${RUN}-wallet-id`,
    });

    const signed = signWebhook(intentPayload, { secret });
    const { "svix-signature": _dropped, ...unsigned } = signed;
    const nowSeconds = Math.floor(Date.now() / 1000);
    const refusals = await Promise.all(
      [
        () => verify(intentPayload.replace("pending", "executed"), signed),
        () =>
          verify(
            intentPayload,
            signWebhook(intentPayload, {
              secret,
              timestamp: nowSeconds - 60 * 60,
            }),
          ),
        () =>
          verify(intentPayload, signWebhook(intentPayload, { secret: other })),
        () => verify(intentPayload, unsigned),
      ].map((step) => failureOf(async () => step())),
    );
    expect(refusals.map((refusal) => refusal?.code)).toEqual([
      "WEBHOOK_INVALID",
      "WEBHOOK_INVALID",
      "WEBHOOK_INVALID",
      "WEBHOOK_INVALID",
    ]);
  });
});
