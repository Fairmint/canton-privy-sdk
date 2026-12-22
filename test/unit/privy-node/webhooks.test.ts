/** `verifyPrivyWebhook` with a real `PrivyClient` (its svix verification) and payloads in Privy's documented shape. */
import { PrivyClient } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import { CantonPrivyError } from "../../../src/index.js";
import { verifyPrivyWebhook } from "../../../src/privy-node.js";
import { API_URL, APP_ID, APP_SECRET } from "../../support/privy-api.js";
import { WEBHOOK_SECRET, signWebhook } from "../../support/privy-tokens.js";

function client(webhookSigningSecret: string | null = WEBHOOK_SECRET) {
  return new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: () => Promise.reject(new Error("no HTTP in webhook tests")),
    maxRetries: 0,
    logLevel: "off",
    ...(webhookSigningSecret !== null ? { webhookSigningSecret } : {}),
  });
}

const executed = {
  type: "intent.executed",
  event_id: "evt_1",
  intent_id: "intent-7",
  intent_type: "RAW_SIGN",
  status: "executed",
  created_at: 1_700_000_000_000,
  expires_at: 1_700_086_400_000,
  action_result: {
    status_code: 200,
    executed_at: 1_700_000_000_600,
    response_body: { method: "raw_sign", data: { signature: "0xsecret" } },
  },
};

/** Every string in an error: message, stack, own properties, and the cause chain. */
function errorText(error: unknown): string {
  const parts: string[] = [];
  let current: unknown = error;
  while (current instanceof Error) {
    parts.push(
      current.message,
      current.stack ?? "",
      JSON.stringify(current, Object.getOwnPropertyNames(current)),
    );
    current = current.cause;
  }
  return parts.join("\n");
}

function caught(run: () => unknown): CantonPrivyError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(CantonPrivyError);
    return error as CantonPrivyError;
  }
  throw new Error("expected a throw");
}

describe("verifyPrivyWebhook", () => {
  it("verifies and narrows an intent event, with its action status", () => {
    const payload = JSON.stringify(executed);
    expect(
      verifyPrivyWebhook({
        client: client(),
        payload,
        headers: new Headers(signWebhook(payload)),
      }),
    ).toEqual({
      type: "intent.executed",
      eventId: "evt_1",
      intentId: "intent-7",
      intentType: "RAW_SIGN",
      status: "executed",
      actionStatusCode: 200,
    });
  });

  it("reads a failed raw sign's 400 (Privy's policy refusal)", () => {
    const payload = JSON.stringify({
      ...executed,
      type: "intent.failed",
      status: "failed",
      action_result: { status_code: 400, executed_at: 1 },
    });
    expect(
      verifyPrivyWebhook({
        client: client(),
        payload,
        headers: signWebhook(payload),
      }),
    ).toMatchObject({ type: "intent.failed", actionStatusCode: 400 });
  });

  it("narrows wallet events, with canonical user IDs", () => {
    const events = [
      [
        {
          type: "wallet.archived",
          event_id: "evt_2",
          archived_at: 1,
          chain_type: "canton",
          wallet_address: "1220abcd",
          wallet_id: "wallet-1",
        },
        {
          type: "wallet.archived",
          eventId: "evt_2",
          walletId: "wallet-1",
          address: "1220abcd",
          chainType: "canton",
        },
      ],
      [
        {
          type: "wallet.private_key_export",
          event_id: "evt_3",
          user_id: "did:privy:alice",
          wallet_address: "1220abcd",
          wallet_id: "wallet-1",
        },
        {
          type: "wallet.private_key_export",
          eventId: "evt_3",
          walletId: "wallet-1",
          address: "1220abcd",
          userId: "alice",
        },
      ],
      [
        {
          type: "user.wallet_created",
          event_id: "evt_4",
          user: { id: "did:privy:bob", linked_accounts: [] },
          wallet: { id: "wallet-2", address: "1220ef", chain_type: "canton" },
        },
        {
          type: "user.wallet_created",
          eventId: "evt_4",
          walletId: "wallet-2",
          address: "1220ef",
          chainType: "canton",
          userId: "bob",
        },
      ],
      [
        // Privy types this wallet as `LinkedAccountBaseWallet`: no `id`, or an embedded wallet's `id: null`.
        {
          type: "user.wallet_created",
          event_id: "evt_5",
          user: { id: "did:privy:carol", linked_accounts: [] },
          wallet: { address: "1220aa", chain_type: "canton", type: "wallet" },
        },
        {
          type: "user.wallet_created",
          eventId: "evt_5",
          address: "1220aa",
          chainType: "canton",
          userId: "carol",
        },
      ],
      [
        {
          type: "user.wallet_created",
          event_id: "evt_6",
          user: { id: "did:privy:dan", linked_accounts: [] },
          wallet: {
            id: null,
            address: "1220bb",
            chain_type: "canton",
            type: "wallet",
          },
        },
        {
          type: "user.wallet_created",
          eventId: "evt_6",
          address: "1220bb",
          chainType: "canton",
          userId: "dan",
        },
      ],
      [
        {
          type: "wallet.recovered",
          event_id: "evt_7",
          user_id: "did:privy:alice",
          wallet_address: "1220abcd",
          wallet_id: "wallet-1",
        },
        {
          type: "wallet.recovered",
          eventId: "evt_7",
          walletId: "wallet-1",
          address: "1220abcd",
          userId: "alice",
        },
      ],
      [
        {
          type: "mfa.disabled",
          event_id: "evt_8",
          method: "totp",
          user_id: "did:privy:alice",
        },
        { type: "mfa.disabled", eventId: "evt_8", userId: "alice" },
      ],
      [
        {
          type: "user.deleted",
          event_id: "evt_9",
          user: { id: "did:privy:alice", linked_accounts: [] },
        },
        { type: "user.deleted", eventId: "evt_9", userId: "alice" },
      ],
      [
        {
          type: "user.unlinked_account",
          event_id: "evt_10",
          account: { type: "email", address: "a@example.com" },
          user: { id: "did:privy:alice", linked_accounts: [] },
        },
        { type: "user.unlinked_account", eventId: "evt_10", userId: "alice" },
      ],
      [
        {
          type: "user.transferred_account",
          event_id: "evt_11",
          deletedUser: true,
          account: { type: "email", address: "a@example.com" },
          fromUser: { id: "did:privy:alice" },
          toUser: { id: "did:privy:bob", linked_accounts: [] },
        },
        {
          type: "user.transferred_account",
          eventId: "evt_11",
          fromUserId: "alice",
          toUserId: "bob",
        },
      ],
    ] as const;
    for (const [event, expected] of events) {
      const payload = JSON.stringify(event);
      expect(
        verifyPrivyWebhook({
          client: client(),
          payload,
          headers: signWebhook(payload),
        }),
      ).toEqual(expected);
    }
  });

  it.each([
    { type: "user.deleted", event_id: "evt_1", user: {} },
    { type: "mfa.disabled", event_id: "evt_1" },
    { type: "user.unlinked_account", user: { id: "did:privy:alice" } },
    {
      type: "user.transferred_account",
      event_id: "evt_1",
      fromUser: { id: "did:privy:alice" },
    },
  ])("refuses a $type that does not name its user or its event", (event) => {
    const payload = JSON.stringify(event);
    expect(() =>
      verifyPrivyWebhook({
        client: client(),
        payload,
        headers: signWebhook(payload),
      }),
    ).toThrow(expect.objectContaining({ code: "PRIVY_INVALID_RESPONSE" }));
  });

  it("reports any other event as other", () => {
    const payload = JSON.stringify({
      type: "user.created",
      event_id: "evt_5",
      user: { id: "did:privy:carol" },
    });
    expect(
      verifyPrivyWebhook({
        client: client(),
        payload,
        headers: signWebhook(payload),
      }),
    ).toEqual({ type: "other", eventId: "evt_5", privyType: "user.created" });
  });

  it("reads the svix headers case-insensitively from a record", () => {
    const payload = JSON.stringify(executed);
    const signed = signWebhook(payload);
    expect(
      verifyPrivyWebhook({
        client: client(),
        payload,
        headers: {
          "SVIX-ID": signed["svix-id"],
          "Svix-Timestamp": signed["svix-timestamp"],
          "svix-signature": signed["svix-signature"],
          "content-type": "application/json",
        },
      }),
    ).toMatchObject({ intentId: "intent-7" });
  });

  it("takes a per-call signing secret over the client's", () => {
    const payload = JSON.stringify(executed);
    const other = `whsec_${Buffer.from("another-secret-of-24-bytes!").toString("base64")}`;
    expect(
      verifyPrivyWebhook({
        client: client(null),
        signingSecret: other,
        payload,
        headers: signWebhook(payload, { secret: other }),
      }),
    ).toMatchObject({ intentId: "intent-7" });
  });

  it("refuses missing, empty or conflicting svix headers before calling Privy", () => {
    const payload = JSON.stringify(executed);
    const signed = signWebhook(payload);
    const verify = vi.fn();
    const fake = { webhooks: () => ({ verify }) };
    for (const headers of [
      {
        "svix-id": signed["svix-id"],
        "svix-timestamp": signed["svix-timestamp"],
      },
      { ...signed, "svix-signature": "" },
      { ...signed, "SVIX-ID": "msg_other" },
      new Headers([
        ["svix-id", signed["svix-id"]],
        ["svix-id", "msg_other"],
        ["svix-timestamp", signed["svix-timestamp"]],
        ["svix-signature", signed["svix-signature"]],
      ]),
      {},
    ]) {
      const error = caught(() =>
        verifyPrivyWebhook({ client: fake, payload, headers }),
      );
      expect(error.code).toBe("WEBHOOK_INVALID");
    }
    expect(verify).not.toHaveBeenCalled();
  });

  it("refuses a bad signature, a stale timestamp, a tampered body and no secret, without echoing anything", () => {
    const payload = JSON.stringify(executed);
    const signed = signWebhook(payload);
    const wrongSecret = `whsec_${Buffer.from("not-the-apps-secret-value").toString("base64")}`;
    const cases = [
      { payload, headers: signWebhook(payload, { secret: wrongSecret }) },
      {
        payload,
        headers: signWebhook(payload, {
          timestamp: Math.floor(Date.now() / 1000) - 3600,
        }),
      },
      { payload: payload.replace("intent-7", "intent-8"), headers: signed },
    ];
    for (const { payload: body, headers } of cases) {
      const error = caught(() =>
        verifyPrivyWebhook({ client: client(), payload: body, headers }),
      );
      expect(error.code).toBe("WEBHOOK_INVALID");
      expect(error.cause).toBeUndefined();
      const text = errorText(error);
      for (const secret of [
        body,
        "0xsecret",
        WEBHOOK_SECRET,
        wrongSecret,
        headers["svix-signature"],
        headers["svix-id"],
      ]) {
        expect(text).not.toContain(secret);
      }
    }
    expect(
      caught(() =>
        verifyPrivyWebhook({
          client: client(null),
          payload,
          headers: signed,
        }),
      ).code,
    ).toBe("WEBHOOK_INVALID");
  });

  it("refuses a parsed payload and an empty one", () => {
    for (const payload of [executed, ""]) {
      expect(
        caught(() =>
          verifyPrivyWebhook({
            client: client(),
            payload: payload as string,
            headers: signWebhook("{}"),
          }),
        ).code,
      ).toBe("WEBHOOK_INVALID");
    }
  });

  it("refuses a verified intent or wallet event it cannot read", () => {
    for (const event of [
      { ...executed, intent_id: undefined },
      { ...executed, action_result: { status_code: "200" } },
      { type: "wallet.archived", event_id: "evt_9", wallet_id: "wallet-1" },
      {
        type: "wallet.archived",
        event_id: "evt_9",
        wallet_address: "1220abcd",
      },
      {
        type: "user.wallet_created",
        event_id: "evt_9",
        user: { id: "did:privy:bob" },
        wallet: { id: 7, address: "1220ef", chain_type: "canton" },
      },
      {
        type: "user.wallet_created",
        event_id: "evt_9",
        user: { id: "did:privy:bob" },
        wallet: { id: "wallet-2", chain_type: "canton" },
      },
    ]) {
      const payload = JSON.stringify(event);
      expect(
        caught(() =>
          verifyPrivyWebhook({
            client: client(),
            payload,
            headers: signWebhook(payload),
          }),
        ).code,
      ).toBe("PRIVY_INVALID_RESPONSE");
    }
  });

  it("refuses a client without webhooks()", () => {
    expect(
      caught(() =>
        verifyPrivyWebhook({
          client: {} as never,
          payload: "{}",
          headers: signWebhook("{}"),
        }),
      ).code,
    ).toBe("INVALID_SIGNING_REQUEST");
  });
});
