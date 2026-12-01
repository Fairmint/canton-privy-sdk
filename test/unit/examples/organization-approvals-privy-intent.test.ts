/**
 * The organization-approvals example's member page must sign only the approval request of the intent it read from
 * Privy and verified the ticket against: a server cannot pair a harmless ticket with a request for another intent.
 */
import { describe, expect, it, vi } from "vitest";

import {
  checkApprovalRequest,
  readPrivyIntent,
  type PrivyIntentAsRead,
} from "../../../examples/organization-approvals/browser/privy-intent.js";

const APP_ID = "app-test";
const HASH = "ab".repeat(32);
const OTHER_HASH = "cd".repeat(32);
const URL_RAW_SIGN = "https://api.privy.io/v1/wallets/wallet-1/raw_sign";

function privyIntent(overrides: Record<string, unknown> = {}) {
  return {
    intent_id: "intent-1",
    intent_type: "RAW_SIGN",
    resource_id: "wallet-1",
    status: "pending",
    request_details: {
      method: "POST",
      url: URL_RAW_SIGN,
      body: { params: { hash: `0x${HASH}` } },
    },
    ...overrides,
  };
}

function fetchAnswering(body: unknown, status = 200) {
  return vi.fn(
    async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      }),
  );
}

function approvalRequest(
  overrides: {
    intentId?: string;
    input?: Record<string, unknown>;
  } = {},
) {
  const intentId = overrides.intentId ?? "intent-1";
  return {
    intentId,
    input: {
      version: 1,
      method: "POST",
      url: URL_RAW_SIGN,
      body: { params: { hash: `0x${HASH}` } },
      timestamp: 1_700_000_000_000,
      intent_id: intentId,
      headers: { "privy-app-id": APP_ID },
      ...overrides.input,
    },
    payloadBase64: "AA==",
    signBeforeMs: 1_700_000_300_000,
  };
}

const verified = {
  kind: "transaction",
  intentId: "intent-1",
  hashHex: HASH,
} as const;

async function readOne(): Promise<PrivyIntentAsRead> {
  return readPrivyIntent({
    appId: APP_ID,
    intentId: "intent-1",
    accessToken: "member-token",
    fetchImpl: fetchAnswering(privyIntent()) as unknown as typeof fetch,
  });
}

describe("readPrivyIntent", () => {
  it("reads the intent from Privy with the member's own token", async () => {
    const fetchImpl = fetchAnswering(privyIntent());
    const read = await readPrivyIntent({
      appId: APP_ID,
      intentId: "intent-1",
      accessToken: "member-token",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(fetchImpl).toHaveBeenCalledWith(
      "https://api.privy.io/v1/intents/intent-1",
      {
        headers: {
          "privy-app-id": APP_ID,
          authorization: "Bearer member-token",
        },
      },
    );
    expect(read.intent).toEqual({
      intentId: "intent-1",
      walletId: "wallet-1",
      hashHex: HASH,
    });
  });

  it.each([
    ["another intent", { intent_id: "intent-2" }],
    ["another kind", { intent_type: "KEY_QUORUM" }],
    ["an intent no longer pending", { status: "executed" }],
    [
      "no hash",
      { request_details: { method: "POST", url: URL_RAW_SIGN, body: {} } },
    ],
  ])("refuses %s", async (_label, overrides) => {
    await expect(
      readPrivyIntent({
        appId: APP_ID,
        intentId: "intent-1",
        accessToken: "member-token",
        fetchImpl: fetchAnswering(
          privyIntent(overrides),
        ) as unknown as typeof fetch,
      }),
    ).rejects.toThrow();
  });

  it("refuses when Privy does not show the member the intent", async () => {
    await expect(
      readPrivyIntent({
        appId: APP_ID,
        intentId: "intent-1",
        accessToken: "member-token",
        fetchImpl: fetchAnswering({}, 404) as unknown as typeof fetch,
      }),
    ).rejects.toThrow(/404/u);
  });
});

describe("checkApprovalRequest", () => {
  it("accepts the request of the intent read from Privy over the verified hash", async () => {
    const privy = await readOne();
    const request = approvalRequest();
    expect(
      checkApprovalRequest({ request, privy, verified, appId: APP_ID }),
    ).toBe(request);
  });

  it("refuses a request for another intent than the verified one", async () => {
    const privy = await readOne();
    expect(() =>
      checkApprovalRequest({
        request: approvalRequest({
          intentId: "intent-evil",
          input: { body: { params: { hash: `0x${OTHER_HASH}` } } },
        }),
        privy,
        verified,
        appId: APP_ID,
      }),
    ).toThrow(/another intent/u);
  });

  it("refuses a request naming the intent but signing another body, URL or method", async () => {
    const privy = await readOne();
    for (const input of [
      { body: { params: { hash: `0x${OTHER_HASH}` } } },
      { url: "https://api.privy.io/v1/wallets/wallet-2/raw_sign" },
      { method: "PATCH" },
      { intent_id: "intent-evil" },
    ]) {
      expect(() =>
        checkApprovalRequest({
          request: approvalRequest({ input }),
          privy,
          verified,
          appId: APP_ID,
        }),
      ).toThrow(/refused/u);
    }
  });

  it("refuses a ticket verified against another intent than Privy's", async () => {
    const privy = await readOne();
    expect(() =>
      checkApprovalRequest({
        request: approvalRequest(),
        privy,
        verified: { ...verified, hashHex: OTHER_HASH },
        appId: APP_ID,
      }),
    ).toThrow(/verified ticket/u);
  });

  it("refuses a request for another Privy app or with other headers", async () => {
    const privy = await readOne();
    for (const headers of [
      { "privy-app-id": "app-other" },
      { "privy-app-id": APP_ID, "privy-authorization-signature": "x" },
    ]) {
      expect(() =>
        checkApprovalRequest({
          request: approvalRequest({ input: { headers } }),
          privy,
          verified,
          appId: APP_ID,
        }),
      ).toThrow(/another Privy app/u);
    }
  });

  it("refuses something that is not an authorization request", async () => {
    const privy = await readOne();
    expect(() =>
      checkApprovalRequest({
        request: { intentId: "intent-1" },
        privy,
        verified,
        appId: APP_ID,
      }),
    ).toThrow(/not a Privy authorization request/u);
  });
});
