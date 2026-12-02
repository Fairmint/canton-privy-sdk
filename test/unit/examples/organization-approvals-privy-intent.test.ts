/**
 * The organization-approvals example's member page must sign only the approval request of the intent it read from
 * Privy and verified the ticket against: a server cannot pair a harmless ticket with a request for another intent.
 */
import { formatRequestForAuthorizationSignature } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import {
  authorizationPayloadBase64,
  canonicalJson,
  checkApprovalRequest,
  readPrivyIntent,
  type Json,
  type PrivyIntentAsRead,
} from "../../../examples/organization-approvals/browser/privy-intent.js";

const APP_ID = "app-test";
const HASH = "ab".repeat(32);
const OTHER_HASH = "cd".repeat(32);
const URL_RAW_SIGN = "https://api.privy.io/v1/wallets/wallet-1/raw_sign";
const NOW = 1_700_000_000_000;
const now = () => NOW;

/** Privy's own bytes for an authorization input (`@privy-io/node`), base64: the reference the page must match. */
function privyPayloadBase64(input: Record<string, unknown>): string {
  return Buffer.from(
    formatRequestForAuthorizationSignature(
      structuredClone(input) as unknown as Parameters<
        typeof formatRequestForAuthorizationSignature
      >[0],
    ),
  ).toString("base64");
}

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

/** The request a correct server relays: Privy's input for the intent, its bytes, and Privy's 5-minute deadline. */
function approvalRequest(
  overrides: {
    intentId?: string;
    input?: Record<string, unknown>;
    payloadBase64?: string;
    signBeforeMs?: number;
  } = {},
) {
  const intentId = overrides.intentId ?? "intent-1";
  const input = {
    version: 1,
    method: "POST",
    url: URL_RAW_SIGN,
    body: { params: { hash: `0x${HASH}` } },
    timestamp: NOW,
    intent_id: intentId,
    headers: { "privy-app-id": APP_ID },
    ...overrides.input,
  };
  return {
    intentId,
    input,
    payloadBase64: overrides.payloadBase64 ?? privyPayloadBase64(input),
    signBeforeMs: overrides.signBeforeMs ?? input.timestamp + 5 * 60 * 1000,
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
  it("without fetchImpl, calls the global fetch as globalThis.fetch, looked up at call time", async () => {
    const receivers: unknown[] = [];
    const answer = fetchAnswering(privyIntent());
    vi.stubGlobal("fetch", function (this: unknown) {
      receivers.push(this);
      if (this !== globalThis) throw new TypeError("Illegal invocation");
      return answer();
    });
    try {
      const read = await readPrivyIntent({
        appId: APP_ID,
        intentId: "intent-1",
        accessToken: "member-token",
      });
      expect(read.intent.intentId).toBe("intent-1");
      expect(receivers).toEqual([globalThis]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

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
      checkApprovalRequest({ request, privy, verified, appId: APP_ID, now }),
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
        now,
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
          now,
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
        now,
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
          now,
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
        now,
      }),
    ).toThrow(/not a Privy authorization request/u);
  });

  it("refuses a payload that is not the canonical bytes of its input", async () => {
    const privy = await readOne();
    const other = approvalRequest({
      input: { body: { params: { hash: `0x${OTHER_HASH}` } } },
    });
    for (const payloadBase64 of [
      other.payloadBase64, // the bytes of another intent's request
      Buffer.from(JSON.stringify(approvalRequest().input)).toString("base64"), // not canonical
      "AA==",
      "not base64!",
    ]) {
      expect(() =>
        checkApprovalRequest({
          request: approvalRequest({ payloadBase64 }),
          privy,
          verified,
          appId: APP_ID,
          now,
        }),
      ).toThrow(/payload is not the canonical bytes/u);
    }
  });

  it("refuses an input with a field Privy's input does not have", async () => {
    const privy = await readOne();
    expect(() =>
      checkApprovalRequest({
        request: approvalRequest({ input: { extra: "signed too" } }),
        privy,
        verified,
        appId: APP_ID,
        now,
      }),
    ).toThrow(/not exactly the intent's authorization input/u);
  });

  it("signs the intent's own expiry header, and refuses a request without it or with another", async () => {
    const privy = await readPrivyIntent({
      appId: APP_ID,
      intentId: "intent-1",
      accessToken: "member-token",
      fetchImpl: fetchAnswering(
        privyIntent({ custom_expiry: true, expires_at: NOW + 3_600_000 }),
      ) as unknown as typeof fetch,
    });
    expect(privy.requestExpiry).toBe(String(NOW + 3_600_000));
    const headers = {
      "privy-app-id": APP_ID,
      "privy-request-expiry": String(NOW + 3_600_000),
    };
    const request = approvalRequest({ input: { headers } });
    expect(
      checkApprovalRequest({ request, privy, verified, appId: APP_ID, now }),
    ).toBe(request);
    for (const input of [
      { headers: { "privy-app-id": APP_ID } },
      { headers: { ...headers, "privy-request-expiry": String(NOW + 1) } },
    ]) {
      expect(() =>
        checkApprovalRequest({
          request: approvalRequest({ input }),
          privy,
          verified,
          appId: APP_ID,
          now,
        }),
      ).toThrow(/not exactly the intent's authorization input/u);
    }
  });

  it("refuses an expired deadline, a stale or future timestamp, and a deadline Privy would not accept", async () => {
    const privy = await readOne();
    const window = 5 * 60 * 1000;
    for (const request of [
      approvalRequest({ signBeforeMs: NOW }), // expired
      approvalRequest({ signBeforeMs: NOW - 1 }),
      approvalRequest({ input: { timestamp: NOW - window - 1 } }), // stale
      approvalRequest({
        input: { timestamp: NOW + window + 1 },
        signBeforeMs: NOW + 2 * window,
      }), // from the future
      approvalRequest({ signBeforeMs: NOW + window + 1 }), // past Privy's window
      approvalRequest({ input: { timestamp: NOW + 0.5 } }), // not an integer
    ]) {
      expect(() =>
        checkApprovalRequest({
          request,
          privy,
          verified,
          appId: APP_ID,
          now,
        }),
      ).toThrow(/expired, or its timestamp is not current/u);
    }
  });
});

describe("canonicalJson", () => {
  it("writes the bytes Privy's formatRequestForAuthorizationSignature writes", () => {
    const input = {
      version: 1,
      method: "POST",
      url: URL_RAW_SIGN,
      body: {
        params: { hash: `0x${HASH}`, encoding: "hex" },
        z: [1, -0.5, 1e21, true, null, 'é\u2028"\\'],
        B: { "€": 1, a: {}, "\ud83d\ude00": [], A: "" },
      },
      timestamp: NOW,
      intent_id: "intent-1",
      headers: { "privy-app-id": APP_ID, "privy-request-expiry": "1" },
    } as const;
    expect(authorizationPayloadBase64(input as unknown as Json)).toBe(
      privyPayloadBase64(input),
    );
    expect(canonicalJson({ b: 1, a: [{ d: 2, c: 3 }] })).toBe(
      '{"a":[{"c":3,"d":2}],"b":1}',
    );
  });
});
