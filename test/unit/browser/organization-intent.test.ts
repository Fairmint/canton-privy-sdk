/** The member's own read of a proposal's Privy intent: what is asked, what is accepted, and how each refusal reads. */
import { describe, expect, it, vi } from "vitest";

import { readCantonPrivyOrganizationIntent } from "../../../src/browser.js";

const HASH = "ab".repeat(32);
const details = {
  method: "POST",
  url: "https://api.privy.io/v1/wallets/wallet-1/raw_sign",
  body: { params: { hash: `0x${HASH.toUpperCase()}` } },
};
const pending = {
  intent_id: "intent-1",
  intent_type: "RAW_SIGN",
  resource_id: "wallet-1",
  status: "pending",
  expires_at: 1_700_000_000_000,
  request_details: details,
};

const answer = (body: unknown, status = 200, headers = {}) =>
  vi.fn<typeof fetch>(
    async () =>
      new Response(typeof body === "string" ? body : JSON.stringify(body), {
        status,
        headers,
      }),
  );
const input = {
  intentId: "intent-1",
  appId: "app-1",
  accessToken: "member-token",
};
const read = (fetchImpl: typeof fetch, signal?: AbortSignal) =>
  readCantonPrivyOrganizationIntent({
    ...input,
    fetch: fetchImpl,
    ...(signal ? { signal } : {}),
  });

describe("readCantonPrivyOrganizationIntent", () => {
  it("asks Privy with the member's token, and answers what the two checks take", async () => {
    const fetchImpl = answer(pending);
    await expect(read(fetchImpl)).resolves.toEqual({
      intent: { intentId: "intent-1", walletId: "wallet-1", hashHex: HASH },
      intentRequest: details,
    });
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.privy.io/v1/intents/intent-1",
      {
        headers: {
          "privy-app-id": "app-1",
          authorization: "Bearer member-token",
        },
      },
    );
  });

  it("gives the expiry header of a custom expiry, and reads a topology's multi-hash", async () => {
    const multiHash = `1220${HASH}`;
    const { intent, intentRequest } = await read(
      answer({
        ...pending,
        custom_expiry: true,
        request_details: { ...details, body: { params: { hash: multiHash } } },
      }),
    );
    expect(intent.hashHex).toBe(multiHash);
    expect(intentRequest.requestExpiry).toBe("1700000000000");
  });

  it("calls the global fetch as a global, looked up at call time", async () => {
    vi.stubGlobal("fetch", function (this: unknown) {
      if (this !== globalThis) throw new TypeError("Illegal invocation");
      return Promise.resolve(new Response(JSON.stringify(pending)));
    });
    try {
      await expect(
        readCantonPrivyOrganizationIntent(input),
      ).resolves.toMatchObject({ intent: { intentId: "intent-1" } });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it.each<[string, unknown]>([
    ["another intent", { ...pending, intent_id: "intent-2" }],
    ["a signers change", { ...pending, intent_type: "KEY_QUORUM" }],
    ["no wallet", { ...pending, resource_id: "" }],
    [
      "no hash",
      { ...pending, request_details: { ...details, body: { params: {} } } },
    ],
    [
      "a short hash",
      {
        ...pending,
        request_details: { ...details, body: { params: { hash: "ab" } } },
      },
    ],
    [
      "a custom expiry without a time",
      { ...pending, custom_expiry: true, expires_at: null },
    ],
    ["a body that is not JSON", "<html>"],
  ])("refuses %s", async (_name, body) => {
    await expect(read(answer(body))).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      outcome: "not-submitted",
    });
  });

  it("says that a decided intent has nothing to approve", async () => {
    await expect(
      read(answer({ ...pending, status: "executed" })),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      safeContext: { status: "executed" },
    });
  });

  it.each([
    [401, "PRIVY_IDENTITY_REQUIRED", false],
    [404, "SIGNER_PARTY_MISMATCH", false],
    [429, "PRIVY_RATE_LIMITED", true],
    [503, "PRIVY_UNAVAILABLE", true],
    [400, "PRIVY_INVALID_RESPONSE", false],
  ])("answers Privy's %i as %s", async (status, code, retryable) => {
    const error = await read(answer({}, status, { "retry-after": "2" })).catch(
      (cause: unknown) => cause,
    );
    expect(error).toMatchObject({ code, retryable, outcome: "not-submitted" });
    expect((error as { retryAfterMs?: number }).retryAfterMs).toBe(
      status === 429 ? 2000 : undefined,
    );
  });

  it("tells an unreachable Privy from the caller's abort, and never quotes the token", async () => {
    const down = vi.fn<typeof fetch>(async () => {
      throw new TypeError("Failed to fetch");
    });
    const error = await read(down).catch((cause: unknown) => cause);
    expect(error).toMatchObject({ code: "PRIVY_UNAVAILABLE", retryable: true });
    expect(String(error)).not.toContain("member-token");
    const stop = new AbortController();
    stop.abort();
    await expect(read(down, stop.signal)).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
    });
  });

  it.each(["intentId", "appId", "accessToken"])(
    "refuses an empty %s before asking Privy",
    async (name) => {
      const fetchImpl = answer(pending);
      await expect(
        readCantonPrivyOrganizationIntent({
          ...input,
          [name]: "",
          fetch: fetchImpl,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
      expect(fetchImpl).not.toHaveBeenCalled();
    },
  );
});
