/** `createLedgerApiFetch` and `isCantonLedgerPortError`: the built-in transport and the port error contract. */
import { describe, expect, it, vi } from "vitest";

import {
  createLedgerApiFetch,
  isCantonLedgerPortError,
} from "../../../../src/server.js";
import { toCantonLedgerPortError } from "../../../../src/server/ledger/transport.js";

const TOKEN = "secret-access-token-123";

function recordingFetch(
  respond: (url: string, init: RequestInit) => Response | Promise<Response>,
) {
  const requests: { url: string; init: RequestInit }[] = [];
  const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    requests.push({ url, init: init ?? {} });
    return respond(url, init ?? {});
  }) as unknown as typeof globalThis.fetch;
  return { fetch, requests };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

describe("createLedgerApiFetch", () => {
  it("fills path placeholders, encodes the query (arrays repeat), sends JSON with the bearer token and the signal", async () => {
    const { fetch, requests } = recordingFetch(() => json({ ok: true }));
    const api = createLedgerApiFetch({
      url: "https://participant.example/api/json/",
      token: async () => TOKEN,
      fetch,
    });
    const controller = new AbortController();
    await expect(
      api.request(
        {
          method: "ledgerApi",
          params: {
            requestMethod: "get",
            resource: "/v2/parties/{party}",
            path: { party: "alice::1220ab&x" },
            query: {
              "identity-provider-id": "idp 1",
              filter: ["a", "b"],
              limit: 5,
              skipped: undefined,
            },
          },
        },
        { signal: controller.signal, semantics: "read" },
      ),
    ).resolves.toEqual({ ok: true });
    expect(requests[0]!.url).toBe(
      "https://participant.example/api/json/v2/parties/alice%3A%3A1220ab%26x?identity-provider-id=idp+1&filter=a&filter=b&limit=5",
    );
    expect(requests[0]!.init.method).toBe("GET");
    expect(requests[0]!.init.signal).toBe(controller.signal);
    expect(requests[0]!.init.body).toBeUndefined();
    expect(requests[0]!.init.headers).toMatchObject({
      authorization: `Bearer ${TOKEN}`,
      accept: "application/json",
    });

    await api.request({
      method: "ledgerApi",
      params: {
        requestMethod: "post",
        resource: "/v2/interactive-submission/prepare",
        body: { commands: [] },
      },
    });
    expect(requests[1]!.init.method).toBe("POST");
    expect(requests[1]!.init.body).toBe(JSON.stringify({ commands: [] }));
    expect(requests[1]!.init.headers).toMatchObject({
      "content-type": "application/json",
    });
  });

  it("refuses bad options and a resource placeholder without a value", async () => {
    expect(() =>
      createLedgerApiFetch({ url: "not a url", token: async () => TOKEN }),
    ).toThrowError(/url must be/u);
    expect(() =>
      createLedgerApiFetch({
        url: "https://participant.example?x=1",
        token: async () => TOKEN,
      }),
    ).toThrowError(/query or fragment/u);
    expect(() =>
      createLedgerApiFetch({
        url: "https://participant.example",
        token: TOKEN as never,
      }),
    ).toThrowError(/token must be a function/u);
    const { fetch } = recordingFetch(() => json({}));
    const api = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => TOKEN,
      fetch,
    });
    await expect(
      api.request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/parties/{party}" },
      }),
    ).rejects.toThrowError(/\{party\} has no path value/u);
    await expect(
      api.request({
        method: "ledgerApi",
        params: { requestMethod: "trace", resource: "/v2/x" },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("throws a port error with the status and Canton error on a non-2xx answer, never the token or a body", async () => {
    const body = {
      code: "CONTRACT_NOT_FOUND",
      cause: "Contract 00abc of alice::1220ab could not be found",
      errorCategory: 11,
      grpcCodeValue: 5,
      definiteAnswer: true,
      context: { party: "alice::1220ab" },
    };
    const { fetch } = recordingFetch(() => json(body, 404));
    const api = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => TOKEN,
      fetch,
    });
    const error = await api
      .request(
        {
          method: "ledgerApi",
          params: {
            requestMethod: "post",
            resource: "/v2/interactive-submission/prepare",
            body: { secretArgument: "value-123" },
          },
        },
        { semantics: "read" },
      )
      .catch((caught: unknown) => caught);
    expect(isCantonLedgerPortError(error)).toBe(true);
    expect(error).toMatchObject({
      status: 404,
      cantonError: {
        code: "CONTRACT_NOT_FOUND",
        errorCategory: 11,
        grpcCodeValue: 5,
        definiteAnswer: true,
      },
    });
    expect(error).not.toHaveProperty("outcomeUnknown");
    const text = JSON.stringify(error) + String((error as Error).message);
    for (const secret of [
      TOKEN,
      "alice",
      "value-123",
      "00abc0000000000000000000000000000000000000000000000000000000000000",
    ]) {
      expect(text).not.toContain(secret);
    }
  });

  it("without an app fetch, looks up the global fetch at each call and calls it with globalThis", async () => {
    const execute = {
      method: "ledgerApi" as const,
      params: {
        requestMethod: "post",
        resource: "/v2/interactive-submission/executeAndWait",
        body: {},
      },
    };
    const api = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => TOKEN,
    });
    const receivers: unknown[] = [];
    // Installed after the API was built: a fetch resolved at construction would miss it.
    vi.stubGlobal("fetch", function (this: unknown) {
      receivers.push(this);
      return Promise.resolve(json({ ok: true }));
    });
    try {
      await expect(api.request(execute)).resolves.toEqual({ ok: true });
      expect(receivers).toEqual([globalThis]);
      vi.stubGlobal("fetch", undefined);
      const missing = await api
        .request(execute)
        .catch((caught: unknown) => caught);
      expect(isCantonLedgerPortError(missing)).toBe(true);
      // Nothing was sent, even for a mutation.
      expect(missing).not.toHaveProperty("outcomeUnknown");
      expect(String((missing as Error).message)).toMatch(/no global fetch/u);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("makes a mutation's lost or 5xx answer an unknown outcome, but not a read's", async () => {
    const lost = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => TOKEN,
      fetch: (async () => {
        throw new TypeError(`connect ECONNRESET Bearer ${TOKEN}`);
      }) as unknown as typeof fetch,
    });
    const execute = {
      method: "ledgerApi" as const,
      params: {
        requestMethod: "post",
        resource: "/v2/interactive-submission/executeAndWait",
        body: {},
      },
    };
    const mutationError = await lost
      .request(execute, { semantics: "mutation" })
      .catch((caught: unknown) => caught);
    expect(mutationError).toMatchObject({ outcomeUnknown: true });
    expect(String((mutationError as Error).message)).not.toContain(TOKEN);
    const readError = await lost
      .request(execute, { semantics: "read" })
      .catch((caught: unknown) => caught);
    expect(isCantonLedgerPortError(readError)).toBe(true);
    expect(readError).not.toHaveProperty("outcomeUnknown");
    // No semantics is a mutation: the safe default.
    await expect(lost.request(execute)).rejects.toMatchObject({
      outcomeUnknown: true,
    });

    const unavailable = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => TOKEN,
      fetch: (async () =>
        new Response("bad gateway", { status: 502 })) as typeof fetch,
    });
    await expect(
      unavailable.request(execute, { semantics: "mutation" }),
    ).rejects.toMatchObject({ status: 502, outcomeUnknown: true });
    const readFailure = await unavailable
      .request(execute, { semantics: "read" })
      .catch((caught: unknown) => caught);
    expect(readFailure).toMatchObject({ status: 502 });
    expect(readFailure).not.toHaveProperty("outcomeUnknown");
    // A definite Canton answer on a 5xx is not unknown.
    const definite = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => TOKEN,
      fetch: (async () =>
        json(
          { code: "SEQUENCER_BACKPRESSURE", definiteAnswer: true },
          503,
        )) as typeof fetch,
    });
    const refused = await definite
      .request(execute, { semantics: "mutation" })
      .catch((caught: unknown) => caught);
    expect(refused).toMatchObject({ status: 503 });
    expect(refused).not.toHaveProperty("outcomeUnknown");
    // An accepted execute with an unreadable answer: unknown.
    const garbled = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => TOKEN,
      fetch: (async () =>
        new Response("{not json", { status: 200 })) as typeof fetch,
    });
    await expect(
      garbled.request(execute, { semantics: "mutation" }),
    ).rejects.toMatchObject({ status: 200, outcomeUnknown: true });
  });

  it("sends nothing when the token fails, and never reports that as an unknown outcome", async () => {
    const { fetch, requests } = recordingFetch(() => json({}));
    const api = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => {
        throw new Error("idp down");
      },
      fetch,
    });
    const error = await api
      .request(
        {
          method: "ledgerApi",
          params: {
            requestMethod: "post",
            resource: "/v2/interactive-submission/executeAndWait",
          },
        },
        { semantics: "mutation" },
      )
      .catch((caught: unknown) => caught);
    expect(isCantonLedgerPortError(error)).toBe(true);
    expect(error).not.toHaveProperty("outcomeUnknown");
    expect(requests).toEqual([]);
  });
});

describe("isCantonLedgerPortError", () => {
  it("accepts the contract's shape and refuses anything else", () => {
    for (const value of [
      { status: 409 },
      { cantonError: { code: "DUPLICATE_COMMAND" } },
      { outcomeUnknown: true },
      { status: 503, cantonError: { code: "X", definiteAnswer: false } },
      toCantonLedgerPortError(new Error("anything"), "read"),
    ]) {
      expect(isCantonLedgerPortError(value)).toBe(true);
    }
    for (const value of [
      null,
      "error",
      {},
      new Error("plain"),
      { status: "409" },
      { cantonError: { code: 1 } },
      { outcomeUnknown: false },
      // A bare Canton error body is a transport's failure, not yet a port error.
      { code: "DUPLICATE_COMMAND", grpcCodeValue: 6 },
    ]) {
      expect(isCantonLedgerPortError(value)).toBe(false);
    }
  });

  it("passes this SDK's own errors through untouched", async () => {
    const { CantonPrivyError } = await import("../../../../src/index.js");
    const own = new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "x",
    );
    expect(toCantonLedgerPortError(own, "mutation")).toBe(own);
  });
});
