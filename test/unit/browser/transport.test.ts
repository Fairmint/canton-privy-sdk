import { afterEach, describe, expect, it } from "vitest";

import { PROTOCOL_VERSION, type Cip103Account } from "../../../src/index.js";
import { toCantonPrivyError } from "../../../src/core/rpc-errors.js";
import { createCantonPrivyFetchTransport } from "../../../src/browser.js";
import { createEd25519Key } from "../../support/index.js";
import { RPC_PROTOCOL } from "../../../src/core/wire.js";

async function account(): Promise<Cip103Account> {
  const key = await createEd25519Key();
  return { partyId: key.partyId, publicKeyDer: key.publicKeyDer };
}

describe("fetch client onboarding ops", () => {
  it("posts prepareParty and allocateParty on the one route, with the account", async () => {
    const sent: unknown[] = [];
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      getHeaders: () => ({ authorization: "Bearer session" }),
      fetch: async (url, init) => {
        sent.push({
          url,
          headers: init?.headers,
          body: JSON.parse(String(init?.body)),
        });
        return new Response(JSON.stringify({ result: { ok: true } }), {
          status: 200,
        });
      },
    });
    const alice = await account();
    await expect(
      client.call(
        "prepareParty",
        alice,
        { requestId: "r-1", partyHint: "alice" },
        {},
      ),
    ).resolves.toEqual({ ok: true });
    const submission = {
      operationId: "op",
      requestId: "r-1",
      bindingToken: "token",
      publicKeyDer: alice.publicKeyDer,
      signatureBase64: "c2ln",
    };
    await client.call("allocateParty", alice, submission, {});
    expect(sent).toEqual([
      {
        url: "/api/canton",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer session",
        },
        body: {
          protocol: RPC_PROTOCOL,
          version: PROTOCOL_VERSION,
          op: "prepareParty",
          account: alice,
          params: { requestId: "r-1", partyHint: "alice" },
        },
      },
      expect.objectContaining({
        body: expect.objectContaining({
          op: "allocateParty",
          params: submission,
        }) as unknown,
      }),
    ]);
  });

  it("surfaces the backend's CIP-0103 error, and maps HTTP failures without one", async () => {
    const alice = await account();
    const reply = (status: number, body: unknown) =>
      createCantonPrivyFetchTransport({
        url: "/api/canton",
        fetch: async () => new Response(JSON.stringify(body), { status }),
      });
    await expect(
      reply(400, {
        error: { code: -32000, message: "Party not allowed." },
      }).call("prepareParty", alice, { requestId: "r", partyHint: "a" }, {}),
    ).rejects.toMatchObject({ code: -32000, message: "Party not allowed." });
    await expect(
      reply(429, "slow down").call(
        "prepareParty",
        alice,
        { requestId: "r", partyHint: "a" },
        {},
      ),
    ).rejects.toMatchObject({ code: -32005 });
    await expect(
      reply(502, "oops").call(
        "prepareParty",
        alice,
        { requestId: "r", partyHint: "a" },
        {},
      ),
    ).rejects.toMatchObject({ code: -32603, data: { status: 502 } });
    await expect(
      reply(200, { nothing: true }).call(
        "prepareParty",
        alice,
        { requestId: "r", partyHint: "a" },
        {},
      ),
    ).rejects.toMatchObject({ code: -32603 });
    await expect(
      createCantonPrivyFetchTransport({
        url: "/api/canton",
        fetch: async () => {
          throw new TypeError("Failed to fetch");
        },
      }).call("prepareParty", alice, { requestId: "r", partyHint: "a" }, {}),
    ).rejects.toMatchObject({ code: -32603, data: { transport: "network" } });
  });

  it("drops a backend's data.transport, so only the client's own failure is TRANSPORT_FAILED", async () => {
    const alice = await account();
    const failure: unknown = await createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: async () =>
        new Response(
          JSON.stringify({
            error: {
              code: -32603,
              message: "Upstream failed.",
              data: { transport: "network", submitted: false, status: 503 },
            },
          }),
          { status: 500 },
        ),
    })
      .call("prepareParty", alice, { requestId: "r", partyHint: "a" }, {})
      .catch((error: unknown) => error);
    expect(failure).toMatchObject({
      code: -32603,
      data: { submitted: false, status: 503 },
    });
    expect(failure).not.toHaveProperty("data.transport");
    expect(toCantonPrivyError(failure)).toMatchObject({
      code: "BACKEND_REFUSED",
      category: "unknown",
    });
  });
});

describe("fetch client default fetch", () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("calls the global fetch with globalThis as its receiver, as a browser's fetch requires", async () => {
    const urls: unknown[] = [];
    // A browser's fetch is a Window method: any other receiver rejects with "Illegal invocation".
    globalThis.fetch = async function (this: unknown, input: unknown) {
      if (this !== globalThis) throw new TypeError("Illegal invocation");
      urls.push(input);
      return new Response(JSON.stringify({ result: { ok: true } }), {
        status: 200,
      });
    } as typeof fetch;
    const client = createCantonPrivyFetchTransport({ url: "/api/canton" });
    const alice = await account();
    await expect(
      client.call(
        "prepareParty",
        alice,
        { requestId: "r-1", partyHint: "alice" },
        {},
      ),
    ).resolves.toEqual({ ok: true });
    await expect(
      client.call(
        "allocateParty",
        alice,
        {
          operationId: "op",
          requestId: "r-1",
          bindingToken: "token",
          publicKeyDer: alice.publicKeyDer,
          signatureBase64: "c2ln",
        },
        {},
      ),
    ).resolves.toEqual({ ok: true });
    expect(urls).toEqual(["/api/canton", "/api/canton"]);
  });
});
