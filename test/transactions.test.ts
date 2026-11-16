import { describe, expect, it } from "vitest";

import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  type CantonPrivyCip103Account,
} from "../src/index.js";
import { createCantonPrivyFetchClient } from "../src/browser.js";
import { createEd25519Key } from "./support.js";

async function account(): Promise<CantonPrivyCip103Account> {
  const key = await createEd25519Key();
  return { partyId: key.partyId, publicKeyBase64: key.publicKeyBase64 };
}

describe("fetch client onboarding ops", () => {
  it("posts prepareParty and allocateParty on the one route, with the account", async () => {
    const sent: unknown[] = [];
    const client = createCantonPrivyFetchClient({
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
      publicKeyBase64: alice.publicKeyBase64,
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
          protocol: CANTON_PRIVY_CIP103_PROTOCOL,
          version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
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
      createCantonPrivyFetchClient({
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
      createCantonPrivyFetchClient({
        url: "/api/canton",
        fetch: async () => {
          throw new TypeError("Failed to fetch");
        },
      }).call("prepareParty", alice, { requestId: "r", partyHint: "a" }, {}),
    ).rejects.toMatchObject({ code: -32603, data: { transport: "network" } });
  });
});
