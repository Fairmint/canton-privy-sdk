/**
 * DA's `LedgerProvider` (`@canton-network/core-provider-ledger`, a devDependency) as the transport at runtime, over a
 * stubbed global `fetch`: no adapter code. DA's client rejects a non-2xx with the parsed body alone (never its status),
 * so the built-in ports must decide without one.
 */
import { LedgerProvider } from "@canton-network/core-provider-ledger";
import { afterEach, describe, expect, it, vi } from "vitest";

import { PROTOCOL_VERSION, type Cip103Command } from "../../../../src/index.js";
import type { CantonLedgerApi } from "../../../../src/server.js";
import { createBuiltInLedgerPort } from "../../../../src/server/ledger/ports.js";
import { createBuiltInPartyPort } from "../../../../src/server/ledger/party-directory.js";
import { RPC_PROTOCOL } from "../../../../src/core/wire.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";
import {
  buildPreparedTransaction,
  createEd25519Key,
  createTestBackend,
  fromHex,
  type TestKey,
} from "../../../support/index.js";

const BASE = "https://participant.example/api/json-api";

const mintAccept = (): Cip103Command => ({
  ExerciseCommand: {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
    contractId: "00d1",
    choice: "MintOffer_Accept",
    choiceArgument: {
      extraArgs: {
        context: { values: {} },
        meta: { values: {} },
      },
    },
  },
});

function envelope(op: string, key: TestKey, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
    params,
  };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

interface Seen {
  readonly method: string;
  readonly path: string;
  readonly authorization: string | null;
  readonly body: unknown;
}

/** Stubs the global `fetch` DA's client calls; `answer` gets each request's method and path (no base). */
function stubParticipant(
  answer: (method: string, path: string, body: unknown) => Response,
) {
  const seen: Seen[] = [];
  vi.stubGlobal(
    "fetch",
    async (input: Request | string | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      const path = new URL(request.url).pathname.slice(
        new URL(BASE).pathname.length,
      );
      const text = await request.text();
      const body: unknown = text === "" ? undefined : JSON.parse(text);
      seen.push({
        method: request.method,
        path,
        authorization: request.headers.get("authorization"),
        body,
      });
      if (path === "/v2/version") return json({ version: "3.5.4" });
      return answer(request.method, path, body);
    },
  );
  const ledgerApi: CantonLedgerApi = new LedgerProvider({
    baseUrl: BASE,
    accessTokenProvider: {
      getAccessToken: async () => "token-1",
      getAdminAccessToken: async () => "token-1",
    } as never,
  });
  return { ledgerApi, seen };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("DA's LedgerProvider as the transport", () => {
  it("prepares and executes through the backend, and answers 4200 for the paged read Canton 3.5 serves as GET only", async () => {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    const { ledgerApi, seen } = stubParticipant((method, path) => {
      if (path === "/v2/interactive-submission/prepare") {
        return json({
          preparedTransaction: built.preparedTransaction,
          preparedTransactionHash: bytesToBase64(
            fromHex(built.preparedTransactionHashHex),
          ),
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        });
      }
      if (path === "/v2/interactive-submission/executeAndWait") {
        return json({ updateId: "u-1", completionOffset: 3 });
      }
      if (path === "/v2/state/active-contracts-page" && method === "POST") {
        return new Response("HTTP method not allowed, supported methods: GET", {
          status: 405,
          headers: { "content-type": "text/plain" },
        });
      }
      return json({ code: "UNEXPECTED", cause: path }, 500);
    });
    const ledger = createBuiltInLedgerPort({ ledgerApi, userId: "app-user" });
    const { backend } = await createTestBackend({ ledger: ledger as never });

    const prepared = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        commands: [mintAccept()],
      }),
      { type: "session" },
    );
    const op = (prepared.body as { result: Record<string, string> }).result;
    await expect(
      backend.handle(
        envelope("execute", key, {
          operationId: op["operationId"],
          requestId: op["requestId"],
          bindingToken: op["bindingToken"],
          publicKeyDer: key.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(fromHex(op["payloadHex"] ?? "")),
          ),
        }),
        { type: "session" },
      ),
    ).resolves.toMatchObject({ status: 200 });

    const read = envelope("ledgerApi", key, {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {
        activeAtOffset: 5,
        eventFormat: {
          verbose: false,
          filtersByParty: { [key.partyId]: { cumulative: [] } },
        },
      },
    });
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await expect(
        backend.handle(read, { type: "session" }),
      ).resolves.toMatchObject({ body: { error: { code: 4200 } } });
    }

    const posts = seen.filter((request) => request.method === "POST");
    expect(posts.map((request) => request.path)).toEqual([
      "/v2/interactive-submission/prepare",
      "/v2/interactive-submission/executeAndWait",
      "/v2/state/active-contracts-page",
      "/v2/state/active-contracts-page",
    ]);
    expect(posts[1]!.body).toMatchObject({
      userId: "app-user",
      deduplicationPeriod: { DeduplicationDuration: expect.anything() },
    });
    expect(
      seen.every((request) => request.authorization === "Bearer token-1"),
    ).toBe(true);
  });

  it("keeps a failure with a Canton error, or a thrown network failure, out of the paged fallback", async () => {
    const paged = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    } as const;
    const canton = stubParticipant(() =>
      json({ code: "PERMISSION_DENIED", grpcCodeValue: 7 }, 403),
    );
    await expect(
      createBuiltInLedgerPort({
        ledgerApi: canton.ledgerApi,
        userId: "u",
      }).read(paged),
    ).rejects.toMatchObject({
      cantonError: { code: "PERMISSION_DENIED", grpcCodeValue: 7 },
    });
    vi.unstubAllGlobals();

    const down = stubParticipant(() => {
      throw new TypeError("fetch failed");
    });
    const error: unknown = await createBuiltInLedgerPort({
      ledgerApi: down.ledgerApi,
      userId: "u",
    })
      .read(paged)
      .catch((thrown: unknown) => thrown);
    expect(error).toMatchObject({ name: "CantonLedgerPortError" });
    expect((error as { status?: number }).status).toBeUndefined();
  });

  it("finds a party: Canton's PARTY_NOT_FOUND (no status reaches the port) is not found", async () => {
    const input = {
      partyId: `alice::1220${"4".repeat(64)}`,
      publicKeyDer: "unused-by-the-lookup",
      publicKeyFingerprint: `1220${"4".repeat(64)}`,
    };
    const { partyId } = input;
    let known = false;
    const { ledgerApi } = stubParticipant((method, path) => {
      if (method === "GET" && path.startsWith("/v2/parties/")) {
        return known
          ? json({ partyDetails: [{ party: partyId, isLocal: true }] })
          : json(
              {
                code: "PARTY_NOT_FOUND",
                cause: "party not found",
                grpcCodeValue: 5,
                errorCategory: 11,
              },
              404,
            );
      }
      return json({}, 500);
    });
    const parties = createBuiltInPartyPort({ ledgerApi });
    await expect(parties.findParty(input)).resolves.toEqual({
      exists: false,
    });
    known = true;
    await expect(parties.findParty(input)).resolves.toEqual({
      exists: true,
      hostedHere: true,
    });
  });
});
