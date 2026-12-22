/** createCantonPrivyServer: the fetch-style handler over the backend, with Node's own Request and Response. */
import { inspect } from "node:util";

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  CantonPrivyError,
  PROTOCOL_VERSION,
  type CantonPrivyPreparedOperation,
  type CantonPrivyRpcRequest,
  type Cip103Account,
  type Cip103Command,
} from "../../../src/index.js";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty,
} from "../../../src/browser.js";
import {
  TOKEN_WALLET_ACTIONS,
  allowChoices,
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  createInMemoryCantonPrivyRateLimiter,
  createInMemoryCantonPrivyReplayStore,
  tokenStandardPolicy,
  type CantonLedgerApi,
  type CantonPartyPort,
  type CantonPrivyPartyListingOptions,
  type CantonPrivyPolicy,
  type CantonPrivyRateLimiter,
  type CantonPrivyServerErrorEvent,
} from "../../../src/server.js";
import {
  createTestLedgerPort,
  createTestPartyPort,
  type TestLedgerApi,
} from "../../support/ledger.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  buildPreparedTransaction,
  createAuthorizationKey,
  createManagedAdapter,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  type TestKey,
  privyCantonWallet,
  signRawHashWith,
} from "../../support/index.js";
import {
  TEST_PARTICIPANT_UID,
  generatedTopology,
} from "../../support/topology.js";
import { RPC_PROTOCOL } from "../../../src/core/wire.js";
import { bytesToBase64 } from "../../../src/core/encoding.js";

const URL_ = "https://app.example/api/canton";
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

function identityFor(...keys: TestKey[]) {
  return {
    linked_accounts: keys.map((key) => ({
      type: "wallet",
      chain_type: "canton",
      wallet_client_type: "privy",
      address: key.address,
    })),
  };
}

function envelope(op: string, account: Cip103Account, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account,
    params,
  };
}

function accountOf(key: TestKey): Cip103Account {
  return { partyId: key.partyId, publicKeyDer: key.publicKeyDer };
}

function post(
  body: unknown,
  options: {
    readonly token?: string;
    readonly headers?: Record<string, string>;
  } = {},
): Request {
  return new Request(URL_, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${options.token ?? "user-1"}`,
      ...options.headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

/** The caller this suite's `authenticate` returns. */
interface Caller {
  readonly subject: string;
  readonly identity: unknown;
  readonly app: { readonly tier: string };
}

type ServerOptions = Parameters<typeof createCantonPrivyServer<Caller>>[0];

async function setup(
  options: Partial<
    Omit<
      ServerOptions,
      | "policy"
      | "parties"
      | "ledgerApi"
      | "userId"
      | "identityProviderId"
      | "partyListing"
    >
  > & {
    readonly keys?: TestKey[];
    /** With an in-memory participant, the server runs over the participant's ledger and party ports, as `userId`. */
    readonly ledgerApi?: TestLedgerApi;
    readonly userId?: string;
    /** `policy.writes`; denies by default. */
    readonly writes?: CantonPrivyPolicy<Caller>["writes"];
    /** `policy.account`; the linked-key check by default. */
    readonly account?: CantonPrivyPolicy<Caller>["account"];
    /** `policy.commands`; the token-wallet rules by default. */
    readonly commands?: CantonPrivyPolicy<Caller>["commands"];
    readonly party?: CantonPrivyPolicy<Caller>["party"];
    /** The party port: the test party ledger by default, `false` for none. */
    readonly parties?: CantonPartyPort | false;
  } = {},
) {
  const key = options.keys?.[0] ?? (await createEd25519Key());
  const ledger = createTestLedger(
    options.now !== undefined ? { now: options.now } : {},
  );
  const partyLedger = createTestPartyLedger();
  const events: CantonPrivyServerErrorEvent[] = [];
  const authenticate = vi.fn(
    async (request: Request): Promise<Caller | null> => {
      const token = request.headers
        .get("authorization")
        ?.replace(/^Bearer /u, "");
      if (!token || token === "nobody") return null;
      return {
        subject: token,
        identity: identityFor(...(options.keys ?? [key])),
        app: { tier: "gold" },
      };
    },
  );
  const {
    keys: _keys,
    ledgerApi,
    userId,
    writes,
    account,
    commands,
    party,
    parties,
    ...rest
  } = options;
  const policy: CantonPrivyPolicy<Caller> = {
    writes: writes ?? (() => false),
    account:
      account ??
      (async (caller, claimed) => {
        assertPrivyIdentityLinkedCantonKey({
          verifiedIdentity: caller.identity,
          publicKeyDer: claimed.publicKeyDer,
        });
        return claimed;
      }),
    commands: commands ?? allowChoices(Object.values(TOKEN_WALLET_ACTIONS)),
    ...(party !== undefined ? { party } : {}),
  };
  const common = {
    audience: AUDIENCE,
    networkId: "canton:devnet",
    secret: SECRET,
    synchronizerId: SYNCHRONIZER,
    authenticate,
    policy,
    onError: (event: CantonPrivyServerErrorEvent) => events.push(event),
    ...rest,
  };
  const server =
    ledgerApi === undefined
      ? await createCantonPrivyServer<Caller>({
          ledger,
          ...(parties === false ? {} : { parties: parties ?? partyLedger }),
          ...common,
        })
      : await createCantonPrivyServer<Caller>({
          ...common,
          ledger: createTestLedgerPort({ ledgerApi, userId: userId ?? "" }),
          // The same participant user that prepares and executes gets CanActAs on each party it allocates.
          ...(parties === false
            ? {}
            : {
                parties:
                  parties ??
                  createTestPartyPort({
                    ledgerApi,
                    ...(userId !== undefined ? { userId } : {}),
                  }),
              }),
        });
  return { key, ledger, partyLedger, server, events, authenticate };
}

async function bodyOf(response: Response): Promise<Record<string, unknown>> {
  return (await response.json()) as Record<string, unknown>;
}

function prepareBody(key: TestKey, commandId = "cmd-1") {
  return envelope("prepare", accountOf(key), {
    commandId,
    commands: [
      {
        ExerciseCommand: {
          templateId: MINT_OFFER,
          contractId:
            "00d100000000000000000000000000000000000000000000000000000000000000",
          choice: "MintOffer_Accept",
          choiceArgument: {
            extraArgs: { context: { values: {} }, meta: { values: {} } },
          },
        },
      },
    ],
  });
}

function ledgerEndBody(key: TestKey) {
  return envelope("ledgerApi", accountOf(key), {
    requestMethod: "get",
    resource: "/v2/state/ledger-end",
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("createCantonPrivyServer request pipeline", () => {
  it("answers GET with the configuration for an authenticated caller only", async () => {
    const { server } = await setup();
    const response = await server.handle(
      new Request(URL_, { headers: { authorization: "Bearer user-1" } }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    await expect(response.json()).resolves.toEqual({
      protocol: RPC_PROTOCOL,
      version: PROTOCOL_VERSION,
      audience: AUDIENCE,
      networkId: "canton:devnet",
      onboarding: true,
    });
    const anonymous = await server.handle(new Request(URL_));
    expect(anonymous.status).toBe(401);
  });

  it("refuses other methods, oversize, non-JSON and unparseable bodies, each not submitted", async () => {
    const { server, authenticate } = await setup({
      limits: { maxBodyBytes: 64 },
    });
    const put = await server.handle(new Request(URL_, { method: "PUT" }));
    expect(put.status).toBe(405);
    expect(put.headers.get("allow")).toBe("GET, POST");
    expect(await bodyOf(put)).toEqual({
      error: {
        code: -32600,
        message: "Use GET or POST.",
        data: { submitted: false },
      },
    });

    const declared = await server.handle(
      post("{}", { headers: { "content-length": "65" } }),
    );
    expect(declared.status).toBe(413);

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let index = 0; index < 10; index += 1) {
          controller.enqueue(new TextEncoder().encode("0123456789"));
        }
        controller.close();
      },
    });
    const streamed = await server.handle(
      new Request(URL_, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: stream,
        duplex: "half",
      } as RequestInit),
    );
    expect(streamed.status).toBe(413);
    expect(await bodyOf(streamed)).toMatchObject({
      error: { code: -32600, data: { submitted: false } },
    });

    const text = await server.handle(
      post("{}", { headers: { "content-type": "text/plain" } }),
    );
    expect(text.status).toBe(415);
    const charset = await server.handle(
      post("{", {
        headers: { "content-type": "application/json; charset=utf-8" },
      }),
    );
    expect(charset.status).toBe(400);
    expect(await bodyOf(charset)).toMatchObject({
      error: { code: -32700, data: { submitted: false } },
    });
    expect(authenticate).not.toHaveBeenCalled();
  });

  it("answers a body that could not be read with 400, not submitted, and keeps why for onError", async () => {
    const { server, events, authenticate } = await setup();
    const reset = new Error("connection reset");
    const response = await server.handle(
      new Request(URL_, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: new ReadableStream<Uint8Array>({
          pull(controller) {
            controller.error(reset);
          },
        }),
        duplex: "half",
      } as RequestInit),
    );
    expect(response.status).toBe(400);
    expect(await bodyOf(response)).toEqual({
      error: {
        code: -32600,
        message: "The request body could not be read.",
        data: { submitted: false },
      },
    });
    expect(events).toEqual([
      {
        code: -32600,
        message: "The request body could not be read.",
        status: 400,
        cause: reset,
      },
    ]);
    expect(authenticate).not.toHaveBeenCalled();
  });

  it("rejects anything but a Fetch API Request by name", async () => {
    const { server, events } = await setup();
    // A Node or Express request: its headers are a plain object.
    const nodeRequest = {
      method: "POST",
      url: "/api/canton",
      headers: { "content-type": "application/json" },
    };
    for (const request of [nodeRequest, {}, undefined, null]) {
      await expect(server.handle(request as never)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringMatching(
          /^handle takes a Fetch API Request/u,
        ) as unknown,
      });
    }
    expect(events).toEqual([]);
  });

  it("refuses an unknown operation before authentication and budgets", async () => {
    const consume = vi.fn(() => true);
    const { server, authenticate, key } = await setup({
      limits: { limiter: { consume } },
    });
    for (const body of [
      envelope("transfer", accountOf(key), {}),
      envelope("constructor", accountOf(key), {}),
      [1, 2],
      { op: 7 },
    ]) {
      const response = await server.handle(post(body));
      expect(response.status).toBe(404);
      expect(await bodyOf(response)).toEqual({
        error: {
          code: -32601,
          message: "Unknown operation.",
          data: { submitted: false },
        },
      });
    }
    expect(authenticate).not.toHaveBeenCalled();
    expect(consume).not.toHaveBeenCalled();
  });

  it("answers 401 / 4100 when authenticate refuses or throws, with the cause to onError only", async () => {
    const failure = new Error("token expired");
    const { server, key, events } = await setup({
      authenticate: async (request) => {
        if (request.headers.get("authorization") === "Bearer boom")
          throw failure;
        if (request.headers.get("authorization") === "Bearer blank") {
          return { subject: "", identity: null, app: { tier: "gold" } };
        }
        return null;
      },
    });
    for (const token of ["nobody", "boom", "blank"]) {
      const response = await server.handle(post(ledgerEndBody(key), { token }));
      expect(response.status).toBe(401);
      expect(await bodyOf(response)).toEqual({
        error: {
          code: 4100,
          message: "Unauthorized.",
          data: { submitted: false },
        },
      });
    }
    expect(events.map((event) => event.status)).toEqual([401, 401, 401]);
    expect(events[1]?.cause).toBe(failure);
    expect(events[1]).toMatchObject({ op: "ledgerApi", partyId: key.partyId });
  });

  it("answers 503, not 401, when authenticate could not ask Privy", async () => {
    const unavailable = new CantonPrivyError(
      "PRIVY_UNAVAILABLE",
      "identity",
      "Privy did not answer.",
    );
    const limited = new CantonPrivyError(
      "PRIVY_RATE_LIMITED",
      "identity",
      "Privy rate-limited the lookup.",
      { retryAfterMs: 2_500 },
    );
    const other = new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "identity",
      "Privy answered nonsense.",
    );
    // A Privy 503 that sent `Retry-After: 30`.
    const backingOff = new CantonPrivyError(
      "PRIVY_UNAVAILABLE",
      "identity",
      "Privy is down for maintenance.",
      { retryable: true, retryAfterMs: 30_000 },
    );
    const { server, key, events } = await setup({
      authenticate: async (request) => {
        const token = request.headers.get("authorization");
        if (token === "Bearer backoff") throw backingOff;
        if (token === "Bearer down") throw unavailable;
        if (token === "Bearer busy") throw limited;
        throw other;
      },
    });
    const down = await server.handle(
      post(ledgerEndBody(key), { token: "down" }),
    );
    expect(down.status).toBe(503);
    expect(down.headers.get("retry-after")).toBeNull();
    expect(await bodyOf(down)).toEqual({
      error: {
        code: -32603,
        message: "Privy is unavailable; try again.",
        data: {
          category: "unavailable",
          backendCode: "PRIVY_UNAVAILABLE",
          submitted: false,
        },
      },
    });
    const busy = await server.handle(
      post(ledgerEndBody(key), { token: "busy" }),
    );
    expect(busy.status).toBe(503);
    expect(busy.headers.get("retry-after")).toBe("3");
    expect(await bodyOf(busy)).toEqual({
      error: {
        code: -32005,
        message: "Privy rate-limited the request; try again later.",
        data: {
          category: "rate-limited",
          backendCode: "PRIVY_RATE_LIMITED",
          retryAfterMs: 2_500,
          submitted: false,
        },
      },
    });
    const bad = await server.handle(post(ledgerEndBody(key), { token: "bad" }));
    expect(bad.status).toBe(401);
    // Privy's own backoff on an outage is forwarded, as for a rate limit.
    const backoff = await server.handle(
      post(ledgerEndBody(key), { token: "backoff" }),
    );
    expect(backoff.status).toBe(503);
    expect(backoff.headers.get("retry-after")).toBe("30");
    expect(await bodyOf(backoff)).toEqual({
      error: {
        code: -32603,
        message: "Privy is unavailable; try again.",
        data: {
          category: "unavailable",
          backendCode: "PRIVY_UNAVAILABLE",
          retryAfterMs: 30_000,
          submitted: false,
        },
      },
    });
    expect(events.map((event) => event.status)).toEqual([503, 503, 401, 503]);
    expect(events[0]?.cause).toBe(unavailable);
    expect(events[1]?.cause).toBe(limited);
  });
});

describe("createCantonPrivyServer writes gate", () => {
  it("serves reads but refuses every write without a writes policy", async () => {
    const { server, key, ledger } = await setup();
    const read = await server.handle(post(ledgerEndBody(key)));
    expect(read.status).toBe(200);
    await expect(read.json()).resolves.toEqual({ result: { offset: 5 } });
    for (const body of [
      prepareBody(key),
      envelope("execute", accountOf(key), {}),
      envelope("prepareParty", accountOf(key), {
        requestId: "r",
        partyHint: "alice",
      }),
      envelope("allocateParty", accountOf(key), {}),
    ]) {
      const response = await server.handle(post(body));
      expect(response.status).toBe(400);
      expect(await bodyOf(response)).toEqual({
        error: {
          code: -32000,
          message: "Writes are not allowed for this caller.",
          data: { category: "not-allowed", submitted: false },
        },
      });
    }
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    // A lookup is a read: it is not gated.
    const lookup = await server.handle(
      post(envelope("findParty", accountOf(key), { partyHint: "alice" })),
    );
    expect(await bodyOf(lookup)).toEqual({
      result: { partyId: key.partyId, exists: false },
    });
  });

  it("allows writes only when writes returns exactly true, and fails closed when it throws", async () => {
    for (const answer of ["yes", 1, {}, false, undefined]) {
      const { server, key } = await setup({
        writes: (() => answer) as unknown as () => boolean,
      });
      const response = await server.handle(post(prepareBody(key)));
      expect(response.status).toBe(400);
    }
    const writes = vi.fn(() => true);
    const allowed = await setup({ writes });
    const response = await allowed.server.handle(
      post(prepareBody(allowed.key)),
    );
    expect(response.status).toBe(200);
    expect(writes).toHaveBeenCalledWith(
      expect.objectContaining({ subject: "user-1", app: { tier: "gold" } }),
      "prepare",
    );
    const throwing = await setup({
      writes: () => {
        throw new Error("policy down");
      },
    });
    const failed = await throwing.server.handle(
      post(prepareBody(throwing.key)),
    );
    expect(failed.status).toBe(500);
    expect(await bodyOf(failed)).toMatchObject({
      error: { code: -32603, data: { submitted: false } },
    });
    expect(throwing.events[0]).toMatchObject({
      status: 500,
      subject: "user-1",
    });
  });
});

describe("createCantonPrivyServer party records", () => {
  it("gates and budgets findParty as a write once onAllocated records parties", async () => {
    const key = await createEd25519Key();
    const lookup = envelope("findParty", accountOf(key), {
      partyHint: "alice",
    });
    const consume = vi.fn(() => true);

    const denied = vi.fn();
    const readOnly = await setup({
      keys: [key],
      limits: { limiter: { consume } },
      parties: createTestPartyLedger({ existing: [key.partyId] }),
      party: { onAllocated: denied },
    });
    const refused = await readOnly.server.handle(post(lookup));
    expect(refused.status).toBe(400);
    expect(await bodyOf(refused)).toMatchObject({
      error: { data: { category: "not-allowed", submitted: false } },
    });
    expect(denied).not.toHaveBeenCalled();
    expect(consume).toHaveBeenLastCalledWith(
      expect.objectContaining({ kind: "write", limit: 10 }),
    );

    const recorded = vi.fn();
    const writes = vi.fn(() => true);
    const allowed = await setup({
      keys: [key],
      writes,
      parties: createTestPartyLedger({ existing: [key.partyId] }),
      party: { onAllocated: recorded },
    });
    const found = await allowed.server.handle(post(lookup));
    expect(await bodyOf(found)).toEqual({
      result: { partyId: key.partyId, exists: true },
    });
    expect(writes).toHaveBeenCalledWith(expect.anything(), "findParty");
    expect(recorded).toHaveBeenCalledWith(
      expect.objectContaining({ outcome: "recovered", recovered: true }),
    );
  });

  it("charges a refused write to the caller's write budget", async () => {
    const { server, key } = await setup({ limits: { writesPerMinute: 2 } });
    expect((await server.handle(post(prepareBody(key)))).status).toBe(400);
    expect((await server.handle(post(prepareBody(key)))).status).toBe(400);
    expect((await server.handle(post(prepareBody(key)))).status).toBe(429);
    // Reads keep their own budget.
    expect((await server.handle(post(ledgerEndBody(key)))).status).toBe(200);
  });
});

describe("createCantonPrivyServer command policy", () => {
  const NOW = Date.parse("2026-11-20T12:00:00.000Z");
  const DAY = 24 * 60 * 60_000;
  const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
  const ADMIN = `registrar::1220${"b".repeat(64)}`;
  const burnBody = (key: TestKey, commandId: string, executeBefore: string) =>
    envelope("prepare", accountOf(key), {
      commandId,
      commands: [
        {
          ExerciseCommand: {
            templateId:
              "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
            contractId:
              "00a100000000000000000000000000000000000000000000000000000000000000",
            choice: "AllocationFactory_RequestBurn",
            choiceArgument: {
              expectedAdmin: ADMIN,
              burn: {
                instrumentId: { admin: ADMIN, id: "CNTN" },
                amount: "3.0",
                holder: key.partyId,
                reference: "holder-burn-20261120T120000Z-abc123",
                requestedAt: iso(-60_000),
                executeBefore,
                meta: { values: {} },
              },
              holdingCids: [
                "00c100000000000000000000000000000000000000000000000000000000000000",
              ],
              extraArgs: { context: { values: {} }, meta: { values: {} } },
            },
          },
        },
      ],
    });

  it("narrows the default policy's burns with tokenStandardPolicy({ burn })", async () => {
    const { server, key } = await setup({
      commands: tokenStandardPolicy({
        burn: { maxExecuteBeforeMs: 8 * DAY },
        now: () => NOW,
      }),
      writes: () => true,
      now: () => NOW,
    });
    const tooLate = await server.handle(
      post(burnBody(key, "burn-1", iso(30 * DAY))),
    );
    expect(tooLate.status).toBe(400);
    expect(await bodyOf(tooLate)).toMatchObject({
      error: { code: -32000, message: "Command not allowed." },
    });
    const ok = await server.handle(post(burnBody(key, "burn-2", iso(7 * DAY))));
    expect(ok.status).toBe(200);
  });

  it("refuses a policy that is not { writes, account, commands?, party?, organization? }", async () => {
    for (const policy of [
      null,
      {},
      { writes: () => true },
      { writes: () => true, account: async () => null, tokenWallet: {} },
      { writes: () => true, account: async () => null, commands: () => true },
      {
        writes: () => true,
        account: async () => null,
        party: { authorizeParty: () => true },
      },
    ]) {
      await expect(
        createCantonPrivyServer({
          ledger: createTestLedger(),
          audience: AUDIENCE,
          networkId: "canton:devnet",
          secret: SECRET,
          synchronizerId: SYNCHRONIZER,
          policy: policy as never,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
  });
});

describe("createCantonPrivyServer rate limits", () => {
  it("allows 10 writes a minute per caller, counts reads apart, and restores the budget as the window slides", async () => {
    let time = 1_000_000;
    const { server, key } = await setup({
      writes: () => true,
      now: () => time,
    });
    // Bad params: the backend refuses them, but each still spends the caller's write budget.
    const write = (token = "user-1") =>
      server.handle(post(envelope("prepare", accountOf(key), {}), { token }));
    for (let index = 0; index < 10; index += 1) {
      expect((await write()).status).toBe(400);
    }
    const limited = await write();
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("60");
    expect(await bodyOf(limited)).toMatchObject({
      error: {
        code: -32005,
        data: { category: "rate-limited", submitted: false },
      },
    });
    expect((await server.handle(post(ledgerEndBody(key)))).status).toBe(200);
    expect((await write("user-2")).status).toBe(400);
    time += 30_000;
    expect((await write()).status).toBe(429);
    time += 30_001;
    expect((await write()).status).toBe(400);
  });

  it("limits reads separately, and fails closed when the limiter throws", async () => {
    const { server, key } = await setup({ limits: { readsPerMinute: 2 } });
    expect((await server.handle(post(ledgerEndBody(key)))).status).toBe(200);
    expect((await server.handle(post(ledgerEndBody(key)))).status).toBe(200);
    expect((await server.handle(post(ledgerEndBody(key)))).status).toBe(429);

    const limiter: CantonPrivyRateLimiter = {
      consume: async () => {
        throw new Error("redis down");
      },
    };
    const failing = await setup({ limits: { limiter } });
    const response = await failing.server.handle(
      post(ledgerEndBody(failing.key)),
    );
    expect(response.status).toBe(503);
    expect(await bodyOf(response)).toMatchObject({
      error: { code: -32603, data: { submitted: false } },
    });
    expect(failing.ledger.read).not.toHaveBeenCalled();
  });

  it("forgets the least recently used key beyond maxTrackedKeys", () => {
    const limiter = createInMemoryCantonPrivyRateLimiter({
      maxTrackedKeys: 2,
      now: () => 0,
    });
    const consume = (key: string) =>
      limiter.consume({ key, kind: "write", limit: 1, windowMs: 60_000 });
    expect(consume("a")).toBe(true);
    expect(consume("a")).toBe(false);
    expect(consume("b")).toBe(true);
    expect(consume("c")).toBe(true);
    // "a" was evicted (least recently used), so its budget starts again.
    expect(consume("a")).toBe(true);
    expect(consume("c")).toBe(false);
    expect(() =>
      createInMemoryCantonPrivyRateLimiter({ maxTrackedKeys: 0 }),
    ).toThrowError(/maxTrackedKeys/u);
  });
});

describe("createCantonPrivyServer budgets of signed operations", () => {
  it("keeps execute and allocateParty out of the budget that preparing spends", async () => {
    const { server, key, ledger } = await setup({
      writes: () => true,
      limits: { writesPerMinute: 2 },
    });
    const first = (await bodyOf(
      await server.handle(post(prepareBody(key, "cmd-1"))),
    )) as { result: CantonPrivyPreparedOperation };
    expect((await server.handle(post(prepareBody(key, "cmd-2")))).status).toBe(
      200,
    );
    expect((await server.handle(post(prepareBody(key, "cmd-3")))).status).toBe(
      429,
    );
    const operation = first.result;
    const executeBody = envelope("execute", accountOf(key), {
      operationId: operation.operationId,
      requestId: operation.requestId,
      bindingToken: operation.bindingToken,
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(operation.payloadHex)),
      ),
    });
    // Signed before the budget ran out: it still reaches the ledger.
    expect((await server.handle(post(executeBody))).status).toBe(200);
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    // Submitting is limited too, on its own: this second one is a replay, the third is over.
    expect(await bodyOf(await server.handle(post(executeBody)))).toMatchObject({
      error: { code: -32002 },
    });
    expect((await server.handle(post(executeBody))).status).toBe(429);
  });

  it("gives the limiter one key per caller and budget, which no subject can name", async () => {
    const consume = vi.fn<CantonPrivyRateLimiter["consume"]>(() => false);
    const longest = "s".repeat(256);
    const { server, key } = await setup({
      limits: { limiter: { consume } },
      party: { onAllocated: async () => undefined },
    });
    for (const op of [
      "prepare",
      "prepareParty",
      "findParty",
      "execute",
      "allocateParty",
      "ledgerApi",
    ]) {
      const response = await server.handle(
        post(envelope(op, accountOf(key), {}), { token: longest }),
      );
      expect(response.status).toBe(429);
    }
    expect(
      consume.mock.calls.map(([input]) => [input.kind, input.key]),
    ).toEqual([
      ["write", longest],
      ["write", longest],
      ["write", longest],
      ["write", `execute\u001F${longest}`],
      ["write", `execute\u001F${longest}`],
      ["read", longest],
    ]);
    expect(`execute\u001F${longest}`).toHaveLength(264);
    // A subject that spells another caller's key is no subject.
    const forged = await setup({
      limits: { limiter: { consume } },
      subjectOf: () => "execute\u001Fuser-1",
    });
    consume.mockClear();
    expect(
      (await forged.server.handle(post(prepareBody(forged.key)))).status,
    ).toBe(401);
    expect(consume).not.toHaveBeenCalled();
  });
});

describe("createCantonPrivyServer end to end", () => {
  it("onboards, recovers and transacts through the linked-key check", async () => {
    const key = await createEd25519Key();
    const onAllocated = vi.fn();
    const partyLedger = createTestPartyLedger();
    const { server, ledger } = await setup({
      keys: [key],
      writes: () => true,
      parties: partyLedger,
      party: { onAllocated },
    });
    const ops: string[] = [];
    const backend = createCantonPrivyFetchTransport({
      url: URL_,
      getHeaders: () => ({ authorization: "Bearer user-1" }),
      fetch: async (url, init) => {
        ops.push(String(JSON.parse(String(init?.body))["op"]));
        return server.handle(new Request(url, init));
      },
    });
    const wallet = {
      kind: "user" as const,
      privyWallet: privyCantonWallet(key),
      signRawHash: signRawHashWith(key),
      appConfirm: async () => true,
    };
    const created = await onboardCantonPrivyParty({
      wallet,
      audience: AUDIENCE,
      transport: backend,
    });
    expect(created).toMatchObject({ outcome: "created", recovered: false });
    expect(ops).toEqual([
      "listParties",
      "findParty",
      "prepareParty",
      "allocateParty",
    ]);
    expect(onAllocated).toHaveBeenLastCalledWith(
      expect.objectContaining({
        caller: expect.objectContaining({ subject: "user-1" }) as unknown,
        outcome: "created",
        recovered: false,
      }),
    );
    ops.length = 0;
    const recovered = await onboardCantonPrivyParty({
      wallet,
      audience: AUDIENCE,
      transport: backend,
    });
    expect(recovered).toEqual({
      ...created,
      outcome: "recovered",
      recovered: true,
      receipt: undefined,
    } as unknown as typeof recovered);
    expect(ops).toEqual(["listParties", "findParty"]);
    expect(onAllocated).toHaveBeenLastCalledWith(
      expect.objectContaining({ outcome: "recovered", recovered: true }),
    );

    const provider = await createCantonPrivyProvider({
      wallet,
      audience: AUDIENCE,
      partyId: created.partyId,
      networkId: "canton:devnet",
      transport: backend,
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: (prepareBody(key).params as { commands: Cip103Command[] })
            .commands,
        },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("allocates a new party for its own userId with the participant's party port", async () => {
    const key = await createEd25519Key();
    const allocations: unknown[] = [];
    let partyId = "";
    const ledgerApi: TestLedgerApi = async ({ method, path, body }) => {
      if (method === "get") {
        // The lookup finds nothing, so onboarding prepares and allocates.
        return path.endsWith("/v2/parties/participant-id")
          ? { participantId: TEST_PARTICIPANT_UID }
          : { partyDetails: [] };
      }
      if (path.endsWith("/v2/parties/external/generate-topology")) {
        const request = body as {
          partyHint: string;
          publicKey: { keyData: string };
        };
        partyId = `${request.partyHint}::${key.fingerprint}`;
        const topology = await generatedTopology({
          partyId,
          publicKeyDer: request.publicKey.keyData,
        });
        return {
          partyId,
          publicKeyFingerprint: key.fingerprint,
          topologyTransactions: topology.topologyTransactions,
          multiHash: Buffer.from(topology.multiHashHex, "hex").toString(
            "base64",
          ),
        };
      }
      if (path.endsWith("/v2/parties/external/allocate")) {
        allocations.push(body);
        return { partyId };
      }
      throw new Error(`unexpected POST ${path}`);
    };
    const { server } = await setup({
      keys: [key],
      writes: () => true,
      ledgerApi,
      userId: "app-user",
    });
    const backend = createCantonPrivyFetchTransport({
      url: URL_,
      getHeaders: () => ({ authorization: "Bearer user-1" }),
      fetch: async (url, init) => server.handle(new Request(url, init)),
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: {
          kind: "user" as const,
          privyWallet: privyCantonWallet(key),
          signRawHash: signRawHashWith(key),
          appConfirm: async () => true,
        },
        audience: AUDIENCE,
        transport: backend,
      }),
    ).resolves.toMatchObject({ outcome: "created" });
    // The participant grants the user that prepares and executes CanActAs on the new party.
    expect(allocations).toEqual([
      expect.objectContaining({ userId: "app-user" }),
    ]);
  });

  it("refuses a key that is not linked to the caller's identity with 4100", async () => {
    const linked = await createEd25519Key();
    const stranger = await createEd25519Key();
    const { server } = await setup({ keys: [linked] });
    const response = await server.handle(post(ledgerEndBody(stranger)));
    expect(response.status).toBe(401);
    expect(await bodyOf(response)).toMatchObject({ error: { code: 4100 } });
    expect((await server.handle(post(ledgerEndBody(linked)))).status).toBe(200);
  });

  it("refuses a key Privy links only as a Solana or Stellar wallet, or not as Privy's embedded wallet, with 4100", async () => {
    const key = await createEd25519Key();
    for (const account of [
      { chain_type: "solana", wallet_client_type: "privy" },
      { chain_type: "stellar", wallet_client_type: "privy" },
      { chain_type: "canton", wallet_client_type: "metamask" },
    ]) {
      const { server } = await setup({
        keys: [key],
        authenticate: async () => ({
          subject: "user-1",
          identity: {
            linked_accounts: [
              { type: "wallet", address: key.address, ...account },
            ],
          },
          app: { tier: "gold" },
        }),
      });
      const response = await server.handle(post(ledgerEndBody(key)));
      expect(response.status, JSON.stringify(account)).toBe(401);
      expect(await bodyOf(response)).toMatchObject({ error: { code: 4100 } });
    }
  });

  it("offers no party onboarding without a party port", async () => {
    const { server, key } = await setup({
      parties: false,
      writes: () => true,
    });
    for (const body of [
      envelope("findParty", accountOf(key), { partyHint: "alice" }),
      envelope("prepareParty", accountOf(key), {
        requestId: "r",
        partyHint: "alice",
      }),
    ]) {
      const response = await server.handle(post(body));
      expect(response.status).toBe(404);
      expect(await bodyOf(response)).toMatchObject({ error: { code: -32601 } });
    }
    const config = await server.handle(
      new Request(URL_, { headers: { authorization: "Bearer user-1" } }),
    );
    await expect(config.json()).resolves.toMatchObject({ onboarding: false });
  });
});

describe("createCantonPrivyServer secrets", () => {
  it("never puts the token, the secret or a binding token in a response or an onError event, and never logs", async () => {
    const consoleSpies = (
      ["log", "info", "warn", "error", "debug"] as const
    ).map((name) =>
      vi.spyOn(console, name).mockImplementation(() => undefined),
    );
    const token = "SECRET-TOKEN";
    const secret = "S".repeat(32);
    const key = await createEd25519Key();
    const { server, events } = await setup({
      keys: [key],
      secret,
      writes: () => true,
      authenticate: async (request) => {
        const header = request.headers.get("authorization");
        if (header === `Bearer ${token}`) {
          return {
            subject: "user-1",
            identity: identityFor(key),
            app: { tier: "gold" },
          };
        }
        throw new Error("bad token");
      },
    });
    const responses: string[] = [];
    const send = async (request: Request) => {
      responses.push(await (await server.handle(request)).text());
    };
    const prepared = await server.handle(post(prepareBody(key), { token }));
    const operation = (
      (await prepared.json()) as { result: Record<string, string> }
    ).result;
    const bindingToken = operation["bindingToken"] ?? "";
    expect(bindingToken.length).toBeGreaterThan(20);
    const submission = {
      operationId: operation["operationId"],
      requestId: operation["requestId"],
      bindingToken,
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(new Uint8Array(64)),
    };
    await send(
      post(envelope("execute", accountOf(key), submission), { token }),
    );
    await send(
      post(
        envelope("execute", accountOf(key), {
          ...submission,
          bindingToken: `${bindingToken}x`,
        }),
        {
          token,
        },
      ),
    );
    await send(
      post(envelope("execute", accountOf(key), submission), { token: "wrong" }),
    );
    await send(post("{", { token }));
    await send(post(envelope("bogus", accountOf(key), submission), { token }));
    await send(
      new Request(URL_, {
        method: "DELETE",
        headers: { authorization: `Bearer ${token}` },
      }),
    );
    const signature = bytesToBase64(
      await key.sign(fromHex(operation["payloadHex"] ?? "")),
    );
    await send(
      post(
        envelope("execute", accountOf(key), {
          ...submission,
          signatureBase64: signature,
        }),
        { token },
      ),
    );
    // Replayed: -32002.
    await send(
      post(
        envelope("execute", accountOf(key), {
          ...submission,
          signatureBase64: signature,
        }),
        { token },
      ),
    );

    expect(events.length).toBeGreaterThanOrEqual(6);
    const leaks = [token, secret, bindingToken, signature];
    for (const text of [
      ...responses,
      ...events.map(({ cause: _cause, ...event }) => JSON.stringify(event)),
    ]) {
      for (const leak of leaks) expect(text).not.toContain(leak);
    }
    for (const event of events) {
      for (const field of Object.keys(event)) {
        expect([
          "op",
          "partyId",
          "subject",
          "code",
          "message",
          "category",
          "cantonErrorId",
          "status",
          "cause",
        ]).toContain(field);
      }
    }
    for (const spy of consoleSpies) expect(spy).not.toHaveBeenCalled();
  });

  it("tells onError why a submission failed its checks or claim, with no token, signature or secret in the cause chain", async () => {
    const key = await createEd25519Key();
    const secret = "T".repeat(32);
    const outage = new Error("store down");
    let storeDown = false;
    const memory = createInMemoryCantonPrivyReplayStore();
    let clock = Date.now();
    const { server, events } = await setup({
      keys: [key],
      secret,
      writes: () => true,
      now: () => clock,
      limits: { writesPerMinute: 1_000 },
      replayStore: {
        claim: async (input: { readonly operationId: string }) => {
          if (storeDown) throw outage;
          return memory.claim(input);
        },
      },
    });
    const sign = async (commandId: string) => {
      const { result } = (await bodyOf(
        await server.handle(post(prepareBody(key, commandId))),
      )) as { result: CantonPrivyPreparedOperation };
      return {
        operationId: result.operationId,
        requestId: result.requestId,
        bindingToken: result.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(
          await key.sign(fromHex(result.payloadHex)),
        ),
      };
    };
    const execute = async (submission: Record<string, string>) => {
      events.length = 0;
      const response = await server.handle(
        post(envelope("execute", accountOf(key), submission)),
      );
      expect(response.status).toBe(
        events.length === 0 ? 200 : events[0]?.status,
      );
      return {
        code: events[0]?.code,
        cause: events[0]?.cause as CantonPrivyError,
      };
    };
    const leaks: string[] = [secret];
    const first = await sign("cmd-1");
    leaks.push(first.bindingToken, first.signatureBase64);

    // The store is down: its own error is the cause's cause, so an outage never reads as a replay.
    storeDown = true;
    const down = await execute(first);
    expect(down).toMatchObject({
      code: -32002,
      cause: { code: "STATE_CONFLICT", cause: outage },
    });
    storeDown = false;
    expect((await execute(first)).code).toBeUndefined();
    const replayed = await execute(first);
    expect(replayed).toMatchObject({
      code: -32002,
      cause: { code: "STATE_CONFLICT" },
    });
    expect(replayed.cause.cause).toBeUndefined();

    const second = await sign("cmd-2");
    leaks.push(second.bindingToken, second.signatureBase64);
    const badSignature = await execute({
      ...second,
      signatureBase64: first.signatureBase64,
    });
    expect(badSignature).toMatchObject({
      code: -32602,
      cause: { code: "PRIVY_SIGNATURE_INVALID" },
    });
    const altered = await execute({
      ...second,
      bindingToken: `${second.bindingToken}x`,
    });
    expect(altered).toMatchObject({
      code: 4100,
      cause: { code: "INVALID_SIGNING_REQUEST" },
    });
    const otherOperation = await execute({
      ...second,
      operationId: first.operationId,
    });
    expect(otherOperation).toMatchObject({
      code: 4100,
      cause: { code: "INVALID_SIGNING_REQUEST" },
    });
    // A token this server's secret signs, over an operation it would never issue: the schema's own error.
    const forgedBody = bytesToBase64(
      new TextEncoder().encode(
        JSON.stringify({ operation: { operationId: 7, partyId: key.partyId } }),
      ),
    )
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replaceAll("=", "");
    const hmac = await crypto.subtle.sign(
      "HMAC",
      await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      ),
      new TextEncoder().encode(`cpb1.${forgedBody}`),
    );
    const forgedToken = `cpb1.${forgedBody}.${bytesToBase64(new Uint8Array(hmac))}`;
    leaks.push(forgedToken, forgedBody);
    const forged = await execute({ ...second, bindingToken: forgedToken });
    expect(forged.code).toBe(4100);
    expect(forged.cause.cause).toBeInstanceOf(Error);
    clock += 6 * 60_000;
    const expired = await execute(second);
    expect(expired).toMatchObject({
      code: -32002,
      cause: { code: "SIGNING_REQUEST_EXPIRED" },
    });

    for (const { cause } of [
      down,
      replayed,
      badSignature,
      altered,
      otherOperation,
      forged,
      expired,
    ]) {
      let depth = 0;
      for (
        let next: unknown = cause;
        next !== undefined;
        next = (next as Error).cause
      ) {
        depth += 1;
        expect(depth).toBeLessThan(5);
        const text = inspect(next, { depth: 10, maxStringLength: Infinity });
        for (const leak of leaks) expect(text).not.toContain(leak);
      }
    }
  });

  it("ignores an onError that throws or rejects", async () => {
    const throwing = await setup({
      onError: () => {
        throw new Error("logger down");
      },
    });
    expect(
      (
        await throwing.server.handle(
          post(ledgerEndBody(throwing.key), { token: "nobody" }),
        )
      ).status,
    ).toBe(401);
    const rejecting = await setup({
      onError: (() =>
        Promise.reject(new Error("logger down"))) as unknown as () => void,
    });
    expect(
      (
        await rejecting.server.handle(
          post(ledgerEndBody(rejecting.key), { token: "nobody" }),
        )
      ).status,
    ).toBe(401);
  });
});

describe("createCantonPrivyServer hashingSchemeVersion", () => {
  it("prepares under V3 by default, with the operation's expiry as maxRecordTime", async () => {
    const { key, ledger, server } = await setup({ writes: () => true });
    const response = await server.handle(post(prepareBody(key)));
    expect(response.status).toBe(200);
    const input = ledger.prepareSubmission.mock.calls[0]![0];
    expect(input.hashingSchemeVersion).toBe("HASHING_SCHEME_VERSION_V3");
    expect(input.maxRecordTime).toMatch(/^\d{4}-\d{2}-\d{2}T.*Z$/u);
    const { result } = (await bodyOf(response)) as {
      result: { expiresAt: string };
    };
    expect(input.maxRecordTime).toBe(result.expiresAt);

    // V2 on request, with no maxRecordTime.
    const v2 = await setup({
      writes: () => true,
      keys: [key],
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect((await v2.server.handle(post(prepareBody(key)))).status).toBe(200);
    const v2Input = v2.ledger.prepareSubmission.mock.calls[0]![0];
    expect(v2Input.hashingSchemeVersion).toBe("HASHING_SCHEME_VERSION_V2");
    expect("maxRecordTime" in v2Input).toBe(false);
  });

  it("passes V3 to the ledger port, which posts it and maxRecordTime to the participant", async () => {
    const key = await createEd25519Key();
    const posts: { path: string; body: Record<string, unknown> }[] = [];
    const ledgerApi: TestLedgerApi = async (request) => {
      if (request.method === "get") return {};
      const body = request.body as Record<string, unknown>;
      posts.push({ path: request.path, body });
      // A participant: the transaction it prepares, under the requested scheme, carrying the requested bound.
      const built = await buildPreparedTransaction({
        partyId: (body["actAs"] as string[])[0]!,
        commandId: body["commandId"] as string,
        synchronizerId: body["synchronizerId"] as string,
        scheme: body["hashingSchemeVersion"] as
          "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3",
        ...(typeof body["maxRecordTime"] === "string"
          ? { maxRecordTime: body["maxRecordTime"] }
          : {}),
      });
      return {
        preparedTransaction: built.preparedTransaction,
        preparedTransactionHash: bytesToBase64(
          fromHex(built.preparedTransactionHashHex),
        ),
        hashingSchemeVersion: built.hashingSchemeVersion,
      };
    };
    const { server } = await setup({
      keys: [key],
      writes: () => true,
      ledgerApi,
      userId: "app-user",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    const response = await server.handle(post(prepareBody(key)));
    expect(response.status).toBe(200);
    expect(posts).toHaveLength(1);
    expect(posts[0]!.path).toBe("/v2/interactive-submission/prepare");
    expect(posts[0]!.body).toMatchObject({
      actAs: [key.partyId],
      readAs: [],
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    const { result } = (await bodyOf(response)) as {
      result: { expiresAt: string };
    };
    expect(posts[0]!.body["maxRecordTime"]).toBe(result.expiresAt);
  });
});

describe("createCantonPrivyServer construction", () => {
  const base = {
    audience: AUDIENCE,
    networkId: "canton:devnet",
    secret: SECRET,
    synchronizerId: SYNCHRONIZER,
    authenticate: async () => null,
    policy: { writes: () => false, account: async () => null },
  };
  const ledgerApi: CantonLedgerApi = {
    request: async () => ({}),
  };

  it("requires ledgerApi or a ledger port", async () => {
    await expect(createCantonPrivyServer(base as never)).rejects.toThrowError(
      /ledgerApi is required/u,
    );
    // The participant user and identity provider go with ledgerApi only.
    for (const withoutLedgerApi of [
      { userId: "u" },
      { identityProviderId: "idp" },
      { ledger: createTestLedger(), userId: "u" },
      { ledger: createTestLedger(), partyListing: { maxPages: 20 } },
    ]) {
      await expect(
        createCantonPrivyServer({ ...base, ...withoutLedgerApi } as never),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringMatching(/go with ledgerApi/u),
      });
    }
  });

  it("builds both ports over ledgerApi as userId, and refuses a ledgerApi nothing would use", async () => {
    await expect(
      // @ts-expect-error ledgerApi needs userId.
      createCantonPrivyServer({ ...base, ledgerApi }),
    ).rejects.toThrowError(/userId is invalid/u);
    await expect(
      createCantonPrivyServer({ ...base, ledgerApi: {} as never, userId: "u" }),
    ).rejects.toThrowError(/ledgerApi must have a request method/u);
    await expect(
      createCantonPrivyServer({
        ...base,
        ledgerApi,
        userId: "u",
        identityProviderId: " idp",
      }),
    ).rejects.toThrowError(/identityProviderId is invalid/u);
    await expect(
      // @ts-expect-error ledgerApi with both ports would serve nothing.
      createCantonPrivyServer({
        ...base,
        ledgerApi,
        userId: "u",
        ledger: createTestLedger(),
        parties: createTestPartyLedger(),
      }),
    ).rejects.toThrowError(/ledgerApi is not used/u);
    const caller = { subject: "s" };
    const get = () =>
      new Request(URL_, {
        method: "GET",
        headers: { authorization: "Bearer s" },
      });
    const on = await createCantonPrivyServer({
      ...base,
      authenticate: async () => caller,
      ledgerApi,
      userId: "app-user",
    });
    expect(await (await on.handle(get())).json()).toMatchObject({
      onboarding: true,
    });
    // One port replaced, the other built over ledgerApi.
    const replaced = await createCantonPrivyServer({
      ...base,
      authenticate: async () => caller,
      ledgerApi,
      userId: "app-user",
      ledger: createTestLedger(),
    });
    expect(await (await replaced.handle(get())).json()).toMatchObject({
      onboarding: true,
    });
    const off = await createCantonPrivyServer({
      ...base,
      authenticate: async () => caller,
      ledgerApi,
      userId: "app-user",
      parties: false,
    });
    expect(await (await off.handle(get())).json()).toMatchObject({
      onboarding: false,
    });
  });

  it("bounds the built-in party listing with partyListing", async () => {
    const key = await createEd25519Key();
    /** A participant with three parties, listed over as many pages as `pageSize` asks for. */
    const listing = async (
      partyListing?: CantonPrivyPartyListingOptions,
      requests: unknown[] = [],
    ) => {
      const parties = ["a", "b", "c"].map((hint) => ({
        party: `${hint}::${key.fingerprint}`,
        isLocal: true,
      }));
      const server = await createCantonPrivyServer<{ subject: string }>({
        ...base,
        policy: {
          ...base.policy,
          account: async (_caller, claimed) => claimed,
        },
        userId: "app-user",
        ledgerApi: {
          request: async ({ params }) => {
            const query = params.query as {
              pageSize: number;
              pageToken?: string;
            };
            requests.push(query);
            const from = Number(query.pageToken ?? "0");
            const next = from + query.pageSize;
            return {
              partyDetails: parties.slice(from, next),
              nextPageToken: next < parties.length ? String(next) : "",
            };
          },
        },
        ...(partyListing !== undefined ? { partyListing } : {}),
      });
      const list = () =>
        server.call(
          envelope("listParties", accountOf(key), {}) as CantonPrivyRpcRequest,
          { subject: "s" },
        );
      const { body } = await list();
      await list();
      return (body as { result: { parties: unknown[]; complete: boolean } })
        .result;
    };
    const defaults: unknown[] = [];
    await expect(listing(undefined, defaults)).resolves.toMatchObject({
      complete: true,
    });
    // One page of 1,000, cached for the second listing.
    expect(defaults).toEqual([{ pageSize: 1_000 }]);
    const cut = await listing({ pageSize: 1, maxPages: 2 });
    expect(cut.complete).toBe(false);
    expect(cut.parties).toHaveLength(2);
    const uncached: unknown[] = [];
    await expect(
      listing({ pageSize: 1, maxPages: 3, cacheMs: 0 }, uncached),
    ).resolves.toMatchObject({ complete: true });
    expect(uncached).toHaveLength(6);
  });

  it("refuses an invalid partyListing, and one the app's own party port would ignore", async () => {
    const shape =
      "partyListing takes { pageSize?, maxPages?, timeoutMs?, cacheMs? }.";
    for (const [partyListing, message] of [
      [null, shape],
      [[], shape],
      [20, shape],
      [{ listMaxPages: 20 }, shape],
      [
        { pageSize: 0 },
        "partyListing.pageSize must be an integer from 1 to 10000.",
      ],
      [
        { maxPages: 1_001 },
        "partyListing.maxPages must be an integer from 1 to 1000.",
      ],
      [
        { timeoutMs: 99 },
        "partyListing.timeoutMs must be an integer from 100 to 120000.",
      ],
      [
        { cacheMs: 1.5 },
        "partyListing.cacheMs must be an integer from 0 to 600000.",
      ],
    ] as const) {
      await expect(
        createCantonPrivyServer({
          ...base,
          ledgerApi,
          userId: "u",
          partyListing: partyListing as never,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST", message });
    }
    for (const parties of [createTestPartyLedger(), false] as const) {
      await expect(
        createCantonPrivyServer({
          ...base,
          ledgerApi,
          userId: "u",
          parties,
          partyListing: { maxPages: 20 },
        }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message:
          "partyListing bounds the built-in party port: leave it out when parties is given.",
      });
    }
  });

  it("refuses a hashingSchemeVersion other than V2, V3 or V4", async () => {
    for (const hashingSchemeVersion of [
      "HASHING_SCHEME_VERSION_V5",
      "V3",
      "",
      null,
    ]) {
      await expect(
        createCantonPrivyServer({
          ...base,
          ledger: createTestLedger(),
          hashingSchemeVersion: hashingSchemeVersion as never,
        }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message:
          "hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2, HASHING_SCHEME_VERSION_V3 or HASHING_SCHEME_VERSION_V4.",
      });
    }
  });

  it("keeps onboarding off without a party port, and serves onboarding from the app's own party port", async () => {
    const caller = { subject: "s" };
    const off = await createCantonPrivyServer({
      ...base,
      authenticate: async () => caller,
      ledger: createTestLedger(),
    });
    const get = new Request(URL_, {
      method: "GET",
      headers: { authorization: "Bearer s" },
    });
    expect(await (await off.handle(get)).json()).toMatchObject({
      onboarding: false,
    });

    // The app's own party port serves onboarding; the participant is never asked.
    const key = await createEd25519Key();
    const calls: string[] = [];
    const untouched: TestLedgerApi = (request) => {
      calls.push(`${request.method.toUpperCase()} ${request.path}`);
      throw new Error(`unexpected ${request.method.toUpperCase()}`);
    };
    const partyLedger = createTestPartyLedger();
    const { server } = await setup({
      keys: [key],
      writes: () => true,
      ledgerApi: untouched,
      userId: "app-user",
      parties: partyLedger,
    });
    const backend = createCantonPrivyFetchTransport({
      url: URL_,
      getHeaders: () => ({ authorization: "Bearer user-1" }),
      fetch: async (url, init) => server.handle(new Request(url, init)),
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: {
          kind: "user" as const,
          privyWallet: privyCantonWallet(key),
          signRawHash: signRawHashWith(key),
          appConfirm: async () => true,
        },
        audience: AUDIENCE,
        transport: backend,
      }),
    ).resolves.toMatchObject({ outcome: "created" });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    expect(calls).toEqual([]);
  });

  it("refuses a bad network, authenticate, limits, ttlMs, and a party port that is not one", async () => {
    const ledger = createTestLedger();
    const withLedger = { ...base, ledger };
    for (const options of [
      { ...withLedger, networkId: "devnet" },
      { ...withLedger, authenticate: "nope" as never },
      { ...withLedger, limits: { readsPerMinute: 0 } },
      { ...withLedger, limits: { writesPerMinute: 1.5 } },
      { ...withLedger, limits: { maxBodyBytes: 17 * 1024 * 1024 } },
      { ...withLedger, limits: { limiter: {} as never } },
      // The prepared-operation lifetime: at most 24 hours, and positive.
      { ...withLedger, ttlMs: 25 * 60 * 60_000 },
      { ...withLedger, ttlMs: 24 * 60 * 60_000 + 1 },
      { ...withLedger, ttlMs: 0 },
      { ...withLedger, parties: {} as never },
    ]) {
      await expect(createCantonPrivyServer(options)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
    await expect(
      createCantonPrivyServer({ ...withLedger, ttlMs: 25 * 60 * 60_000 }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message:
        "ttlMs must be a whole number of milliseconds from 1 second to 24 hours.",
    });
    // At the ceiling it builds.
    await expect(
      createCantonPrivyServer({ ...withLedger, ttlMs: 24 * 60 * 60_000 }),
    ).resolves.toBeDefined();
  });
});

describe("createCantonPrivyServer caller, call and serverWallet", () => {
  const callerOf = (key: TestKey): Caller => ({
    subject: "user-1",
    identity: identityFor(key),
    app: { tier: "gold" },
  });

  it("skips authenticate when handle is given a caller, and refuses a caller it cannot name", async () => {
    const { server, authenticate, key } = await setup();
    const answered = await server.handle(
      post(ledgerEndBody(key), { token: "nobody" }),
      { caller: callerOf(key) },
    );
    expect(answered.status).toBe(200);
    expect(authenticate).not.toHaveBeenCalled();
    const unnamed = await server.handle(post(ledgerEndBody(key)), {
      caller: { ...callerOf(key), subject: "" },
    });
    expect(unnamed.status).toBe(401);
    expect(await bodyOf(unnamed)).toMatchObject({
      error: { code: 4100, data: { submitted: false } },
    });
  });

  it("answers 401 without authenticate, unless handle is given a caller", async () => {
    const key = await createEd25519Key();
    const server = await createCantonPrivyServer<Caller>({
      ledger: createTestLedger(),
      audience: AUDIENCE,
      networkId: "canton:devnet",
      secret: SECRET,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => false,
        account: async (_caller, claimed) => claimed,
      },
    });
    expect((await server.handle(post(ledgerEndBody(key)))).status).toBe(401);
    expect(
      (
        await server.handle(post(ledgerEndBody(key)), {
          caller: callerOf(key),
        })
      ).status,
    ).toBe(200);
  });

  it("answers a rate limit with retryAfterMs", async () => {
    const { server, key } = await setup({
      limits: { limiter: { consume: () => false } },
    });
    const response = await server.handle(post(ledgerEndBody(key)));
    expect(response.status).toBe(429);
    expect(await bodyOf(response)).toMatchObject({
      error: {
        code: -32005,
        data: {
          category: "rate-limited",
          retryAfterMs: 60_000,
          submitted: false,
        },
      },
    });
  });

  it("call runs the same RPC without HTTP: the writes gate, the operations a caller may send, then the backend", async () => {
    const writes = vi.fn(() => false);
    const { server, key, ledger } = await setup({ writes });
    const caller = callerOf(key);
    const asBody = (body: unknown) => body as CantonPrivyRpcRequest;
    await expect(
      server.call(asBody(ledgerEndBody(key)), caller),
    ).resolves.toEqual({ status: 200, body: { result: { offset: 5 } } });
    await expect(
      server.call(asBody(prepareBody(key)), caller),
    ).resolves.toMatchObject({
      status: 400,
      body: {
        error: {
          code: -32000,
          data: { category: "not-allowed", submitted: false },
        },
      },
    });
    expect(writes).toHaveBeenCalledWith(caller, "prepare");
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    // organizationAction is the organization facade's alone.
    await expect(
      server.call(
        asBody(envelope("organizationAction", accountOf(key), {})),
        caller,
      ),
    ).resolves.toMatchObject({
      status: 404,
      body: { error: { code: -32601, data: { submitted: false } } },
    });
  });

  it("serverWallet needs the privy option and takes the spec without an adapter", async () => {
    const { server } = await setup();
    const spec = {
      resourceKey: "devnet/app/user-1",
      displayName: "User 1 Canton wallet",
      policy: allowAllPolicy(),
      auth: { subject: "user-1", identity: null, app: { tier: "gold" } },
    };
    expect(() => server.serverWallet(spec)).toThrow(
      expect.objectContaining({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringContaining("privy") as unknown,
      }) as Error,
    );
  });

  it("serverWallet onboards and transacts in process, asking the policy but not writes, and throws only CantonPrivyError", async () => {
    const key = await createEd25519Key("treasury");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: false,
    });
    const writes = vi.fn(() => false);
    const account = vi.fn(async (caller: Caller, claimed: Cip103Account) =>
      caller.subject === "treasury-job" ? claimed : null,
    );
    const { server, ledger } = await setup({
      keys: [key],
      writes,
      account,
      // The adapter names the app's key (privyServerWallets does); the spec never carries it.
      privy: { ...adapter, appAuthorizationKey: async () => authorizationKey },
    });
    const job: Caller = {
      subject: "treasury-job",
      identity: null,
      app: { tier: "gold" },
    };
    const spec = {
      resourceKey: "devnet/app/treasury",
      displayName: "Treasury",
      policy: allowAllPolicy(),
    };
    const wallet = server.serverWallet({ ...spec, auth: job });
    const onboarded = await wallet.onboard({
      create: true,
      partyHint: "treasury",
    });
    expect(onboarded).toMatchObject({
      partyId: key.partyId.replace(/^[^:]+/u, "treasury"),
      outcome: "created",
    });
    const provider = await wallet.provider({ partyId: onboarded.partyId });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: (prepareBody(key).params as { commands: Cip103Command[] })
            .commands,
        },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    expect(writes).not.toHaveBeenCalled();
    expect(account).toHaveBeenCalledWith(
      job,
      expect.objectContaining({ partyId: onboarded.partyId }),
      "prepare",
    );

    // A backend refusal reaches the app as the SDK's error.
    const refused = await server
      .serverWallet({ ...spec, auth: { ...job, subject: "someone-else" } })
      .onboard({ partyHint: "treasury" })
      .catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CantonPrivyError);
    expect(refused).toMatchObject({
      code: "POLICY_DENIED",
      rpcCode: 4100,
      outcome: "not-submitted",
    });
  });
});
