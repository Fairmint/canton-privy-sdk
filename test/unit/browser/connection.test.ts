/**
 * The browser facade (`connectCantonPrivy`, `userWallet`) over the real server route in memory, and the session's
 * one-call setup (`connect`), silent recovery (`restore`), live provider and asynchronous storage.
 */
import { describe, expect, it, vi } from "vitest";

import {
  connectCantonPrivy,
  createCantonPrivySession,
  userWallet,
  type CantonPrivyHookState,
  type CantonPrivyStorageLike,
  type PrivyCantonBrowserWallet,
} from "../../../src/browser.js";
import { CantonPrivyError } from "../../../src/index.js";
import {
  CONNECT_LOGIN_SETTLE_MS,
  CONNECT_LOGIN_WAIT_MS,
} from "../../../src/browser/session/helpers.js";
import { wasAbortedBeforeDispatch } from "../../../src/provider/seam.js";
import {
  AUDIENCE,
  NETWORK_ID,
  createEd25519Key,
  createTestBackend,
  createTestPartyLedger,
  privyCantonWallet,
  signRawHashWith,
  type TestKey,
} from "../../support/index.js";

const URL = "https://app.example/api/canton";

/** The app's route in memory: `server.handle` behind a fetch, recording each request. */
async function route(
  options: {
    readonly existing?: readonly string[];
    readonly ttlMs?: number;
  } = {},
) {
  const partyLedger = createTestPartyLedger({
    existing: options.existing ?? [],
  });
  const { server } = await createTestBackend({
    partyLedger,
    ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
  });
  const requests: { method: string; headers: Headers }[] = [];
  const fetch = vi.fn(
    async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      requests.push({ method: request.method, headers: request.headers });
      return server.handle(request, {
        caller: { type: "session", subject: "alice" } as never,
      });
    },
  );
  return {
    fetch: fetch as unknown as typeof globalThis.fetch,
    requests,
    partyLedger,
  };
}

function user(key: TestKey, id = "did:privy:alice") {
  return {
    id,
    linkedAccounts: [{ ...privyCantonWallet(key), id: "wallet-1" }],
  };
}

/** An AsyncStorage-like store: every method answers with a promise, a tick later. */
function asyncStorage(initial: Record<string, string> = {}) {
  const data = new Map(Object.entries(initial));
  const tick = () => new Promise((resolve) => setTimeout(resolve, 1));
  const storage: CantonPrivyStorageLike = {
    getItem: async (key) => {
      await tick();
      return data.get(key) ?? null;
    },
    setItem: async (key, value) => {
      await tick();
      data.set(key, value);
    },
    removeItem: async (key) => {
      await tick();
      data.delete(key);
    },
  };
  return { storage, data };
}

describe("connectCantonPrivy: config", () => {
  it("issues the route's GET with the app's headers and caches the answer", async () => {
    const { fetch, requests } = await route();
    const getHeaders = vi.fn(async () => ({ authorization: "Bearer token" }));
    const canton = connectCantonPrivy({ url: URL, getHeaders, fetch });
    const config = await canton.config();
    expect(config).toEqual({
      protocol: "canton-privy-rpc",
      version: 1,
      audience: AUDIENCE,
      networkId: NETWORK_ID,
      onboarding: true,
    });
    expect(Object.isFrozen(config)).toBe(true);
    expect(requests).toHaveLength(1);
    expect(requests[0]!.method).toBe("GET");
    expect(requests[0]!.headers.get("authorization")).toBe("Bearer token");
    expect(await canton.config()).toBe(config);
    expect(requests).toHaveLength(1);
    expect(canton.url).toBe(URL);
  });

  it("ignores a config field it does not know, so a newer server can announce one", async () => {
    const known = {
      protocol: "canton-privy-rpc",
      version: 1,
      audience: "a",
      networkId: "canton:devnet",
      onboarding: true,
    };
    const canton = connectCantonPrivy({
      url: URL,
      fetch: async () => Response.json({ ...known, features: ["later"] }),
    });
    await expect(canton.config()).resolves.toEqual(known);
  });

  it("refuses an unreachable, refusing or foreign route, and reads again after a failure", async () => {
    const answers: (() => Response | Promise<Response>)[] = [
      () => Promise.reject(new TypeError("offline")),
      () => new Response("{}", { status: 401 }),
      () =>
        Response.json({
          protocol: "canton-privy-cip103",
          version: 1,
          audience: "a",
          networkId: "canton:devnet",
          onboarding: false,
        }),
      () => Response.json({ protocol: "canton-privy-rpc", version: 2 }),
      () => new Response("not json"),
      () =>
        Response.json({
          protocol: "canton-privy-rpc",
          version: 1,
          audience: "",
          networkId: "canton:devnet",
          onboarding: false,
        }),
      () =>
        Response.json({
          protocol: "canton-privy-rpc",
          version: 1,
          audience: "a",
          networkId: "canton:devnet",
          onboarding: true,
        }),
    ];
    const fetch = vi.fn(async () => answers.shift()!());
    const canton = connectCantonPrivy({ url: URL, fetch });
    await expect(canton.config()).rejects.toMatchObject({
      code: "TRANSPORT_FAILED",
      outcome: "not-submitted",
      retryable: true,
    });
    await expect(canton.config()).rejects.toMatchObject({
      code: "BACKEND_REFUSED",
      outcome: "not-submitted",
      safeContext: { status: 401 },
    });
    for (let i = 0; i < 4; i += 1) {
      await expect(canton.config()).rejects.toMatchObject({
        code: "TRANSPORT_INVALID_RESPONSE",
        category: "schema",
        outcome: "not-submitted",
      });
    }
    await expect(canton.config()).resolves.toMatchObject({ onboarding: true });
    expect(fetch).toHaveBeenCalledTimes(7);
  });

  it("says what a refused config GET means for each HTTP status", async () => {
    const refused = async (response: Response): Promise<unknown> =>
      connectCantonPrivy({ url: URL, fetch: async () => response })
        .config()
        .catch((error: unknown) => error);
    const signedOut = await refused(
      Response.json(
        { error: { code: 4100, message: "Not signed in." } },
        { status: 401 },
      ),
    );
    expect(signedOut).toMatchObject({
      code: "BACKEND_REFUSED",
      category: "identity",
      rpcCode: 4100,
      outcome: "not-submitted",
      retryable: false,
      safeContext: { status: 401 },
      message: expect.stringMatching(
        /did not accept the caller \(HTTP 401\).*getHeaders/u,
      ) as unknown,
    });
    for (const status of [404, 405]) {
      const missing = await refused(
        // A gateway's own JSON error is not the backend's code.
        status === 404
          ? Response.json({ error: { code: 404 } }, { status })
          : new Response("<html>Not found</html>", { status }),
      );
      expect(missing).toMatchObject({
        code: "BACKEND_REFUSED",
        safeContext: { status },
        message: expect.stringMatching(
          /No canton-privy-rpc route .*mount server\.handle/u,
        ) as unknown,
      });
      expect(missing).not.toHaveProperty("rpcCode");
    }
    for (const [status, category, retryable] of [
      [500, "unavailable", true],
      [429, "rate-limited", true],
      [403, "unknown", false],
    ] as const) {
      await expect(
        refused(new Response("oops", { status })),
      ).resolves.toMatchObject({
        code: "BACKEND_REFUSED",
        category,
        retryable,
        safeContext: { status },
        message: `The Canton backend did not give its config (HTTP ${String(status)}).`,
      });
    }
    // A single-page app's fallback answers its HTML page with 200.
    await expect(refused(new Response("<html></html>"))).resolves.toMatchObject(
      {
        code: "TRANSPORT_INVALID_RESPONSE",
        message: expect.stringMatching(
          /not JSON.*check that the URL/u,
        ) as unknown,
      },
    );
  });

  it("names a getHeaders that throws, with what threw as the cause", async () => {
    const thrown = new TypeError("getAccessToken is not a function");
    const fetch = vi.fn(async () => new Response("{}"));
    const error: unknown = await connectCantonPrivy({
      url: URL,
      fetch,
      getHeaders: () => {
        throw thrown;
      },
    })
      .config()
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "TRANSPORT_FAILED",
      outcome: "not-submitted",
      message: "getHeaders failed; nothing was sent.",
    });
    expect((error as Error).cause).toBe(thrown);
    expect(fetch).not.toHaveBeenCalled();
  });

  /** What a timed-out call surfaces as, GET or POST: the transport's -32603 read through `toCantonPrivyError`. */
  const TIMEOUT = {
    code: "TRANSPORT_FAILED",
    phase: "backend",
    message: "The Canton backend did not answer in time.",
    rpcCode: -32603,
    outcome: "not-submitted",
    category: "timeout",
    retryable: true,
    safeContext: { transport: "timeout", submitted: false },
  };

  it("bounds the GET with timeoutMs, aborting it, and reads again after a timeout", async () => {
    vi.useFakeTimers();
    try {
      const signals: (AbortSignal | undefined)[] = [];
      // A route that never answers and ignores its signal: only the deadline ends the read.
      const fetch = vi.fn(async (_input: unknown, init?: RequestInit) => {
        signals.push(init?.signal ?? undefined);
        return new Promise<Response>(() => undefined);
      });
      const canton = connectCantonPrivy({
        url: URL,
        fetch: fetch as unknown as typeof globalThis.fetch,
        timeoutMs: 50,
      });
      const pending = canton.config();
      const settled = expect(pending).rejects.toMatchObject(TIMEOUT);
      await vi.advanceTimersByTimeAsync(50);
      await settled;
      expect(signals[0]?.aborted).toBe(true);
      // The failed read is not cached.
      void canton.config().catch(() => undefined);
      await vi.advanceTimersByTimeAsync(0);
      expect(fetch).toHaveBeenCalledTimes(2);
      await vi.advanceTimersByTimeAsync(50);
    } finally {
      vi.useRealTimers();
    }
  });

  it("bounds a body read that outlives timeoutMs", async () => {
    vi.useFakeTimers();
    try {
      const response = new Response("{}");
      vi.spyOn(response, "json").mockReturnValue(new Promise(() => undefined));
      const fetch = vi.fn(async () => response);
      const canton = connectCantonPrivy({ url: URL, fetch, timeoutMs: 50 });
      const settled = expect(canton.config()).rejects.toMatchObject(TIMEOUT);
      await vi.advanceTimersByTimeAsync(50);
      await settled;
    } finally {
      vi.useRealTimers();
    }
  });

  it("a GET timeout and a POST timeout reach onboard() as the same error", async () => {
    /** Every field an app reads, and the wire error it wraps. */
    const shape = (error: unknown) => {
      const e = error as CantonPrivyError & { cause?: unknown };
      const cause = e.cause as
        { name?: unknown; code?: unknown; data?: unknown } | undefined;
      return {
        name: e.name,
        code: e.code,
        phase: e.phase,
        message: e.message,
        rpcCode: e.rpcCode,
        outcome: e.outcome,
        category: e.category,
        retryable: e.retryable,
        safeContext: e.safeContext,
        cause: { name: cause?.name, code: cause?.code, data: cause?.data },
      };
    };
    const key = await createEd25519Key();
    const wallet = userWallet({
      user: user(key),
      signRawHash: signRawHashWith(key),
      confirm: async () => true,
    });
    const timedOut = async (
      hang: (method: string) => boolean,
    ): Promise<unknown> => {
      const { fetch: real } = await route();
      const fetch = vi.fn(
        async (input: string | URL | Request, init?: RequestInit) =>
          hang(init?.method ?? "GET")
            ? new Promise<Response>(() => undefined)
            : real(input, init),
      );
      const canton = connectCantonPrivy({
        url: URL,
        fetch: fetch as unknown as typeof globalThis.fetch,
        timeoutMs: 50,
      });
      vi.useFakeTimers();
      try {
        const caught = canton.onboard(wallet).then(
          () => undefined,
          (error: unknown) => error,
        );
        await vi.advanceTimersByTimeAsync(50);
        await vi.advanceTimersByTimeAsync(50);
        expect(fetch.mock.calls.at(-1)?.[1]?.method).toBe(
          hang("GET") ? "GET" : "POST",
        );
        return await caught;
      } finally {
        vi.useRealTimers();
      }
    };
    const get = await timedOut((method) => method === "GET");
    const post = await timedOut((method) => method === "POST");
    expect(get).toBeInstanceOf(CantonPrivyError);
    expect(post).toBeInstanceOf(CantonPrivyError);
    expect(shape(get)).toEqual(shape(post));
    expect(shape(get)).toMatchObject(TIMEOUT);
  });

  it("concurrent callers share one read; each signal ends only its own wait", async () => {
    let answer: (response: Response) => void = () => undefined;
    const fetch = vi.fn(
      (_input: unknown, init?: RequestInit) =>
        new Promise<Response>((resolve, reject) => {
          answer = resolve;
          init?.signal?.addEventListener("abort", () =>
            reject(new DOMException("aborted", "AbortError")),
          );
        }),
    );
    const canton = connectCantonPrivy({
      url: URL,
      fetch: fetch as unknown as typeof globalThis.fetch,
      timeoutMs: 60_000,
    });
    const first = new AbortController();
    const second = new AbortController();
    const a = canton.config({ signal: first.signal });
    const b = canton.config({ signal: second.signal });
    const c = canton.config();
    await vi.waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
    first.abort();
    await expect(a).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      phase: "transport",
    });
    expect(wasAbortedBeforeDispatch(await a.catch((e: unknown) => e))).toBe(
      true,
    );
    // The first caller's abort reached neither the shared read nor the other callers.
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(false);
    answer(
      Response.json({
        protocol: "canton-privy-rpc",
        version: 1,
        audience: "a",
        networkId: "canton:devnet",
        onboarding: true,
      }),
    );
    const config = await b;
    expect(config).toMatchObject({ audience: "a" });
    expect(await c).toBe(config);
    second.abort();
    expect(await canton.config({ signal: new AbortController().signal })).toBe(
      config,
    );
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("onboard and connect end their own wait on abort; the shared read goes on", async () => {
    const fetch = vi.fn(() => new Promise<Response>(() => undefined));
    const canton = connectCantonPrivy({
      url: URL,
      fetch: fetch as unknown as typeof globalThis.fetch,
    });
    const key = await createEd25519Key();
    const wallet = userWallet({
      user: user(key),
      signRawHash: signRawHashWith(key),
      confirm: async () => true,
    });
    for (const call of [
      (signal: AbortSignal) => canton.onboard(wallet, { signal }),
      (signal: AbortSignal) =>
        canton.connect(wallet, {
          partyId: `wallet::${key.fingerprint}`,
          signal,
        }),
    ]) {
      const controller = new AbortController();
      const pending = call(controller.signal);
      await vi.waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
      controller.abort();
      await expect(pending).rejects.toMatchObject({
        code: "SIGNING_ABORTED",
        outcome: "not-submitted",
      });
    }
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("a caller already aborted reads nothing and fails as an aborted POST does", async () => {
    const getHeaders = vi.fn(async () => ({}));
    const fetch = vi.fn(async () => new Response("{}"));
    const canton = connectCantonPrivy({ url: URL, getHeaders, fetch });
    const controller = new AbortController();
    controller.abort();
    const get = await canton
      .config({ signal: controller.signal })
      .catch((error: unknown) => error);
    const post = await canton.transport
      .call("listParties" as never, {} as never, {} as never, {
        signal: controller.signal,
      })
      .catch((error: unknown) => error);
    const fields = (error: unknown) => {
      const e = error as CantonPrivyError;
      return {
        name: e.name,
        code: e.code,
        phase: e.phase,
        message: e.message,
        outcome: e.outcome,
        category: e.category,
        retryable: e.retryable,
        beforeDispatch: wasAbortedBeforeDispatch(error),
      };
    };
    expect(fields(get)).toEqual(fields(post));
    expect(fields(get)).toMatchObject({
      code: "SIGNING_ABORTED",
      phase: "transport",
      beforeDispatch: true,
    });
    expect(getHeaders).not.toHaveBeenCalled();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("bounds a getHeaders that never settles", async () => {
    vi.useFakeTimers();
    try {
      const getHeaders = vi.fn(
        () => new Promise<Record<string, string>>(() => undefined),
      );
      const fetch = vi.fn(async () => new Response("{}"));
      const canton = connectCantonPrivy({
        url: URL,
        getHeaders,
        fetch,
        timeoutMs: 50,
      });
      const settled = expect(canton.config()).rejects.toMatchObject(TIMEOUT);
      await vi.advanceTimersByTimeAsync(50);
      await settled;
      expect(fetch).not.toHaveBeenCalled();
      // Without a deadline, the caller's own signal ends its wait.
      const unbounded = connectCantonPrivy({ url: URL, getHeaders, fetch });
      const controller = new AbortController();
      const pending = unbounded.config({ signal: controller.signal });
      controller.abort();
      await expect(pending).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
      expect(fetch).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("refuses options without a url", () => {
    expect(() => connectCantonPrivy({} as never)).toThrow(CantonPrivyError);
  });
});

describe("connectCantonPrivy: the browser flow", () => {
  it("onboards the wallet's party and connects its provider in four lines", async () => {
    const key = await createEd25519Key();
    const { fetch } = await route();
    const confirm = vi.fn(async () => true);

    const canton = connectCantonPrivy({ url: URL, fetch });
    const wallet = userWallet({
      user: user(key),
      signRawHash: signRawHashWith(key),
      confirm,
    });
    const { partyId } = await canton.onboard(wallet, { partyHint: "alice" });
    const provider = await canton.connect(wallet, { partyId });

    expect(partyId).toBe(`alice::${key.fingerprint}`);
    expect(wallet.walletId).toBe("wallet-1");
    expect(confirm).toHaveBeenCalledTimes(1);
    await expect(
      provider.request({ method: "connect" }),
    ).resolves.toMatchObject({ isConnected: true });
    await expect(
      provider.request({ method: "getPrimaryAccount" }),
    ).resolves.toMatchObject({ partyId, networkId: NETWORK_ID });

    await expect(
      canton.listParties(wallet, { hintBase: "shop" }),
    ).resolves.toEqual({
      parties: [
        expect.objectContaining({
          partyId,
          partyHint: "alice",
          hostedHere: true,
        }),
      ],
      complete: true,
      suggestedHint: "shop",
    });
    // The party exists: onboarding again recovers it with no approval.
    await expect(canton.onboard(wallet)).resolves.toMatchObject({
      partyId,
      recovered: true,
    });
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it("onboards and connects against a longer server ttlMs with maxPreparedTtlMs, and names the option without it", async () => {
    const key = await createEd25519Key();
    const ttlMs = 15 * 60_000;
    const { fetch } = await route({ ttlMs });
    const confirm = vi.fn(async () => true);
    const canton = connectCantonPrivy({ url: URL, fetch });
    const wallet = userWallet({
      user: user(key),
      signRawHash: signRawHashWith(key),
      confirm,
    });
    await expect(
      canton.onboard(wallet, { partyHint: "alice" }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
      message: expect.stringMatching(
        /maxPreparedTtlMs \(300000 ms\)/u,
      ) as unknown,
    });
    for (const maxPreparedTtlMs of [0, 24 * 60 * 60_000 + 1]) {
      await expect(
        canton.onboard(wallet, { partyHint: "alice", maxPreparedTtlMs }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message:
          "maxPreparedTtlMs must be a whole number of milliseconds from 1 ms to 24 hours.",
      });
    }
    expect(confirm).not.toHaveBeenCalled();
    await expect(
      canton.onboard(wallet, { partyHint: "alice", maxPreparedTtlMs: ttlMs }),
    ).resolves.toMatchObject({ outcome: "created" });
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it("throws NO_CANTON_WALLET before anything reaches the route", async () => {
    const { fetch } = await route();
    connectCantonPrivy({ url: URL, fetch });
    expect(() =>
      userWallet({
        user: { linkedAccounts: [{ type: "email" }] },
        signRawHash: vi.fn(),
        confirm: vi.fn(),
      }),
    ).toThrow(expect.objectContaining({ code: "NO_CANTON_WALLET" }));
    expect(fetch).not.toHaveBeenCalled();
  });
});

/** A session over the route, with Privy's hook state pushed by the test. */
async function sessionOver(options: {
  readonly key: TestKey;
  readonly existing?: readonly string[];
  readonly storage?: CantonPrivyStorageLike | null;
}) {
  const { fetch } = await route(
    options.existing ? { existing: options.existing } : {},
  );
  const canton = connectCantonPrivy({ url: URL, fetch });
  const confirm = vi.fn(async () => true);
  const session = createCantonPrivySession({
    transport: () => canton.transport,
    loadContext: async () => canton.config(),
    confirm,
    storage: options.storage ?? null,
  });
  const signRawHash = signRawHashWith(options.key);
  const hook = (
    state: Partial<CantonPrivyHookState<PrivyCantonBrowserWallet>> = {},
  ): CantonPrivyHookState<PrivyCantonBrowserWallet> => ({
    ready: true,
    authenticated: true,
    user: user(options.key),
    signRawHash,
    ...state,
  });
  return { session, confirm, hook };
}

describe("session: connect, restore, live and async storage", () => {
  it("connect() logs in, creates the party and resolves with the provider; live follows it", async () => {
    const key = await createEd25519Key();
    const { storage, data } = asyncStorage();
    const { session, confirm, hook } = await sessionOver({ key, storage });
    const login = vi.fn(() => {
      // Privy's login opens its modal; the page's next render pushes the login.
      setTimeout(() => session.update(hook({ login })), 5);
    });
    session.update(hook({ authenticated: false, user: null, login }));
    const heard = vi.fn();
    const unsubscribe = session.live.subscribe(heard);

    const provider = await session.connect();

    expect(login).toHaveBeenCalledTimes(1);
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(session.live.getProvider()).toBe(provider);
    expect(session.live.getRetainKey()).toBe(`wallet::${key.fingerprint}`);
    expect(heard).toHaveBeenCalled();
    unsubscribe();
    // The hint went to the asynchronous storage.
    await vi.waitFor(() => {
      expect(data.get(`canton-privy.party-prefix:${key.address}`)).toBe(
        "wallet",
      );
    });
    // Asked again once ready: the same provider, nothing approved.
    await expect(session.connect()).resolves.toBe(provider);
    expect(confirm).toHaveBeenCalledTimes(1);
    session.dispose();
  });

  it("connect() refuses a logged-out user when the hook state has no login", async () => {
    const key = await createEd25519Key();
    const { session, hook } = await sessionOver({ key });
    session.update(hook({ authenticated: false, user: null }));
    await expect(session.connect()).rejects.toMatchObject({
      code: "PRIVY_IDENTITY_REQUIRED",
    });
    session.dispose();
  });

  it("connect() rejects PRIVY_IDENTITY_REQUIRED when a login that returns nothing never reports a session, within a bound", async () => {
    const key = await createEd25519Key();
    const { session, hook } = await sessionOver({ key });
    // Privy's modal: login returns at once, and the user closes the modal (nothing is ever reported).
    const login = vi.fn(() => undefined);
    session.update(hook({ authenticated: false, user: null, login }));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let outcome: unknown = "pending";
      session.connect().catch((caught: unknown) => (outcome = caught));
      await vi.advanceTimersByTimeAsync(CONNECT_LOGIN_WAIT_MS - 1);
      expect(login).toHaveBeenCalledTimes(1);
      expect(outcome).toBe("pending");
      await vi.advanceTimersByTimeAsync(1);
      expect(outcome).toBeInstanceOf(CantonPrivyError);
      expect(outcome).toMatchObject({ code: "PRIVY_IDENTITY_REQUIRED" });
    } finally {
      vi.useRealTimers();
      session.dispose();
    }
  });

  it("connect() rejects PRIVY_IDENTITY_REQUIRED soon after a login promise settles while Privy is still logged out", async () => {
    const key = await createEd25519Key();
    const { session, hook } = await sessionOver({ key });
    const login = vi.fn(async () => undefined);
    session.update(hook({ authenticated: false, user: null, login }));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let outcome: unknown = "pending";
      session.connect().catch((caught: unknown) => (outcome = caught));
      await vi.advanceTimersByTimeAsync(CONNECT_LOGIN_SETTLE_MS - 1);
      expect(outcome).toBe("pending");
      await vi.advanceTimersByTimeAsync(1);
      expect(outcome).toMatchObject({ code: "PRIVY_IDENTITY_REQUIRED" });
    } finally {
      vi.useRealTimers();
      session.dispose();
    }
  });

  it("connect() still finishes when a login promise settles and update() reports the login just after", async () => {
    const key = await createEd25519Key();
    const { session, confirm, hook } = await sessionOver({ key });
    const login = vi.fn(async () => {
      setTimeout(() => session.update(hook({ login })), 5);
    });
    session.update(hook({ authenticated: false, user: null, login }));
    const provider = await session.connect();
    expect(provider).toBe(session.live.getProvider());
    expect(confirm).toHaveBeenCalledTimes(1);
    session.dispose();
  });

  it("connect() rejects PRIVY_IDENTITY_REQUIRED at the bound when a login promise never settles", async () => {
    const key = await createEd25519Key();
    const { session, hook } = await sessionOver({ key });
    // The app's flow resolves only on success; the user closed its dialog.
    const login = vi.fn(() => new Promise<void>(() => undefined));
    session.update(hook({ authenticated: false, user: null, login }));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let outcome: unknown = "pending";
      session.connect().catch((caught: unknown) => (outcome = caught));
      await vi.advanceTimersByTimeAsync(CONNECT_LOGIN_WAIT_MS - 1);
      expect(login).toHaveBeenCalledTimes(1);
      expect(outcome).toBe("pending");
      await vi.advanceTimersByTimeAsync(1);
      expect(outcome).toBeInstanceOf(CantonPrivyError);
      expect(outcome).toMatchObject({ code: "PRIVY_IDENTITY_REQUIRED" });
    } finally {
      vi.useRealTimers();
      session.dispose();
    }
  });

  it("connect() rejects SIGNING_ABORTED when its signal aborts or the session is disposed during a login promise that never settles", async () => {
    const key = await createEd25519Key();
    const { session, hook } = await sessionOver({ key });
    const login = vi.fn(() => new Promise<void>(() => undefined));
    session.update(hook({ authenticated: false, user: null, login }));
    const controller = new AbortController();
    const aborted = session.connect({ signal: controller.signal });
    await vi.waitFor(() => expect(login).toHaveBeenCalledTimes(1));
    controller.abort();
    await expect(aborted).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    const disposed = session.connect();
    await vi.waitFor(() => expect(login).toHaveBeenCalledTimes(2));
    session.dispose();
    await expect(disposed).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
  });

  it("connect() finishes when update() reports the login while the login promise is still pending", async () => {
    const key = await createEd25519Key();
    const { session, confirm, hook } = await sessionOver({ key });
    const login = vi.fn(() => {
      setTimeout(() => session.update(hook({ login })), 5);
      return new Promise<void>(() => undefined);
    });
    session.update(hook({ authenticated: false, user: null, login }));
    const provider = await session.connect();
    expect(provider).toBe(session.live.getProvider());
    expect(confirm).toHaveBeenCalledTimes(1);
    session.dispose();
  });

  it("connect() rejects PRIVY_IDENTITY_REQUIRED at once when the login promise rejects", async () => {
    const key = await createEd25519Key();
    const { session, hook } = await sessionOver({ key });
    const login = vi.fn(async () => {
      throw new Error("closed");
    });
    session.update(hook({ authenticated: false, user: null, login }));
    await expect(session.connect()).rejects.toMatchObject({
      code: "PRIVY_IDENTITY_REQUIRED",
    });
    session.dispose();
  });

  it("connect() rejects SIGNING_ABORTED when its signal aborts or the session is disposed", async () => {
    const key = await createEd25519Key();
    const { session, hook } = await sessionOver({ key });
    session.update(hook({ ready: false }));
    const controller = new AbortController();
    const aborted = session.connect({ signal: controller.signal });
    controller.abort();
    await expect(aborted).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    const disposed = session.connect();
    session.dispose();
    await expect(disposed).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
  });

  it("connect() chooses a hosted party the key already has, with no approval", async () => {
    const key = await createEd25519Key();
    const { session, confirm, hook } = await sessionOver({
      key,
      existing: [`bob::${key.fingerprint}`],
    });
    session.update(hook());
    const provider = await session.connect();
    expect(session.live.getRetainKey()).toBe(`bob::${key.fingerprint}`);
    expect(session.getSnapshot().lastChoice).toMatchObject({ recovered: true });
    expect(confirm).not.toHaveBeenCalled();
    expect(provider).toBe(session.getSnapshot().provider);
    session.dispose();
  });

  it("restore() recovers the hint remembered in an asynchronous storage, silently", async () => {
    const key = await createEd25519Key();
    const { storage } = asyncStorage({
      [`canton-privy.party-prefix:${key.address}`]: "carol",
    });
    const { session, confirm, hook } = await sessionOver({
      key,
      existing: [`alice::${key.fingerprint}`, `carol::${key.fingerprint}`],
      storage,
    });
    const restored = session.restore();
    session.update(hook());
    const provider = await restored;
    expect(provider).not.toBeNull();
    expect(provider).toBe(session.live.getProvider());
    expect(session.live.getRetainKey()).toBe(`carol::${key.fingerprint}`);
    expect(confirm).not.toHaveBeenCalled();
    session.dispose();
  });

  it("restore() resolves null when there is nothing to recover without the user", async () => {
    const key = await createEd25519Key();
    const loggedOut = await sessionOver({ key });
    loggedOut.session.update(
      loggedOut.hook({ authenticated: false, user: null }),
    );
    await expect(loggedOut.session.restore()).resolves.toBeNull();
    loggedOut.session.dispose();

    // Logged in, a wallet, but no party and nothing remembered: the user picks or creates one.
    const fresh = await sessionOver({ key });
    fresh.session.update(fresh.hook());
    await expect(fresh.session.restore()).resolves.toBeNull();
    expect(fresh.session.getSnapshot().phase).toBe("choose-party");

    // A disposed session never recovers.
    fresh.session.dispose();
    await expect(fresh.session.restore()).resolves.toBeNull();
  });

  it("a storage that rejects or never answers behaves as empty", async () => {
    const key = await createEd25519Key();
    const never: CantonPrivyStorageLike = {
      getItem: () => new Promise<string | null>(() => {}),
      setItem: () => Promise.reject(new Error("quota")),
      removeItem: () => undefined,
    };
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const { session, hook } = await sessionOver({
        key,
        existing: [`alice::${key.fingerprint}`],
        storage: never,
      });
      session.update(hook());
      const restored = session.restore();
      await vi.advanceTimersByTimeAsync(2_500);
      // No remembered hint: nothing to recover silently.
      await expect(restored).resolves.toBeNull();
      session.dispose();
    } finally {
      vi.useRealTimers();
    }
  });
});
