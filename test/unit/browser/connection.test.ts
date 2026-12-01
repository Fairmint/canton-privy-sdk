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
async function route(options: { readonly existing?: readonly string[] } = {}) {
  const partyLedger = createTestPartyLedger({
    existing: options.existing ?? [],
  });
  const { server } = await createTestBackend({ partyLedger });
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
      const settled = expect(pending).rejects.toMatchObject({
        code: "TRANSPORT_FAILED",
        phase: "transport",
        category: "timeout",
        outcome: "not-submitted",
        retryable: true,
        safeContext: { transport: "timeout" },
      });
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
      const settled = expect(canton.config()).rejects.toMatchObject({
        code: "TRANSPORT_FAILED",
        category: "timeout",
      });
      await vi.advanceTimersByTimeAsync(50);
      await settled;
    } finally {
      vi.useRealTimers();
    }
  });

  it("onboard and connect pass their signal to the config read", async () => {
    const signals: (AbortSignal | undefined)[] = [];
    const fetch = vi.fn(
      (_input: unknown, init?: RequestInit) =>
        new Promise<Response>((_, reject) => {
          signals.push(init?.signal ?? undefined);
          init?.signal?.addEventListener("abort", () =>
            reject(new DOMException("aborted", "AbortError")),
          );
        }),
    );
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
      await vi.waitFor(() =>
        expect(signals).toHaveLength(fetch.mock.calls.length),
      );
      expect(signals.at(-1)).toBeDefined();
      controller.abort();
      await expect(pending).rejects.toMatchObject({
        code: "TRANSPORT_FAILED",
        category: "unavailable",
      });
    }
    expect(fetch).toHaveBeenCalledTimes(2);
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

    const parties = await canton.listParties(wallet);
    expect(parties).toEqual([
      expect.objectContaining({
        partyId,
        partyHint: "alice",
        hostedHere: true,
        listed: true,
        current: false,
        stored: false,
        blocker: null,
      }),
    ]);
    // The party exists: onboarding again recovers it with no approval.
    await expect(canton.onboard(wallet)).resolves.toMatchObject({
      partyId,
      recovered: true,
    });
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
      expect(JSON.parse(data.get("canton-privy.party-prefix") ?? "{}")).toEqual(
        { [key.address]: "wallet" },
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
      "canton-privy.party-prefix": JSON.stringify({ [key.address]: "carol" }),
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
