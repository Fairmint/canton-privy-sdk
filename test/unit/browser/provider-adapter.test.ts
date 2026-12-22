import { describe, expect, it } from "vitest";

import {
  CantonPrivyError,
  CantonProviderError,
  CIP103_ERROR_CODES,
  isCantonPrivyUserRejection,
} from "../../../src/index.js";
import {
  createCantonPrivyProviderAdapter,
  type CantonPrivyAdapterSession,
  type Cip103Provider,
} from "../../../src/browser.js";
import { toCantonPrivyError } from "../../../src/core/rpc-errors.js";

type Listener = (...args: unknown[]) => void;

/** A provider that records requests and lets the test emit its events. */
function fakeProvider(name = "p") {
  const listeners = new Map<string, Set<Listener>>();
  const requests: { method: string; params?: unknown }[] = [];
  type FakeProvider = Cip103Provider & {
    readonly requests: typeof requests;
    listenerCount(event: string): number;
  };
  // One untyped implementation behind the provider's typed overloads.
  const provider = {
    requests,
    listenerCount: (event: string) => listeners.get(event)?.size ?? 0,
    async request(args: { method: string; params?: unknown }) {
      requests.push({ ...args });
      switch (args.method) {
        case "connect":
        case "isConnected":
          return { isConnected: true, isNetworkConnected: true, name };
        case "disconnect":
          return null;
        case "prepareExecuteAndWait":
          return { tx: { status: "executed", commandId: "c-1" } };
        default:
          throw new CantonProviderError(
            CIP103_ERROR_CODES.unsupportedMethod,
            "unsupported",
          );
      }
    },
    on(event: string, listener: Listener) {
      let set = listeners.get(event);
      if (!set) listeners.set(event, (set = new Set()));
      set.add(listener);
      return provider;
    },
    removeListener(event: string, listener: Listener) {
      listeners.get(event)?.delete(listener);
      return provider;
    },
    emit(event: string, ...args: unknown[]) {
      const set = listeners.get(event);
      if (!set?.size) return false;
      for (const listener of [...set]) listener(...args);
      return true;
    },
  } as unknown as FakeProvider;
  return provider;
}

function fakeSession(
  overrides: Partial<CantonPrivyAdapterSession> = {},
): CantonPrivyAdapterSession & { readonly calls: string[] } {
  const calls: string[] = [];
  const provider = fakeProvider();
  return {
    calls,
    async connect() {
      calls.push("connect");
      return provider;
    },
    async restore() {
      calls.push("restore");
      return null;
    },
    dispose() {
      calls.push("dispose");
    },
    ...overrides,
  };
}

describe("createCantonPrivyProviderAdapter", () => {
  it("describes the wallet for the picker, with defaults", async () => {
    const adapter = createCantonPrivyProviderAdapter({
      session: fakeSession(),
    });
    expect(adapter.providerId).toBe("privy");
    expect(adapter.name).toBe("Privy");
    expect(adapter.type).toBe("browser");
    expect("icon" in adapter).toBe(false);
    expect(adapter.getInfo()).toEqual({
      providerId: "privy",
      name: "Privy",
      type: "browser",
      description: "Connect with your Privy Canton wallet",
    });
    await expect(adapter.detect()).resolves.toBe(true);

    const named = createCantonPrivyProviderAdapter({
      session: fakeSession(),
      providerId: "privy-app",
      name: "My wallet",
      icon: "data:image/svg+xml,<svg/>",
    });
    expect(named.getInfo()).toMatchObject({
      providerId: "privy-app",
      name: "My wallet",
      icon: "data:image/svg+xml,<svg/>",
    });
    expect(named.icon).toBe("data:image/svg+xml,<svg/>");
  });

  it("refuses a malformed session or option", () => {
    for (const session of [
      null,
      {},
      { connect: async () => fakeProvider() },
    ] as unknown as CantonPrivyAdapterSession[]) {
      expect(() => createCantonPrivyProviderAdapter({ session })).toThrow(
        CantonPrivyError,
      );
    }
    const session = fakeSession();
    expect(() =>
      createCantonPrivyProviderAdapter({ session, providerId: "a\nb" }),
    ).toThrow(CantonPrivyError);
    expect(() =>
      createCantonPrivyProviderAdapter({ session, name: "" }),
    ).toThrow(CantonPrivyError);
    expect(() =>
      createCantonPrivyProviderAdapter({ session, icon: "" }),
    ).toThrow(CantonPrivyError);
  });

  it("asks the session for the provider on connect, then forwards every request", async () => {
    const real = fakeProvider();
    const session = fakeSession({ connect: async () => real });
    const adapter = createCantonPrivyProviderAdapter({ session });
    const provider = adapter.provider();

    await expect(
      provider.request({ method: "connect" }),
    ).resolves.toMatchObject({ isConnected: true });
    const params = { commands: [{ CreateCommand: {} }] };
    await expect(
      provider.request({ method: "prepareExecuteAndWait", params }),
    ).resolves.toEqual({ tx: { status: "executed", commandId: "c-1" } });
    expect(real.requests).toEqual([
      { method: "connect" },
      { method: "prepareExecuteAndWait", params },
    ]);
    // The session's errors reach dapp-sdk as they are.
    await expect(provider.request({ method: "status" })).rejects.toMatchObject({
      code: CIP103_ERROR_CODES.unsupportedMethod,
    });
  });

  it("refuses everything but connect, isConnected and disconnect before connect, with nothing submitted", async () => {
    const session = fakeSession();
    const provider = createCantonPrivyProviderAdapter({ session }).provider();
    await expect(provider.request({ method: "disconnect" })).resolves.toBe(
      null,
    );
    await expect(provider.request({ method: "isConnected" })).resolves.toEqual({
      isConnected: false,
      isNetworkConnected: false,
    });
    for (const method of ["prepareExecuteAndWait", "listAccounts", "status"]) {
      const error = await provider
        .request({ method, params: {} })
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(CantonProviderError);
      expect(error).toMatchObject({
        code: CIP103_ERROR_CODES.disconnected,
        outcome: "not-submitted",
        data: { submitted: false },
      });
    }
    expect(session.calls).toEqual([]);
  });

  it("maps a failed connect to 4900 without leaking a foreign message", async () => {
    const failing = createCantonPrivyProviderAdapter({
      session: fakeSession({
        connect: async () => {
          throw new Error("token=secret-value");
        },
      }),
    }).provider();
    const error = await failing
      .request({ method: "connect" })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(CantonProviderError);
    // An error the SDK does not know proves nothing about what the session did.
    expect(error).toMatchObject({
      code: CIP103_ERROR_CODES.disconnected,
      outcome: "unknown",
    });
    expect(error).not.toHaveProperty("data");
    expect(String((error as Error).message)).not.toContain("secret");

    const sdkError = new CantonPrivyError(
      "NO_CANTON_WALLET",
      "identity",
      "Log in with Privy first.",
    );
    const refused = createCantonPrivyProviderAdapter({
      session: fakeSession({
        connect: async () => {
          throw sdkError;
        },
      }),
    }).provider();
    await expect(refused.request({ method: "connect" })).rejects.toMatchObject({
      code: CIP103_ERROR_CODES.disconnected,
      message: "Log in with Privy first.",
      data: {
        submitted: false,
        backendCode: "NO_CANTON_WALLET",
        retryable: false,
        category: sdkError.category,
      },
      cause: sdkError,
    });

    const declined = new CantonProviderError(
      CIP103_ERROR_CODES.userRejected,
      "declined",
      { submitted: false },
    );
    const rejecting = createCantonPrivyProviderAdapter({
      session: fakeSession({
        connect: async () => {
          throw declined;
        },
      }),
    }).provider();
    await expect(rejecting.request({ method: "connect" })).rejects.toBe(
      declined,
    );
  });

  it("does not claim that nothing was submitted when a party creation's outcome is unknown", async () => {
    const lost = new CantonPrivyError(
      "LEDGER_OUTCOME_UNKNOWN",
      "backend",
      "The party allocation's outcome is unknown: it may have been allocated.",
      { rpcCode: CIP103_ERROR_CODES.resourceUnavailable },
    );
    const provider = createCantonPrivyProviderAdapter({
      session: fakeSession({
        connect: async () => {
          throw lost;
        },
      }),
    }).provider();
    const error = await provider
      .request({ method: "connect" })
      .catch((e: unknown) => e);
    expect(error).toMatchObject({
      code: CIP103_ERROR_CODES.disconnected,
      outcome: "unknown",
      message: lost.message,
      cause: lost,
    });
    expect((error as CantonProviderError).data).toEqual({
      backendCode: "LEDGER_OUTCOME_UNKNOWN",
      retryable: false,
      category: lost.category,
    });
    expect(toCantonPrivyError(error)).toMatchObject({
      code: "LEDGER_OUTCOME_UNKNOWN",
      outcome: "unknown",
      retryable: false,
    });
  });

  it.each([
    ["PRIVY_UNAVAILABLE", "timeout", true, undefined],
    ["PRIVY_RATE_LIMITED", "rate-limited", true, 5_000],
    ["SIGNING_ABORTED", "aborted", false, undefined],
  ] as const)(
    "keeps the category of a failure to connect, so a retryable one never reads as an abort: %s, %s",
    async (code, category, retryable, retryAfterMs) => {
      const failure = new CantonPrivyError(code, "identity", "Not connected.", {
        category,
        retryable,
        outcome: "not-submitted",
        ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
      });
      const provider = createCantonPrivyProviderAdapter({
        session: fakeSession({
          connect: async () => {
            throw failure;
          },
        }),
      }).provider();
      const error = await provider
        .request({ method: "connect" })
        .catch((e: unknown) => e);
      const same = { category, outcome: "not-submitted" };
      expect(error).toMatchObject({
        ...same,
        code: CIP103_ERROR_CODES.disconnected,
        data: { backendCode: code, retryable, submitted: false },
      });
      expect((error as CantonProviderError).retryAfterMs).toBe(retryAfterMs);
      expect(toCantonPrivyError(error)).toMatchObject({
        ...same,
        code,
        retryable,
      });
    },
  );

  it("maps the user declining while connecting to 4001, as CIP-0103 asks, not submitted", async () => {
    const declined = new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user did not approve the Canton request.",
    );
    const provider = createCantonPrivyProviderAdapter({
      session: fakeSession({
        connect: async () => {
          throw declined;
        },
      }),
    }).provider();
    const error = await provider
      .request({ method: "connect" })
      .catch((e: unknown) => e);
    expect(error).toMatchObject({
      code: CIP103_ERROR_CODES.userRejected,
      message: "The user did not approve the Canton request.",
      data: { submitted: false },
      cause: declined,
    });
    expect(isCantonPrivyUserRejection(error)).toBe(true);
  });

  it("re-emits the session provider's events, including listeners added before connect", async () => {
    const real = fakeProvider();
    const adapter = createCantonPrivyProviderAdapter({
      session: fakeSession({ connect: async () => real }),
    });
    const provider = adapter.provider();
    const early: unknown[] = [];
    const late: unknown[] = [];
    const onEarly = (...args: unknown[]) => early.push(args);
    provider.on("txChanged", onEarly);
    await provider.request({ method: "connect" });
    provider.on<unknown>("statusChanged", (...args) => late.push(args));

    expect(real.emit("txChanged", { status: "pending" })).toBe(true);
    expect(real.emit("statusChanged", { connection: {} })).toBe(true);
    expect(early).toEqual([[{ status: "pending" }]]);
    expect(late).toEqual([[{ connection: {} }]]);

    provider.removeListener("txChanged", onEarly);
    expect(real.listenerCount("txChanged")).toBe(0);
    expect(real.emit("txChanged", { status: "executed" })).toBe(false);
    expect(early).toHaveLength(1);
  });

  it("moves its listeners when a later connect resolves another provider", async () => {
    const first = fakeProvider("first");
    const second = fakeProvider("second");
    const queue = [first, second];
    const adapter = createCantonPrivyProviderAdapter({
      session: fakeSession({
        connect: async () => queue.shift() ?? second,
      }),
    });
    const provider = adapter.provider();
    const seen: unknown[] = [];
    provider.on("accountsChanged", (...args: unknown[]) => seen.push(args));
    await provider.request({ method: "connect" });
    await provider.request({ method: "connect" });
    expect(first.listenerCount("accountsChanged")).toBe(0);
    expect(second.listenerCount("accountsChanged")).toBe(1);
    second.emit("accountsChanged", []);
    expect(seen).toEqual([[[]]]);
  });

  it("restores a returning visit's provider, already connected, or null", async () => {
    const real = fakeProvider();
    const none = createCantonPrivyProviderAdapter({ session: fakeSession() });
    await expect(none.restore()).resolves.toBeNull();

    const session = fakeSession({ restore: async () => real });
    const adapter = createCantonPrivyProviderAdapter({ session });
    const restored = await adapter.restore();
    expect(restored).not.toBeNull();
    await expect(
      restored?.request({ method: "listAccounts" }),
    ).rejects.toMatchObject({ code: CIP103_ERROR_CODES.unsupportedMethod });
    expect(real.requests).toEqual([{ method: "listAccounts" }]);
    const events: unknown[] = [];
    restored?.on("statusChanged", (...args: unknown[]) => events.push(args));
    real.emit("statusChanged", 1);
    expect(events).toEqual([[1]]);
  });

  it("teardown detaches its providers and never disconnects or disposes the session", async () => {
    const real = fakeProvider();
    let release: (provider: Cip103Provider) => void = () => undefined;
    const session = fakeSession({
      connect: () =>
        new Promise<Cip103Provider>((resolve) => {
          release = resolve;
        }),
    });
    const adapter = createCantonPrivyProviderAdapter({ session });

    const connected = adapter.provider();
    connected.on("txChanged", () => undefined);
    const pending = connected.request({ method: "connect" });
    release(real);
    await pending;
    expect(real.listenerCount("txChanged")).toBe(1);

    const racing = adapter.provider();
    const racingConnect = racing.request({ method: "connect" });
    adapter.teardown();
    release(real);
    // This session finished though its signal aborted: a party may exist, so nothing claims the opposite.
    const late: unknown = await racingConnect.catch((e: unknown) => e);
    expect(late).toMatchObject({
      code: CIP103_ERROR_CODES.disconnected,
      outcome: "unknown",
    });
    expect((late as CantonProviderError).data).toBeUndefined();

    expect(real.listenerCount("txChanged")).toBe(0);
    await expect(
      connected.request({ method: "prepareExecuteAndWait", params: {} }),
    ).rejects.toMatchObject({ code: CIP103_ERROR_CODES.disconnected });
    await expect(
      connected.request({ method: "connect" }),
    ).rejects.toMatchObject({ code: CIP103_ERROR_CODES.disconnected });
    expect(real.requests.map((r) => r.method)).toEqual(["connect"]);
    expect(session.calls).not.toContain("dispose");

    // A provider asked for after teardown connects again.
    const again = adapter.provider();
    const reconnecting = again.request({ method: "connect" });
    release(fakeProvider("fresh"));
    await expect(reconnecting).resolves.toMatchObject({ name: "fresh" });
  });

  it("teardown aborts a connect still running, but not one that finished", async () => {
    const signals: (AbortSignal | undefined)[] = [];
    const adapter = createCantonPrivyProviderAdapter({
      session: fakeSession({
        connect: (options) =>
          new Promise<Cip103Provider>((_resolve, reject) => {
            signals.push(options?.signal);
            options?.signal?.addEventListener("abort", () =>
              reject(
                new CantonPrivyError("SIGNING_ABORTED", "state", "Aborted."),
              ),
            );
          }),
      }),
    });
    const pending = adapter.provider().request({ method: "connect" });
    await Promise.resolve();
    expect(signals[0]?.aborted).toBe(false);
    adapter.teardown();
    await expect(pending).rejects.toMatchObject({
      code: CIP103_ERROR_CODES.disconnected,
      data: { submitted: false, backendCode: "SIGNING_ABORTED" },
    });
  });

  it("a listener's failure does not stop the others", async () => {
    const real = fakeProvider();
    const provider = createCantonPrivyProviderAdapter({
      session: fakeSession({ connect: async () => real }),
    }).provider();
    await provider.request({ method: "connect" });
    const seen: string[] = [];
    provider.on("txChanged", () => {
      throw new Error("listener");
    });
    provider.on("txChanged", () => seen.push("second"));
    expect(real.emit("txChanged", {})).toBe(true);
    expect(seen).toEqual(["second"]);
    expect(provider.emit("nothing")).toBe(false);
  });
});
