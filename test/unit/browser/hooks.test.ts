/**
 * The controller behind `/react` and `/expo`'s `useCantonPrivy` (framework-free): Privy's headers on every call, the
 * session it drives, `connect`/`onboard` errors kept in state, and the shared approval queue `useConfirmQueue` shows.
 */
import { describe, expect, it, vi } from "vitest";

import {
  createCantonPrivyHookActions,
  createCantonPrivyHookController,
  hookSessionState,
  INITIAL_STATE,
  sharedConfirmQueue,
  type PrivyHookInputs,
  type UseCantonPrivyOptions,
} from "../../../src/browser/session/hooks.js";
import { connectCantonPrivy } from "../../../src/browser/connection.js";
import { userWallet } from "../../../src/browser/user-wallet.js";
import { CONNECT_LOGIN_WAIT_MS } from "../../../src/browser/session/helpers.js";
import {
  createEd25519Key,
  createTestBackend,
  createTestPartyLedger,
  privyCantonWallet,
  signRawHashWith,
  type TestKey,
} from "../../support/index.js";

async function harness(
  key: TestKey,
  state: Partial<PrivyHookInputs["state"]> = {},
  { appFetch = true }: { readonly appFetch?: boolean } = {},
) {
  const { server } = await createTestBackend({
    partyLedger: createTestPartyLedger(),
  });
  const headers: Record<string, string | null>[] = [];
  const fetch = vi.fn(
    async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      headers.push({
        authorization: request.headers.get("authorization"),
        identity: request.headers.get("privy-id-token"),
      });
      return server.handle(request, {
        caller: { type: "session", subject: "alice" } as never,
      });
    },
  );
  const inputs: { current: PrivyHookInputs } = {
    current: {
      state: {
        ready: true,
        authenticated: true,
        user: {
          id: "did:privy:alice",
          linkedAccounts: [privyCantonWallet(key)],
        },
        signRawHash: signRawHashWith(key),
        ...state,
      },
      getAccessToken: async () => "access-1",
      identityToken: () => "identity-1",
      fetchIdentityToken: async () => "identity-fetched",
    },
  };
  const confirm = vi.fn(async () => true);
  const options: { current: UseCantonPrivyOptions } = {
    current: {
      url: "https://app.example/api/canton",
      ...(appFetch ? { fetch: fetch as never } : {}),
      storage: null,
      confirm,
    },
  };
  const controller = createCantonPrivyHookController(
    () => options.current,
    () => inputs.current,
  );
  controller.session.update(inputs.current.state);
  return { controller, headers, confirm, inputs, options, fetch };
}

/**
 * Installs a global fetch that throws "Illegal invocation" unless it is called with `globalThis` as its receiver. This
 * is stricter than a browser, which also accepts an undefined receiver for its Window fetch (WebIDL's [Global] rule) and
 * throws only for another object: it pins that the SDK calls the global fetch as `globalThis.fetch(...)`.
 */
function installReceiverCheckingFetch(
  handle: (
    input: string | URL | Request,
    init?: RequestInit,
  ) => Promise<Response>,
) {
  const calls: unknown[] = [];
  vi.stubGlobal(
    "fetch",
    function (
      this: unknown,
      input: string | URL | Request,
      init?: RequestInit,
    ) {
      calls.push(this);
      if (this !== globalThis) {
        throw new TypeError("Illegal invocation");
      }
      return handle(input, init);
    },
  );
  return calls;
}

describe("useCantonPrivy's controller", () => {
  it("starts from the logged-out initial state", () => {
    expect(INITIAL_STATE.snapshot.phase).toBe("login");
    expect(INITIAL_STATE.snapshot.provider).toBeNull();
    expect(INITIAL_STATE.error).toBeNull();
  });

  it("connects with Privy's access and identity tokens on every call", async () => {
    const key = await createEd25519Key();
    const { controller, headers, confirm } = await harness(key);
    const heard = vi.fn();
    controller.subscribe(heard);
    await controller.connect();
    const state = controller.getState();
    expect(state.error).toBeNull();
    expect(state.snapshot.phase).toBe("ready");
    expect(state.snapshot.provider).not.toBeNull();
    expect(state.snapshot.partyId).toBe(`wallet::${key.fingerprint}`);
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(heard).toHaveBeenCalled();
    expect(headers.length).toBeGreaterThan(1);
    for (const sent of headers) {
      expect(sent).toEqual({
        authorization: "Bearer access-1",
        identity: "identity-1",
      });
    }
    // The same state object until something changes.
    expect(controller.getState()).toBe(state);
    controller.dispose();
  });

  it("onboard({ partyHint }) creates that party, then chooses it again without approval", async () => {
    const key = await createEd25519Key();
    const { controller, confirm } = await harness(key);
    await controller.onboard({ partyHint: "savings" });
    expect(controller.getState().snapshot.partyId).toBe(
      `savings::${key.fingerprint}`,
    );
    expect(confirm).toHaveBeenCalledTimes(1);
    await controller.onboard({ partyHint: "spending" });
    await controller.onboard({ partyHint: "savings" });
    expect(controller.getState().snapshot.partyId).toBe(
      `savings::${key.fingerprint}`,
    );
    expect(confirm).toHaveBeenCalledTimes(2);
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("onboard({ partyHint }) right after the mount-time restore waits for it, then uses the hint", async () => {
    const key = await createEd25519Key();
    const { controller, confirm } = await harness(key);
    const restored = controller.session.restore();
    // The restore's load starts in a microtask: onboard is called while it holds the session.
    await Promise.resolve();
    expect(controller.session.getSnapshot().busy).toBe(true);
    await controller.onboard({ partyHint: "savings" });
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.partyId).toBe(
      `savings::${key.fingerprint}`,
    );
    expect(confirm).toHaveBeenCalledTimes(1);
    await restored;
    controller.dispose();
  });

  it("onboard({ partyHint }) waits for Privy to be ready and trims the hint", async () => {
    const key = await createEd25519Key();
    const { controller, confirm, inputs } = await harness(key, {
      ready: false,
    });
    const onboarded = controller.onboard({ partyHint: "savings" });
    inputs.current = {
      ...inputs.current,
      state: { ...inputs.current.state, ready: true },
    };
    controller.session.update(inputs.current.state);
    await onboarded;
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.partyId).toBe(
      `savings::${key.fingerprint}`,
    );
    await controller.onboard({ partyHint: "spending" });
    await controller.onboard({ partyHint: " savings " });
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.partyId).toBe(
      `savings::${key.fingerprint}`,
    );
    // The padded hint chose the existing party: only the two creations asked for approval.
    expect(confirm).toHaveBeenCalledTimes(2);
    controller.dispose();
  });

  it("keeps a failure in `error` and never rejects", async () => {
    const key = await createEd25519Key();
    const { controller } = await harness(key, {
      authenticated: false,
      user: null,
    });
    await expect(controller.connect()).resolves.toBeUndefined();
    expect(controller.getState().error).toMatchObject({
      code: "PRIVY_IDENTITY_REQUIRED",
    });
    controller.dispose();
  });

  it("puts a login that never reports a session in `error` once the bounded wait passes", async () => {
    const key = await createEd25519Key();
    const login = vi.fn(() => undefined);
    const { controller } = await harness(key, {
      authenticated: false,
      user: null,
      login,
    });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let settled = false;
      void controller.connect().then(() => (settled = true));
      await vi.advanceTimersByTimeAsync(CONNECT_LOGIN_WAIT_MS - 1);
      expect(login).toHaveBeenCalledTimes(1);
      expect(settled).toBe(false);
      expect(controller.getState().error).toBeNull();
      await vi.advanceTimersByTimeAsync(1);
      expect(settled).toBe(true);
      expect(controller.getState().error).toMatchObject({
        code: "PRIVY_IDENTITY_REQUIRED",
      });
    } finally {
      vi.useRealTimers();
      controller.dispose();
    }
  });

  it("keeps an older connect's failure out of `error` once a newer connect started", async () => {
    const key = await createEd25519Key();
    const rejects: ((error: unknown) => void)[] = [];
    const login = vi.fn(
      () => new Promise<void>((_resolve, reject) => rejects.push(reject)),
    );
    const { controller, inputs } = await harness(key, {
      authenticated: false,
      user: null,
      login,
    });
    try {
      const first = controller.connect();
      await vi.waitFor(() => expect(rejects.length).toBeGreaterThan(0));
      const second = controller.connect();
      rejects[0]?.(new Error("superseded by another login"));
      await first;
      expect(controller.getState().error).toBeNull();
      const signedIn = {
        ...inputs.current.state,
        authenticated: true,
        user: {
          id: "did:privy:alice",
          linkedAccounts: [privyCantonWallet(key)],
        },
      };
      inputs.current = { ...inputs.current, state: signedIn };
      controller.session.update(signedIn);
      await second;
      expect(controller.getState().error).toBeNull();
    } finally {
      controller.dispose();
    }
  });

  it("asks the user through the shared queue useConfirmQueue renders", async () => {
    const queue = sharedConfirmQueue();
    expect(sharedConfirmQueue()).toBe(queue);
    const answer = queue.ask({ title: "Approve", lines: [["Action", "Test"]] });
    const open = queue.getSnapshot();
    expect(open?.title).toBe("Approve");
    queue.settle(open!.id, true);
    await expect(answer).resolves.toBe(true);
  });

  it("sends the latest getHeaders at each call, not the one the session started with", async () => {
    const key = await createEd25519Key();
    const { controller, headers, options } = await harness(key);
    options.current = {
      ...options.current,
      getHeaders: () => ({ authorization: "Bearer app-1" }),
    };
    await controller.connect();
    const afterFirst = headers.length;
    expect(afterFirst).toBeGreaterThan(0);
    expect(new Set(headers.map((sent) => sent.authorization))).toEqual(
      new Set(["Bearer app-1"]),
    );
    // A re-render with a refreshed credential: the next calls send it.
    options.current = {
      ...options.current,
      getHeaders: async () => ({ authorization: "Bearer app-2" }),
    };
    await controller.onboard({ partyHint: "savings" });
    const afterSecond = headers.length;
    expect(afterSecond).toBeGreaterThan(afterFirst);
    for (const sent of headers.slice(afterFirst)) {
      expect(sent).toEqual({ authorization: "Bearer app-2", identity: null });
    }
    // Without its own getHeaders again, the session falls back to Privy's tokens.
    const { getHeaders: _dropped, ...rest } = options.current;
    options.current = rest;
    await controller.onboard({ partyHint: "spending" });
    expect(headers.length).toBeGreaterThan(afterSecond);
    for (const sent of headers.slice(afterSecond)) {
      expect(sent).toEqual({
        authorization: "Bearer access-1",
        identity: "identity-1",
      });
    }
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("asks through the latest confirm", async () => {
    const key = await createEd25519Key();
    const { controller, confirm, options } = await harness(key);
    const later = vi.fn(async () => true);
    options.current = { ...options.current, confirm: later };
    await controller.connect();
    expect(confirm).not.toHaveBeenCalled();
    expect(later).toHaveBeenCalledTimes(1);
    controller.dispose();
  });
});

describe("useCantonPrivy's connect and onboard", () => {
  it("wait for the controller when called before it exists (a mount effect), then run on it", async () => {
    const key = await createEd25519Key();
    const actions = createCantonPrivyHookActions();
    const connected = actions.connect();
    const { controller } = await harness(key);
    const detach = actions.attach(controller);
    await connected;
    expect(controller.getState().snapshot.phase).toBe("ready");
    detach();
    controller.dispose();
  });

  it("survive a StrictMode remount: calls between detach and the next attach run on the new controller", async () => {
    const key = await createEd25519Key();
    const actions = createCantonPrivyHookActions();
    const first = await harness(key);
    const detachFirst = actions.attach(first.controller);
    detachFirst();
    first.controller.dispose();
    const onboarded = actions.onboard({ partyHint: "savings" });
    const second = await harness(key);
    // A stale detach from the first mount leaves the second controller attached.
    const detachSecond = actions.attach(second.controller);
    detachFirst();
    await onboarded;
    expect(second.controller.getState().snapshot.partyId).toBe(
      `savings::${key.fingerprint}`,
    );
    await actions.connect();
    expect(second.confirm).toHaveBeenCalledTimes(1);
    expect(first.confirm).not.toHaveBeenCalled();
    detachSecond();
    second.controller.dispose();
  });
});

describe("useCantonPrivy without an app fetch", () => {
  it("calls the global fetch as globalThis.fetch (hook controller, src/browser/session/hooks.ts)", async () => {
    const key = await createEd25519Key();
    const { controller, fetch: backend } = await harness(
      key,
      {},
      { appFetch: false },
    );
    const receivers = installReceiverCheckingFetch((input, init) =>
      backend(input, init),
    );
    try {
      await controller.connect();
      const state = controller.getState();
      expect(state.error).toBeNull();
      expect(state.snapshot.phase).toBe("ready");
      expect(receivers.length).toBeGreaterThan(1);
      for (const receiver of receivers) expect(receiver).toBe(globalThis);
    } finally {
      controller.dispose();
      vi.unstubAllGlobals();
    }
  });

  it("calls the global fetch as globalThis.fetch (connectCantonPrivy's own default, which the hook does not use)", async () => {
    const key = await createEd25519Key();
    const { controller, fetch: backend } = await harness(
      key,
      {},
      { appFetch: false },
    );
    controller.dispose();
    const receivers = installReceiverCheckingFetch((input, init) =>
      backend(input, init),
    );
    try {
      const connection = connectCantonPrivy({
        url: "https://app.example/api/canton",
        getHeaders: () => ({ authorization: "Bearer access-1" }),
      });
      const config = await connection.config();
      expect(typeof config.networkId).toBe("string");
      const wallet = userWallet({
        user: {
          id: "did:privy:alice",
          linkedAccounts: [privyCantonWallet(key)],
        },
        signRawHash: signRawHashWith(key),
        confirm: async () => true,
      });
      await connection.listParties(wallet);
      expect(receivers.length).toBeGreaterThanOrEqual(2);
      for (const receiver of receivers) expect(receiver).toBe(globalThis);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("hookSessionState (useCantonPrivy's excludedWalletAddresses)", () => {
  const inputs = {
    state: { ready: true, authenticated: false },
  } as unknown as PrivyHookInputs;

  it("passes Privy's state through unchanged without the option", () => {
    expect(hookSessionState({ url: "/api/canton" }, inputs)).toBe(inputs.state);
  });

  it("adds the app's excluded addresses to Privy's state", () => {
    const excluded = ["1220org"];
    expect(
      hookSessionState(
        { url: "/api/canton", excludedWalletAddresses: excluded },
        inputs,
      ),
    ).toEqual({ ...inputs.state, excludedWalletAddresses: excluded });
  });
});
