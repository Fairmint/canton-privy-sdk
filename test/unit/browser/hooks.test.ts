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
import type {
  CantonChoiceDescriber,
  CantonPartyHosting,
} from "../../../src/index.js";
import { connectCantonPrivy } from "../../../src/browser/connection.js";
import { userWallet } from "../../../src/browser/user-wallet.js";
import {
  CONNECT_LOGIN_WAIT_MS,
  CONNECT_PRIVY_WAIT_MS,
} from "../../../src/browser/session/helpers.js";
import type { CantonPrivyStorageLike } from "../../../src/internal/observable.js";
import {
  createEd25519Key,
  createTestBackend,
  createTestPartyLedger,
  privyCantonWallet,
  signRawHashWith,
  TEST_PARTICIPANT_UID,
  type TestKey,
} from "../../support/index.js";

const MINT_OFFER: CantonChoiceDescriber["templateId"] =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

/** One exercise a user approves. */
function mintOfferCommand() {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: `00d1${"00".repeat(32)}`,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

async function harness(
  key: TestKey,
  state: Partial<PrivyHookInputs["state"]> = {},
  {
    appFetch = true,
    partyLedger = createTestPartyLedger(),
    ttlMs,
    partyHosting,
    sharedQueue = false,
    options: extra = {},
  }: {
    readonly appFetch?: boolean;
    readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
    /** The server's `ttlMs`. */
    readonly ttlMs?: number;
    readonly partyHosting?: CantonPartyHosting;
    /** Leaves `confirm` out, so `useConfirmQueue`'s queue asks. */
    readonly sharedQueue?: boolean;
    readonly options?: Partial<UseCantonPrivyOptions>;
  } = {},
) {
  const { server } = await createTestBackend({
    partyLedger,
    ...(ttlMs !== undefined ? { ttlMs } : {}),
    ...(partyHosting !== undefined ? { partyHosting } : {}),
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
      ...(sharedQueue ? {} : { confirm }),
      ...extra,
    },
  };
  const controller = createCantonPrivyHookController(
    () => options.current,
    () => inputs.current,
  );
  /** A render: the options and Privy state changed, then the hook's effect. */
  const render = (
    next: {
      readonly state?: Partial<PrivyHookInputs["state"]>;
      readonly options?: Partial<UseCantonPrivyOptions>;
    } = {},
  ) => {
    inputs.current = {
      ...inputs.current,
      state: { ...inputs.current.state, ...next.state },
    };
    options.current = { ...options.current, ...next.options };
    controller.session.update(
      hookSessionState(options.current, inputs.current),
    );
  };
  render();
  return {
    controller,
    headers,
    confirm,
    inputs,
    options,
    fetch,
    partyLedger,
    render,
  };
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

/** Shows that a promise is still pending after a few turns of the event loop. */
async function pending(promise: Promise<unknown>): Promise<boolean> {
  let settled = false;
  void promise.finally(() => (settled = true)).catch(() => {});
  await new Promise((resolve) => setTimeout(resolve, 20));
  return !settled;
}

const LOGGED_OUT = { authenticated: false, user: null };
function loggedIn(key: TestKey, id = "did:privy:alice") {
  return {
    authenticated: true,
    user: { id, linkedAccounts: [privyCantonWallet(key)] },
  };
}

describe("useCantonPrivy's maxPreparedTtlMs", () => {
  const ttlMs = 15 * 60_000;
  const transaction = {
    method: "prepareExecuteAndWait",
    params: { commands: [mintOfferCommand()] },
  } as const;

  it("creates a party and transacts with a server ttlMs above 5 minutes", async () => {
    const key = await createEd25519Key();
    const { controller } = await harness(
      key,
      {},
      { ttlMs, options: { maxPreparedTtlMs: ttlMs } },
    );
    await controller.connect();
    const { error, snapshot } = controller.getState();
    expect(error).toBeNull();
    await expect(
      snapshot.provider!.request(transaction),
    ).resolves.toBeDefined();
    controller.dispose();
  });

  it("refuses both by default, before the user is asked, and names the option", async () => {
    const key = await createEd25519Key();
    const { controller, confirm } = await harness(key, {}, { ttlMs });
    await controller.connect();
    expect(controller.getState().error).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("maxPreparedTtlMs"),
    });
    controller.dispose();
    const existing = await harness(
      key,
      {},
      {
        ttlMs,
        partyLedger: createTestPartyLedger({
          existing: [`wallet::${key.fingerprint}`],
        }),
      },
    );
    await existing.controller.connect();
    await expect(
      existing.controller.getState().snapshot.provider!.request(transaction),
    ).rejects.toMatchObject({
      message: expect.stringContaining("maxPreparedTtlMs"),
    });
    expect(confirm).not.toHaveBeenCalled();
    expect(existing.confirm).not.toHaveBeenCalled();
    existing.controller.dispose();
  });

  it.each([0, 1.5, Number.NaN, 24 * 60 * 60_000 + 1])(
    "refuses %s when the session starts",
    async (maxPreparedTtlMs) => {
      const key = await createEd25519Key();
      await expect(
        harness(key, {}, { options: { maxPreparedTtlMs } }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    },
  );
});

describe("useCantonPrivy's describers, knownContracts and hintBase", () => {
  const command = mintOfferCommand();
  const describer: CantonChoiceDescriber = {
    templateId: MINT_OFFER,
    choice: command.ExerciseCommand.choice,
    describe: () => ({
      title: "Accept your grant",
      description: "Accept the shares you were granted.",
      buttonText: "Accept",
    }),
  };

  it("shows the app's prompt in the shared queue, read at each request, for its own hook only", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      existing: [`wallet::${key.fingerprint}`],
    });
    const shared = { partyLedger, sharedQueue: true };
    const { controller, render } = await harness(key, {}, shared);
    const other = await harness(key, {}, shared);
    const knownContracts = vi.fn(() => ({}));
    await controller.connect();
    await other.controller.connect();
    const queue = sharedConfirmQueue();
    const titleOf = async (from: typeof controller) => {
      const answer = from.getState().snapshot.provider!.request({
        method: "prepareExecuteAndWait",
        params: { commands: [command] },
      });
      answer.catch(() => {});
      await vi.waitFor(() => expect(queue.getSnapshot()).not.toBeNull());
      const open = queue.getSnapshot()!;
      expect(open.intent?.kind).toBe("transaction");
      queue.settle(open.id, false);
      await expect(answer).rejects.toMatchObject({ code: 4001 });
      return open.title;
    };
    expect(await titleOf(controller)).not.toBe("Accept your grant");
    render({ options: { describers: [describer], knownContracts } });
    expect(await titleOf(controller)).toBe("Accept your grant");
    expect(knownContracts).toHaveBeenCalled();
    expect(await titleOf(other.controller)).not.toBe("Accept your grant");
    controller.dispose();
    other.controller.dispose();
  });

  it.each(["describers", "knownContracts"] as const)(
    "refuses %s together with confirm",
    async (name) => {
      const key = await createEd25519Key();
      const value = name === "describers" ? [describer] : () => ({});
      await expect(
        harness(key, {}, { options: { [name]: value } }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringContaining(name),
      });
      const { controller, render } = await harness(key);
      expect(() => render({ options: { [name]: value } })).toThrow(name);
      controller.dispose();
    },
  );

  it("creates a party under hintBase", async () => {
    const key = await createEd25519Key();
    const { controller } = await harness(
      key,
      {},
      { options: { hintBase: "acme" } },
    );
    await controller.connect();
    expect(controller.getState().snapshot.partyId).toBe(
      `acme::${key.fingerprint}`,
    );
    controller.dispose();
  });
});

describe("useCantonPrivy's partyPolicy", () => {
  /** A participant too large to list: it answers no parties and `complete: false`. */
  async function cutShort(key: TestKey, existing: string) {
    const partyLedger = createTestPartyLedger({
      existing: [`${existing}::${key.fingerprint}`],
    });
    partyLedger.listPartiesMock.mockImplementation(async () => ({
      parties: [],
      complete: false,
    }));
    return partyLedger;
  }

  it("recovers the app's stored party when the participant's list is cut short", async () => {
    const key = await createEd25519Key();
    const partyLedger = await cutShort(key, "savings");
    const storedPartyId = `savings::${key.fingerprint}`;
    const { controller, confirm, render } = await harness(
      key,
      {},
      { partyLedger },
    );
    // The app's server answers after the mount.
    await controller.session.restore();
    render({ options: { partyPolicy: { storedPartyId } } });
    await controller.connect();
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.partyId).toBe(storedPartyId);
    expect(confirm).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
    controller.dispose();
  });

  it.each([
    ["no hint", true, undefined, "savings"],
    ["its hint", true, "savings", "savings"],
    ["no hint, the list cut short", false, undefined, "savings"],
    // Canton takes these; the rule for a hint a user types does not.
    ["a hint the rule for new ones refuses", true, undefined, "app:user_1"],
    ["a longer hint than a new one's", true, undefined, "a".repeat(45)],
    ["that hint, passed", true, "app:user_1", "app:user_1"],
  ])(
    "asks for the stored party again while it waits for its other hosts, never for a second one: %s",
    async (_name, complete, partyHint, storedHint) => {
      const key = await createEd25519Key();
      const partyLedger = createTestPartyLedger();
      partyLedger.listPartiesMock.mockImplementation(async () => ({
        parties: [],
        complete,
      }));
      const storedPartyId = `${storedHint}::${key.fingerprint}`;
      const { controller } = await harness(
        key,
        {},
        {
          partyLedger,
          partyHosting: {
            participants: [
              {
                participantUid: TEST_PARTICIPANT_UID,
                permission: "CONFIRMATION",
              },
              {
                participantUid: `second::1220${"cd".repeat(32)}`,
                permission: "CONFIRMATION",
              },
            ],
            confirmationThreshold: 2,
          },
          options: { partyPolicy: { storedPartyId } },
        },
      );
      const connect = () =>
        partyHint === undefined
          ? controller.connect()
          : controller.onboard({ partyHint });
      await connect();
      expect(controller.getState().error).toMatchObject({
        code: "LEDGER_OUTCOME_UNKNOWN",
        safeContext: { partyId: storedPartyId, partyPending: true },
      });
      expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
      partyLedger.parties.add(storedPartyId);
      await connect();
      expect(controller.getState().snapshot.partyId).toBe(storedPartyId);
      expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
      controller.dispose();
    },
  );

  it("still recovers a party made by connect itself without it", async () => {
    const key = await createEd25519Key();
    const partyLedger = await cutShort(key, "wallet");
    const { controller, confirm } = await harness(key, {}, { partyLedger });
    await controller.connect();
    expect(controller.getState().snapshot.partyId).toBe(
      `wallet::${key.fingerprint}`,
    );
    expect(confirm).not.toHaveBeenCalled();
    controller.dispose();
  });
});

describe("useCantonPrivy while excludedWalletAddresses is null", () => {
  it("selects, restores and creates nothing, and connect waits for the list", async () => {
    const organization = await createEd25519Key();
    const own = await createEd25519Key();
    const createWallet = vi.fn(async () => ({}));
    const partyLedger = createTestPartyLedger({
      existing: [`wallet::${organization.fingerprint}`],
    });
    const { controller, fetch, render } = await harness(
      own,
      {
        createWallet,
        user: {
          id: "did:privy:alice",
          linkedAccounts: [privyCantonWallet(organization)],
        },
      },
      { partyLedger, options: { excludedWalletAddresses: null } },
    );
    void controller.session.restore();
    const connected = controller.connect();
    expect(await pending(connected)).toBe(true);
    expect(controller.getState().snapshot).toMatchObject({
      phase: "wallet",
      walletStep: "loading",
      wallets: [],
      wallet: null,
    });
    // An unchanged render publishes nothing.
    const { snapshot } = controller.getState();
    render();
    expect(controller.getState().snapshot).toBe(snapshot);
    expect(fetch).not.toHaveBeenCalled();
    expect(createWallet).not.toHaveBeenCalled();
    render({
      options: { excludedWalletAddresses: [organization.address] },
      state: {
        user: {
          id: "did:privy:alice",
          linkedAccounts: [
            privyCantonWallet(organization),
            privyCantonWallet(own),
          ],
        },
      },
    });
    await connected;
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.partyId).toBe(
      `wallet::${own.fingerprint}`,
    );
    controller.dispose();
  });

  it("keeps a connected wallet but signs nothing once the list is unknown again", async () => {
    const key = await createEd25519Key();
    const { controller, render } = await harness(key);
    await controller.connect();
    const { provider } = controller.getState().snapshot;
    render({ options: { excludedWalletAddresses: null } });
    expect(controller.getState().snapshot.provider).toBe(provider);
    const send = () =>
      provider!.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()] },
      });
    await expect(send()).rejects.toMatchObject({ data: { submitted: false } });
    render({ options: { excludedWalletAddresses: [] } });
    expect(controller.getState().snapshot.provider).toBe(provider);
    await expect(send()).resolves.toBeDefined();
    controller.dispose();
  });

  it("starts the login once Privy is ready, before the list is known", async () => {
    const key = await createEd25519Key();
    const login = vi.fn(() => undefined);
    const { controller, render } = await harness(
      key,
      { ready: false, ...LOGGED_OUT, login },
      { options: { excludedWalletAddresses: null } },
    );
    void controller.connect();
    render({ state: { ready: true } });
    await vi.waitFor(() => expect(login).toHaveBeenCalledTimes(1));
    controller.dispose();
  });
});

describe("useCantonPrivy's error", () => {
  it("clears after the login and the restore recover the party", async () => {
    const key = await createEd25519Key();
    const { controller, render } = await harness(key, LOGGED_OUT, {
      partyLedger: createTestPartyLedger({
        existing: [`savings::${key.fingerprint}`],
      }),
      options: {
        partyPolicy: { storedPartyId: `savings::${key.fingerprint}` },
      },
    });
    const restored = controller.session.restore();
    await controller.connect();
    expect(controller.getState().error?.code).toBe("PRIVY_IDENTITY_REQUIRED");
    // An ordinary render keeps it.
    render();
    expect(controller.getState().error?.code).toBe("PRIVY_IDENTITY_REQUIRED");
    render({ state: loggedIn(key) });
    expect(controller.getState().error).toBeNull();
    await restored;
    await controller.session.restore();
    expect(controller.getState().snapshot.phase).toBe("ready");
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("clears when another call built a provider, not while the same one stays", async () => {
    const key = await createEd25519Key();
    const { controller, confirm } = await harness(key);
    confirm.mockResolvedValueOnce(false);
    await controller.connect();
    expect(controller.getState().error?.code).toBe("USER_REJECTED");
    await controller.session.connect();
    expect(controller.getState().error).toBeNull();
    confirm.mockResolvedValueOnce(false);
    await controller.onboard({ partyHint: "savings" });
    expect(controller.getState().snapshot.provider).not.toBeNull();
    expect(controller.getState().error?.code).toBe("USER_REJECTED");
    controller.dispose();
  });

  it("never shows one user's failure to the next, by a logout or a switch", async () => {
    const alice = await createEd25519Key();
    const bob = await createEd25519Key();
    const { controller, confirm, render } = await harness(alice);
    confirm.mockResolvedValueOnce(false);
    await controller.connect();
    expect(controller.getState().error?.code).toBe("USER_REJECTED");
    render({ state: LOGGED_OUT });
    expect(controller.getState().error).toBeNull();
    render({ state: loggedIn(bob, "did:privy:bob") });
    expect(controller.getState().error).toBeNull();
    confirm.mockResolvedValueOnce(false);
    await controller.connect();
    expect(controller.getState().error?.code).toBe("USER_REJECTED");
    render({ state: loggedIn(alice) });
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("drops the failure of a connect whose user logged out while it ran", async () => {
    const key = await createEd25519Key();
    const { controller, confirm, render } = await harness(key);
    confirm.mockImplementationOnce(() => new Promise<boolean>(() => {}));
    const connected = controller.connect();
    await vi.waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    render({ state: LOGGED_OUT });
    await connected;
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("keeps a failure when the same login's id arrives late", async () => {
    const key = await createEd25519Key();
    const { controller, confirm, render } = await harness(key, {
      user: { linkedAccounts: [privyCantonWallet(key)] },
    });
    confirm.mockResolvedValueOnce(false);
    await controller.connect();
    render({ state: loggedIn(key) });
    expect(controller.getState().error?.code).toBe("USER_REJECTED");
    controller.dispose();
  });
});

describe("useCantonPrivy's connect", () => {
  it("connects a disconnected provider again; a restore does not", async () => {
    const key = await createEd25519Key();
    const { controller } = await harness(key);
    await controller.connect();
    const provider = controller.getState().snapshot.provider!;
    await provider.request({ method: "disconnect" });
    await controller.session.restore();
    await expect(
      provider.request({ method: "isConnected" }),
    ).resolves.toMatchObject({ isConnected: false });
    await controller.connect();
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.provider).toBe(provider);
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()] },
      }),
    ).resolves.toBeDefined();
    controller.dispose();
  });

  it("runs two calls of one tick one after the other, with one approval and no busy error", async () => {
    const key = await createEd25519Key();
    const { controller, confirm, fetch } = await harness(key);
    await Promise.all([controller.connect(), controller.connect()]);
    // The config, a list for each call, then one party creation: neither call starts over when the other is busy.
    expect(fetch.mock.calls.length).toBeLessThan(10);
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.phase).toBe("ready");
    expect(confirm).toHaveBeenCalledTimes(1);
    controller.dispose();
  });

  it("ends a call that never answers at timeoutMs, and the next one works", async () => {
    const key = await createEd25519Key();
    const { controller, fetch, options, render } = await harness(
      key,
      {},
      { options: { timeoutMs: 250 } },
    );
    render({ options: { fetch: () => new Promise<Response>(() => {}) } });
    await controller.connect();
    expect(controller.getState().error).toMatchObject({
      code: "TRANSPORT_FAILED",
      category: "timeout",
      retryable: true,
    });
    options.current = { ...options.current, fetch: fetch as never };
    await controller.connect();
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("refuses an invalid timeoutMs when the session starts", async () => {
    const key = await createEd25519Key();
    await expect(
      harness(key, {}, { options: { timeoutMs: 0 } }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("ends with a retryable error when Privy is never ready, and recovers", async () => {
    const key = await createEd25519Key();
    const { controller, render } = await harness(key, { ready: false });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let settled = false;
      void controller.connect().then(() => (settled = true));
      await vi.advanceTimersByTimeAsync(CONNECT_PRIVY_WAIT_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect(settled).toBe(true);
      expect(controller.getState().error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        retryable: true,
        outcome: "not-submitted",
        message: expect.stringContaining("PrivyProvider"),
      });
    } finally {
      vi.useRealTimers();
    }
    render({ state: { ready: true } });
    await controller.connect();
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("does not run that bound while the app holds the wallet list", async () => {
    const key = await createEd25519Key();
    const { controller, render } = await harness(
      key,
      {},
      { options: { excludedWalletAddresses: null } },
    );
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let connected: Promise<void>;
    try {
      let settled = false;
      connected = controller.connect().then(() => void (settled = true));
      await vi.advanceTimersByTimeAsync(10 * CONNECT_PRIVY_WAIT_MS);
      expect(settled).toBe(false);
      // Privy itself drops out of ready while the app holds the list: its own bound runs from then on, and stops again.
      render({ state: { ready: false } });
      await vi.advanceTimersByTimeAsync(CONNECT_PRIVY_WAIT_MS - 1);
      render({ state: { ready: true } });
      await vi.advanceTimersByTimeAsync(CONNECT_PRIVY_WAIT_MS);
      expect(settled).toBe(false);
    } finally {
      vi.useRealTimers();
    }
    render({ options: { excludedWalletAddresses: [] } });
    await connected;
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });
});

describe("useCantonPrivy's config read across users", () => {
  it("reads the config again when the previous user's pending read fails", async () => {
    const alice = await createEd25519Key();
    const bob = await createEd25519Key();
    const { controller, fetch, options, render } = await harness(
      alice,
      {},
      {
        partyLedger: createTestPartyLedger({
          existing: [`savings::${bob.fingerprint}`],
        }),
        options: {
          partyPolicy: { storedPartyId: `savings::${bob.fingerprint}` },
        },
      },
    );
    let answerAlice: ((response: Response) => void) | undefined;
    let reads = 0;
    options.current = {
      ...options.current,
      fetch: ((input: string | URL | Request, init?: RequestInit) => {
        if ((init?.method ?? "GET") === "GET" && ++reads === 1) {
          return new Promise<Response>((resolve) => (answerAlice = resolve));
        }
        return fetch(input, init);
      }) as never,
    };
    void controller.session.restore();
    await vi.waitFor(() => expect(answerAlice).toBeDefined());
    render({ state: LOGGED_OUT });
    render({
      state: {
        ...loggedIn(bob, "did:privy:bob"),
        signRawHash: signRawHashWith(bob),
      },
    });
    const restored = controller.session.restore();
    await new Promise((resolve) => setTimeout(resolve, 10));
    answerAlice!(new Response("{}", { status: 401 }));
    await expect(restored).resolves.not.toBeNull();
    expect(reads).toBe(2);
    expect(controller.getState().error).toBeNull();
    expect(controller.getState().snapshot.partyId).toBe(
      `savings::${bob.fingerprint}`,
    );
    controller.dispose();
  });

  it("does so again for a third user, who joined the second one's read", async () => {
    const [alice, bob, carol] = await Promise.all([
      createEd25519Key(),
      createEd25519Key(),
      createEd25519Key(),
    ]);
    const { controller, fetch, options, render } = await harness(
      alice,
      {},
      {
        partyLedger: createTestPartyLedger({
          existing: [`savings::${carol.fingerprint}`],
        }),
        options: {
          partyPolicy: { storedPartyId: `savings::${carol.fingerprint}` },
        },
      },
    );
    const held: ((response: Response) => void)[] = [];
    let reads = 0;
    options.current = {
      ...options.current,
      fetch: ((input: string | URL | Request, init?: RequestInit) => {
        if ((init?.method ?? "GET") === "GET" && ++reads <= 2) {
          return new Promise<Response>((resolve) => held.push(resolve));
        }
        return fetch(input, init);
      }) as never,
    };
    const refused = () => new Response("{}", { status: 401 });
    const logIn = (key: TestKey, id: string) => {
      render({ state: LOGGED_OUT });
      render({
        state: { ...loggedIn(key, id), signRawHash: signRawHashWith(key) },
      });
      return controller.session.restore();
    };
    void controller.session.restore();
    await vi.waitFor(() => expect(held).toHaveLength(1));
    void logIn(bob, "did:privy:bob");
    await new Promise((resolve) => setTimeout(resolve, 10));
    held[0]!(refused());
    await vi.waitFor(() => expect(held).toHaveLength(2));
    const restored = logIn(carol, "did:privy:carol");
    await new Promise((resolve) => setTimeout(resolve, 10));
    held[1]!(refused());
    await expect(restored).resolves.not.toBeNull();
    expect(reads).toBe(3);
    expect(controller.getState().error).toBeNull();
    controller.dispose();
  });

  it("does not repeat a user's own failed read", async () => {
    const key = await createEd25519Key();
    const { controller, options } = await harness(key);
    const refuse = vi.fn(async () => new Response("{}", { status: 401 }));
    options.current = { ...options.current, fetch: refuse as never };
    await controller.connect();
    expect(controller.getState().error?.code).toBe("BACKEND_REFUSED");
    expect(refuse).toHaveBeenCalledTimes(1);
    controller.dispose();
  });
});

describe("useCantonPrivy's storage", () => {
  function memoryStorage() {
    const data = new Map<string, string>();
    const storage = (): CantonPrivyStorageLike => ({
      getItem: async (key) => data.get(key) ?? null,
      setItem: async (key, value) => void data.set(key, value),
      removeItem: async (key) => void data.delete(key),
    });
    return { data, storage };
  }

  it("is read at each use, so a new object at every render works", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger();
    const { data, storage } = memoryStorage();
    const { controller, render } = await harness(key, {}, { partyLedger });
    render({ options: { storage: storage() } });
    await controller.onboard({ partyHint: "savings" });
    expect([...data]).toEqual([
      [`canton-privy.party-prefix:${key.address}`, "savings"],
    ]);
    controller.dispose();
    const later = await harness(
      key,
      {},
      { partyLedger, options: { storage: storage() } },
    );
    await later.controller.session.restore();
    expect(later.controller.getState().snapshot.partyId).toBe(
      `savings::${key.fingerprint}`,
    );
    later.controller.dispose();
  });

  it("defaults to localStorage, and null keeps nothing", async () => {
    const key = await createEd25519Key();
    const { data, storage } = memoryStorage();
    vi.stubGlobal("localStorage", storage());
    try {
      const { controller, options } = await harness(key);
      await controller.onboard({ partyHint: "savings" });
      expect(data.size).toBe(0);
      const { storage: _dropped, ...rest } = options.current;
      options.current = rest;
      await controller.onboard({ partyHint: "spending" });
      expect([...data.values()]).toEqual(["spending"]);
      controller.dispose();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
