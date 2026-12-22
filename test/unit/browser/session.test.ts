/**
 * The framework-free Privy setup session (`createCantonPrivySession`): wallet selection, the returning visit, the
 * party step and the provider build, driven with fake Privy hook state (a Privy `canton` wallet and `signRawHash`)
 * over the real backend in memory.
 */
import { describe, expect, it, vi } from "vitest";

import {
  CantonProviderError,
  type CantonPrivyTransport,
  type Cip103Provider,
} from "../../../src/index.js";
import {
  createCantonPrivyFetchTransport,
  createPrivyIdentityTokenReader,
  createCantonPrivySession,
  type CantonPrivyTransportPurpose,
  type CantonPrivyHookState,
  type CantonPrivySession,
  type CantonPrivySessionContext,
  type CantonPrivySessionOptions,
  type CantonPrivyWriteLatch,
  type PrivyCantonBrowserWallet,
  type PrivyCantonSignRawHashInput,
  type CantonPrivyStorageLike,
} from "../../../src/browser.js";
import type { CantonPrivySessionDeps } from "../../../src/browser/session/context.js";
import { createCantonPrivySessionCore } from "../../../src/browser/session/create.js";
import {
  CONNECT_WALLET_WAIT_MS,
  SUPERSEDED_CREATE_HOLD_MS,
} from "../../../src/browser/session/helpers.js";
import {
  createCantonPrivyProvider,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
} from "../../../src/browser.js";
import { lookUpPartyCore } from "../../../src/provider/onboarding.js";
import {
  AUDIENCE,
  createEd25519Key,
  createTestBackend,
  createTestPartyLedger,
  type TestKey,
} from "../../support/index.js";
import { type CantonPrivyPartyPolicy } from "../../../src/browser.js";

const NETWORK_ID = "canton:devnet";

interface FakeWallet extends PrivyCantonBrowserWallet {
  readonly type: "wallet";
  readonly address: string;
  readonly publicKey: string;
  readonly chainType: string;
  readonly walletClientType: string;
}

/** The key as Privy's `canton` embedded wallet (a linked account of `usePrivy().user`). */
function embedded(key: TestKey): FakeWallet {
  return {
    type: "wallet",
    address: key.address,
    publicKey: key.privyPublicKey,
    chainType: "canton",
    walletClientType: "privy",
  };
}

/** A wallet the session must never take for Privy's embedded one (another wallet client). */
function external(key: TestKey): FakeWallet {
  return { ...embedded(key), walletClientType: "phantom" };
}

/** A Privy user whose `linkedAccounts` links `keys` as `canton` embedded wallets. */
function linkedUser(id: string, ...keys: TestKey[]) {
  return { id, linkedAccounts: keys.map(embedded) };
}

function memoryStorage(
  initial: Record<string, string> = {},
): CantonPrivyStorageLike & {
  readonly data: Map<string, string>;
} {
  const data = new Map(Object.entries(initial));
  return {
    data,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value);
    },
    removeItem: (key) => {
      data.delete(key);
    },
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flush(): Promise<void> {
  for (let i = 0; i < 10; i += 1) await Promise.resolve();
}

/** A session over the real backend in memory, with the given keys signing for their wallets. */
async function setup(
  options: {
    readonly keys?: readonly TestKey[];
    readonly existing?: (key: TestKey) => readonly string[];
    /** Parties the participant lists but does not host. */
    readonly notHosted?: (key: TestKey) => readonly string[];
    readonly list?: { readonly complete: boolean };
    readonly partyPolicy?: CantonPrivySessionContext["partyPolicy"];
    readonly storage?: CantonPrivyStorageLike | null;
    readonly session?: Partial<CantonPrivySessionOptions>;
    readonly deps?: Partial<CantonPrivySessionDeps>;
  } = {},
) {
  const keys = options.keys ?? [await createEd25519Key()];
  const existing = keys.flatMap((key) => options.existing?.(key) ?? []);
  const partyLedger = createTestPartyLedger({
    ...(options.list ? { list: options.list } : {}),
    existing,
    notHosted: keys.flatMap((key) => options.notHosted?.(key) ?? []),
  });
  const { backend } = await createTestBackend({ partyLedger });
  const purposes: CantonPrivyTransportPurpose[] = [];
  const signals: {
    purpose: CantonPrivyTransportPurpose;
    signal: AbortSignal;
  }[] = [];
  const client = (signal: AbortSignal): CantonPrivyTransport =>
    createCantonPrivyFetchTransport({
      url: "/api/canton",
      signal,
      fetch: async (_url, init) => {
        const response = await backend.handle(JSON.parse(String(init?.body)), {
          type: "session",
        });
        return new Response(JSON.stringify(response.body), {
          status: response.status,
        });
      },
    });
  let policy = options.partyPolicy;
  const loadContext = vi.fn(
    async (_signal: AbortSignal): Promise<CantonPrivySessionContext> => ({
      audience: AUDIENCE,
      networkId: NETWORK_ID,
      ...(policy ? { partyPolicy: policy } : {}),
    }),
  );
  const confirm = vi.fn(async () => true);
  const input: CantonPrivySessionOptions = {
    transport: ({ purpose, signal }) => {
      purposes.push(purpose);
      signals.push({ purpose, signal });
      return client(signal);
    },
    loadContext,
    confirm,
    storage: options.storage === undefined ? memoryStorage() : options.storage,
    ...options.session,
  };
  const session: CantonPrivySession<FakeWallet> = options.deps
    ? createCantonPrivySessionCore<FakeWallet>(input, {
        buildProvider: (o) => createCantonPrivyProvider(o),
        listParties: (o) => listCantonPrivyParties(o),
        onboard: (o) => onboardCantonPrivyParty(o),
        findParty: (o) =>
          lookUpPartyCore({
            client: o.transport,
            publicKeyDer: o.publicKeyDer,
            partyHint: o.partyHint,
            signal: o.signal,
          }),
        ...options.deps,
      })
    : createCantonPrivySession<FakeWallet>(input);
  const byAddress = new Map(keys.map((key) => [key.address, key]));
  const signRawHash = vi.fn(async (signInput: PrivyCantonSignRawHashInput) => {
    const key = byAddress.get(signInput.address);
    if (!key || signInput.chainType !== "canton") {
      throw new Error("unknown wallet");
    }
    return { signature: `0x${await key.signHex(signInput.hash.slice(2))}` };
  });
  const hook = (
    state: Partial<CantonPrivyHookState<FakeWallet>> = {},
  ): CantonPrivyHookState<FakeWallet> => ({
    ready: true,
    authenticated: true,
    user: null,
    walletsReady: true,
    wallets: keys.map(embedded),
    signRawHash,
    ...state,
  });
  return {
    keys,
    key: keys[0]!,
    session,
    partyLedger,
    purposes,
    signals,
    loadContext,
    confirm,
    signRawHash,
    hook,
    setPolicy: (next: CantonPrivySessionContext["partyPolicy"]) => {
      policy = next;
    },
  };
}

/**
 * A write latch shaped like node-sdk's `createWriteLatch` (src/wallets/latch.ts): single-flight, an epoch that
 * `bump()` ends, `dropped` / `unknown-outcome` for an abandoned run, and `refused` with a reason.
 */
function nodeLikeLatch() {
  const listeners = new Set<() => void>();
  let holder: { readonly id: number; readonly label: string } | null = null;
  let epoch = 0;
  let nextId = 1;
  let disposed = false;
  const running = new Set<AbortController>();
  const submitted: string[] = [];
  const notify = () => listeners.forEach((listener) => listener());
  const latch = {
    submitted,
    getSnapshot: () => ({ holder, epoch }),
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    async run<T>(
      label: string,
      fn: (context: {
        readonly signal: AbortSignal;
        markSubmitted(): void;
      }) => Promise<T>,
    ): Promise<{ readonly status: string; readonly reason?: string }> {
      if (disposed) return { status: "refused", reason: "disposed" };
      if (holder) return { status: "refused", reason: "busy" };
      const own = { id: nextId, label };
      nextId += 1;
      holder = own;
      const started = epoch;
      const controller = new AbortController();
      running.add(controller);
      let marked = false;
      notify();
      const current = () => !disposed && epoch === started;
      try {
        await fn({
          signal: controller.signal,
          markSubmitted: () => {
            marked = true;
            submitted.push(label);
          },
        });
        if (current()) return { status: "done" };
      } catch {
        if (current()) return { status: "failed" };
      } finally {
        running.delete(controller);
        if (holder === own) {
          holder = null;
          notify();
        }
      }
      return { status: marked ? "unknown-outcome" : "dropped" };
    },
    bump() {
      epoch += 1;
      for (const controller of [...running]) controller.abort();
      notify();
    },
    dispose() {
      disposed = true;
      epoch += 1;
      for (const controller of [...running]) controller.abort();
    },
  };
  return latch;
}

async function waitForPhase(
  session: CantonPrivySession<FakeWallet>,
  phase: string,
): Promise<void> {
  await vi.waitFor(() => {
    expect(session.getSnapshot().phase).toBe(phase);
  });
}

describe("wallet selection", () => {
  it("waits for login, then selects Privy's embedded wallet over an external one", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "login",
      walletStep: "loading",
      wallet: null,
    });
    t.session.update(t.hook({ wallets: [external(a!), embedded(b!)] }));
    const snapshot = t.session.getSnapshot();
    expect(snapshot.phase).toBe("load");
    expect(snapshot.wallet?.address).toBe(b!.address);
    expect(snapshot.keyFingerprint).toBe(b!.fingerprint);
    expect(snapshot.walletStep).toBe("select");
  });

  it("skips a listed wallet that cannot sign when it selects the default", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    // Listed first: a's address with b's key (mismatched), and a's address with no key.
    const mismatched: FakeWallet = {
      ...embedded(a!),
      publicKey: b!.privyPublicKey,
    };
    const keyless = {
      ...embedded(a!),
      publicKey: undefined,
    } as unknown as FakeWallet;
    for (const unusable of [mismatched, keyless]) {
      t.session.update(t.hook({ wallets: [unusable, embedded(b!)] }));
      const snapshot = t.session.getSnapshot();
      expect(snapshot.wallet?.address).toBe(b!.address);
      expect(snapshot.keyFingerprint).toBe(b!.fingerprint);
    }
  });

  it("drops the key when the selected wallet's metadata alone changes to an ineligible wallet", async () => {
    const [a] = [await createEd25519Key("a")];
    const t = await setup({ keys: [a!] });
    t.session.update(t.hook({ wallets: [embedded(a!)] }));
    expect(t.session.getSnapshot().keyFingerprint).toBe(a!.fingerprint);
    // Same address and key, another wallet client: the cached key must not keep it usable.
    t.session.update(t.hook({ wallets: [external(a!)] }));
    t.session.setWallet(a!.address);
    expect(t.session.getSnapshot().keyFingerprint).toBeNull();
  });

  it("reports the wallet step as codes (walletStep)", async () => {
    const t = await setup();
    t.session.update(t.hook({ walletsReady: false, wallets: [] }));
    expect(t.session.getSnapshot().walletStep).toBe("loading");
    t.session.update(t.hook({ wallets: [] }));
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "create",
      phase: "wallet",
    });
    t.session.update(
      t.hook({
        wallets: [],
        user: {
          linkedAccounts: [
            { type: "wallet", walletClientType: "privy", chainType: "canton" },
          ],
        },
      }),
    );
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
  });

  it("clears a step's failure on logout and on a change to another wallet or to none", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    t.session.update(t.hook({ wallets: [embedded(a!), embedded(b!)] }));
    t.loadContext.mockRejectedValue(new Error("offline"));

    await expect(t.session.load()).resolves.toEqual({ status: "failed" });
    expect(t.session.getSnapshot().error?.phase).toBe("load");
    t.session.update(t.hook({ authenticated: false }));
    expect(t.session.getSnapshot().error).toBeNull();

    // A later login: Privy's embedded wallet is selected at once when `linkedAccounts` links it.
    t.session.update(
      t.hook({
        wallets: [embedded(a!), embedded(b!)],
        user: linkedUser("alice", a!, b!),
      }),
    );
    await expect(t.session.load()).resolves.toEqual({ status: "failed" });
    // Selecting the same wallet again is no change: the failure stays.
    t.session.setWallet(t.session.getSnapshot().wallet!.address);
    expect(t.session.getSnapshot().error?.phase).toBe("load");
    const other =
      t.session.getSnapshot().wallet!.address === a!.address ? b! : a!;
    t.session.setWallet(other.address);
    expect(t.session.getSnapshot().error).toBeNull();

    await expect(t.session.load()).resolves.toEqual({ status: "failed" });
    expect(t.session.getSnapshot().error?.phase).toBe("load");
    t.session.setWallet(null);
    expect(t.session.getSnapshot().error).toBeNull();
  });

  it("is idempotent: the same hook state keeps the same snapshot", async () => {
    const t = await setup();
    const listener = vi.fn();
    t.session.subscribe(listener);
    const state = t.hook();
    t.session.update(state);
    const first = t.session.getSnapshot();
    t.session.update(state);
    t.session.update({ ...state });
    expect(t.session.getSnapshot()).toBe(first);
    expect(listener).toHaveBeenCalledTimes(1);
    expect(Object.isFrozen(first)).toBe(true);
  });

  it("holds a just-created wallet selected until Privy lists it", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("create");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
    // Privy lists another wallet first: the created one stays selected (not listed yet, so no wallet to show).
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      phase: "wallet",
    });
    t.session.update(
      t.hook({
        wallets: [external(other!), embedded(created!)],
        createWallet,
      }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
  });

  it("does not offer or run a second create while a just-created wallet is not listed yet", async () => {
    const created = await createEd25519Key("c");
    const t = await setup({ keys: [created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(t.hook({ wallets: [], createWallet }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    // Privy has not listed the new wallet nor linked it on the user yet: the step waits, never "create".
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "unlisted",
      phase: "wallet",
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
    // Listed: the hold clears and the wallet is selected.
    t.session.update(t.hook({ wallets: [embedded(created!)], createWallet }));
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "select",
      phase: "load",
    });
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
  });

  it("keeps the no-second-create hold when the app selects another wallet, or none", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    t.session.setWallet(null);
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    // The picker selects the listed external wallet: the selection moves, the hold stays.
    t.session.setWallet(other!.address);
    expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    // Nothing listed and nothing selected: still waiting for Privy, never "create".
    t.session.update(t.hook({ wallets: [], createWallet }));
    t.session.setWallet(null);
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "unlisted",
      wallet: null,
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
    // Listed, then a momentary empty list: the created wallet is selected and held, so still no "create".
    t.session.update(t.hook({ wallets: [embedded(created!)], createWallet }));
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "unlisted",
      phase: "load",
    });
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
    // A ready, non-empty list that drops it (the external wallet still listed) does not end the hold either: only a
    // logout or another user does, so "create" is never offered again for this user.
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    t.session.setWallet(null);
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("never creates a second wallet when Privy's list drops the created wallet but keeps a selected external one", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(
      t.hook({ wallets: [external(other!)], createWallet, user: {} }),
    );
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    t.session.update(
      t.hook({
        wallets: [external(other!), embedded(created!)],
        createWallet,
        user: {},
      }),
    );
    t.session.setWallet(other!.address);
    // The embedded wallet drops out for a moment while the external one stays listed and linkedAccounts is stale.
    t.session.update(
      t.hook({ wallets: [external(other!)], createWallet, user: {} }),
    );
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("selects the new user's wallet when another user is seen while a create is pending", async () => {
    const [mine, theirs] = [
      await createEd25519Key("a"),
      await createEd25519Key("b"),
    ];
    const t = await setup({ keys: [mine!, theirs!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(
      t.hook({ wallets: [], createWallet, user: { id: "did:privy:a" } }),
    );
    const result = t.session.createWallet();
    await flush();
    expect(t.session.getSnapshot().operation).toBe("create-wallet");
    t.session.update(
      t.hook({
        wallets: [embedded(theirs!)],
        createWallet,
        user: linkedUser("did:privy:b", theirs!),
      }),
    );
    // Selected at once, in the same update (linkedAccounts links it to the new user): the old user's create no longer
    // holds the selection.
    expect(t.session.getSnapshot().wallet?.address).toBe(theirs!.address);
    await expect(result).resolves.toEqual({ status: "superseded" });
    expect(t.session.getSnapshot()).toMatchObject({
      operation: null,
      phase: "load",
    });
    expect(t.session.getSnapshot().wallet?.address).toBe(theirs!.address);
    // The old user's late answer selects nothing for the new user.
    gate.resolve({ address: mine!.address });
    await flush();
    expect(t.session.getSnapshot().wallet?.address).toBe(theirs!.address);
  });

  it("selects a wallet listed while a create ran once Privy rejects the create", async () => {
    const other = await createEd25519Key("o");
    const t = await setup({ keys: [other!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(t.hook({ wallets: [], createWallet }));
    const result = t.session.createWallet();
    await flush();
    // Listed while the create runs: left alone, so the create is not superseded.
    t.session.update(t.hook({ wallets: [embedded(other!)], createWallet }));
    expect(t.session.getSnapshot()).toMatchObject({
      operation: "create-wallet",
      wallet: null,
    });
    gate.reject(new Error("privy failed"));
    await expect(result).resolves.toEqual({ status: "failed" });
    // The step is over: the only listed wallet is selected with no further update().
    expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
    expect(t.session.getSnapshot().walletStep).toBe("select");
  });

  it("never creates a second wallet when a listed created wallet is held over a momentary empty list", async () => {
    const created = await createEd25519Key("c");
    const t = await setup({ keys: [created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(t.hook({ wallets: [], createWallet }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    // Privy lists the wallet once, then answers a momentary empty list with linkedAccounts not updated yet.
    t.session.update(t.hook({ wallets: [embedded(created!)], createWallet }));
    t.session.update(t.hook({ wallets: [], createWallet, user: {} }));
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    // Even with the selection dropped, the wallet this session created holds until a non-empty list leaves it out.
    t.session.setWallet(null);
    t.session.update(t.hook({ wallets: [], createWallet, user: {} }));
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "unlisted",
      wallet: null,
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("never selects a wallet of another client, and creates the embedded wallet beside it across re-renders", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    // It cannot sign a canton raw hash: never auto-selected, and it does not block the create.
    expect(t.session.getSnapshot().wallet).toBeNull();
    const result = t.session.createWallet();
    await flush();
    // A re-render while Privy creates: the step keeps running.
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    expect(t.session.getSnapshot().operation).toBe("create-wallet");
    gate.resolve({ address: created!.address });
    await expect(result).resolves.toEqual({ status: "done" });
    t.session.update(
      t.hook({ wallets: [external(other!), embedded(created!)], createWallet }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("does not re-select a listed wallet over a running create after setWallet(null)", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    const state = t.hook({ wallets: [external(other!)], createWallet });
    t.session.update(state);
    // The user picks the other wallet, then clears it: a render before createWallet() selects nothing (a wallet of
    // another client is never auto-selected), and the create is still allowed.
    t.session.setWallet(other!.address);
    expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
    t.session.setWallet(null);
    t.session.update(state);
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "select",
      wallet: null,
    });
    const result = t.session.createWallet();
    await flush();
    // A render while Privy creates leaves the cleared selection alone: the create is not superseded.
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    expect(t.session.getSnapshot()).toMatchObject({
      operation: "create-wallet",
      wallet: null,
    });
    gate.resolve({ address: created!.address });
    await expect(result).resolves.toEqual({ status: "done" });
    t.session.update(
      t.hook({ wallets: [external(other!), embedded(created!)], createWallet }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("offers create when an external wallet held over an empty list is the user's only one", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    t.session.setWallet(other!.address);
    expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
    // The external wallet disconnects: Privy's list stays empty, the selection is held, and create is offered.
    t.session.update(t.hook({ wallets: [], createWallet, user: {} }));
    expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
    expect(t.session.getSnapshot().walletStep).toBe("create");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    t.session.update(t.hook({ wallets: [embedded(created!)], createWallet }));
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("releases the hold of a superseded create Privy never settles after a bounded time", async () => {
    vi.useFakeTimers();
    try {
      const [other, created] = [
        await createEd25519Key("o"),
        await createEd25519Key("c"),
      ];
      const t = await setup({ keys: [other!, created!] });
      const gate = deferred<{ readonly address: string }>();
      const createWallet = vi.fn(() => gate.promise);
      t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
      t.session.setWallet(null);
      const result = t.session.createWallet();
      await flush();
      // Running and current: the step itself holds, with no timer.
      await vi.advanceTimersByTimeAsync(SUPERSEDED_CREATE_HOLD_MS * 2);
      expect(t.session.getSnapshot().operation).toBe("create-wallet");
      t.session.setWallet(other!.address);
      await expect(result).resolves.toEqual({ status: "superseded" });
      t.session.setWallet(null);
      t.session.update(t.hook({ wallets: [], createWallet }));
      await vi.advanceTimersByTimeAsync(SUPERSEDED_CREATE_HOLD_MS - 1);
      expect(t.session.getSnapshot().walletStep).toBe("unlisted");
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "refused",
        reason: "wallet-exists",
      });
      // Bounded: past the limit, "create" is offered again.
      await vi.advanceTimersByTimeAsync(1);
      expect(t.session.getSnapshot().walletStep).toBe("create");
      // A late success still records the wallet: a second create is refused again.
      gate.resolve({ address: created!.address });
      await flush();
      expect(t.session.getSnapshot().walletStep).toBe("unlisted");
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "refused",
        reason: "wallet-exists",
      });
      expect(createWallet).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("releases the in-flight hold when the hook's createWallet throws synchronously", async () => {
    const created = await createEd25519Key("c");
    const t = await setup({ keys: [created!] });
    const createWallet = vi.fn((): Promise<{ readonly address: string }> => {
      throw new Error("privy threw");
    });
    t.session.update(t.hook({ wallets: [], createWallet }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "failed",
    });
    expect(t.session.getSnapshot().walletStep).toBe("create");
    createWallet.mockImplementation(async () => ({
      address: created!.address,
    }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(createWallet).toHaveBeenCalledTimes(2);
  });

  it("holds off a second create when a wallet change superseded a create Privy still finished", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    t.session.setWallet(null);
    const result = t.session.createWallet();
    await flush();
    expect(t.session.getSnapshot().operation).toBe("create-wallet");
    t.session.setWallet(other!.address);
    gate.resolve({ address: created!.address });
    await expect(result).resolves.toEqual({ status: "superseded" });
    expect(t.session.getSnapshot()).toMatchObject({ operation: null });
    expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("holds off a second create while a create a wallet change superseded is still running in Privy", async () => {
    const [other, created] = [
      await createEd25519Key("o"),
      await createEd25519Key("c"),
    ];
    const t = await setup({ keys: [other!, created!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    t.session.setWallet(null);
    const result = t.session.createWallet();
    await flush();
    t.session.setWallet(other!.address);
    await expect(result).resolves.toEqual({ status: "superseded" });
    expect(t.session.getSnapshot()).toMatchObject({ operation: null });
    // Privy has not answered yet: no second create, and the step never says "create".
    t.session.setWallet(null);
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    expect(createWallet).toHaveBeenCalledTimes(1);
    // Privy finishes: the hold moves to the created, unlisted wallet.
    gate.resolve({ address: created!.address });
    await flush();
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("releases the in-flight create hold when Privy rejects a superseded create", async () => {
    const other = await createEd25519Key("o");
    const t = await setup({ keys: [other!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    t.session.setWallet(null);
    const result = t.session.createWallet();
    await flush();
    t.session.setWallet(other!.address);
    await expect(result).resolves.toEqual({ status: "superseded" });
    t.session.setWallet(null);
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    gate.reject(new Error("privy failed"));
    await flush();
    expect(t.session.getSnapshot().walletStep).toBe("create");
  });

  it("drops a just-created wallet's hold on logout and on another user", async () => {
    const created = await createEd25519Key("c");
    const t = await setup({ keys: [created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(t.hook({ wallets: [], createWallet }));
    await t.session.createWallet();
    t.session.update(
      t.hook({ authenticated: false, wallets: [], createWallet }),
    );
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("create");

    // Another user (a new Privy `id` without a logout in between) is handled as a logout too.
    t.session.update(
      t.hook({ wallets: [], createWallet, user: { id: "did:privy:a" } }),
    );
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    t.session.update(
      t.hook({ wallets: [], createWallet, user: { id: "did:privy:a" } }),
    );
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    t.session.update(
      t.hook({ wallets: [], createWallet, user: { id: "did:privy:b" } }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "create",
      wallet: null,
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(createWallet).toHaveBeenCalledTimes(3);
  });

  it("tells the identity-token reader of every user change it sees", async () => {
    const userChanged = vi.fn();
    const t = await setup({
      session: { identityTokenReader: { userChanged } },
    });
    t.session.update(t.hook({ user: { id: "did:privy:a" } }));
    expect(userChanged).toHaveBeenCalledTimes(1);
    // The same user again, or an update with no id, is no change.
    t.session.update(t.hook({ user: { id: "did:privy:a" } }));
    t.session.update(t.hook({ user: null }));
    expect(userChanged).toHaveBeenCalledTimes(1);
    // A -> B -> A without a logout: two changes.
    t.session.update(t.hook({ user: { id: "did:privy:b" } }));
    t.session.update(t.hook({ user: { id: "did:privy:a" } }));
    expect(userChanged).toHaveBeenCalledTimes(3);
    // A logout and a login.
    t.session.update(t.hook({ authenticated: false, user: null }));
    t.session.update(t.hook({ user: { id: "did:privy:a" } }));
    expect(userChanged).toHaveBeenCalledTimes(5);
    // Each call names the new user (null after a logout), so a read that already sampled it keeps its fetch.
    expect(userChanged.mock.calls).toEqual([
      ["did:privy:a"],
      ["did:privy:b"],
      ["did:privy:a"],
      [null],
      ["did:privy:a"],
    ]);
    // A login whose update carries no id passes none: the reader then drops every pending fetch.
    t.session.update(t.hook({ authenticated: false, user: null }));
    t.session.update(t.hook({ user: null }));
    expect(userChanged).toHaveBeenLastCalledWith(undefined);
    // Its id, once it arrives, is pushed once.
    const before = userChanged.mock.calls.length;
    t.session.update(t.hook({ user: { id: "did:privy:b" } }));
    t.session.update(t.hook({ user: { id: "did:privy:b" } }));
    expect(userChanged.mock.calls.slice(before)).toEqual([["did:privy:b"]]);
    // A reader that throws does not break the session.
    userChanged.mockImplementation(() => {
      throw new Error("boom");
    });
    t.session.update(t.hook({ authenticated: false, user: null }));
    expect(t.session.getSnapshot().phase).toBe("login");
  });

  it("an id-less login whose first read finds no token still reads the user's token once the id arrives", async () => {
    let token: string | null = null;
    const fetch = vi.fn(async () => token);
    // The app's ref has no id either: only the session learns it.
    const reader = createPrivyIdentityTokenReader({
      current: () => null,
      fetch,
      userId: () => null,
    });
    const t = await setup({ session: { identityTokenReader: reader } });
    t.session.update(t.hook({ authenticated: false, user: null }));
    t.session.update(t.hook({ user: null }));
    await expect(reader()).resolves.toBeNull();
    token = "tok-b";
    t.session.update(t.hook({ user: { id: "did:privy:b" } }));
    await expect(reader()).resolves.toBe("tok-b");
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("lets a logout supersede the first createWallet while it is pending", async () => {
    const created = await createEd25519Key("c");
    const t = await setup({ keys: [created!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(t.hook({ wallets: [], createWallet }));
    const result = t.session.createWallet();
    await flush();
    expect(t.session.getSnapshot().operation).toBe("create-wallet");
    // Nothing is selected yet, but the step in flight belongs to the user who logs out.
    t.session.update(
      t.hook({ authenticated: false, wallets: [], createWallet }),
    );
    gate.resolve({ address: created!.address });
    await expect(result).resolves.toEqual({ status: "superseded" });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "login",
      operation: null,
      wallet: null,
    });
    // The create resolved for the logged-out user: it holds nothing for the next login.
    t.session.update(t.hook({ wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("create");
  });

  it("refuses a create Privy would refuse, and one without createWallet", async () => {
    const t = await setup();
    t.session.update(t.hook({ wallets: [] }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "create-wallet-unavailable",
    });
    t.session.update(
      t.hook({
        wallets: [],
        createWallet: async () => ({}),
        user: {
          linkedAccounts: [
            { type: "wallet", walletClientType: "privy", chainType: "canton" },
          ],
        },
      }),
    );
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    t.session.update(t.hook({ authenticated: false }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "logged-out",
    });
  });

  it("forgets the wallet, context, parties and party on logout", async () => {
    const t = await setup({ existing: (key) => [`alice::${key.fingerprint}`] });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("alice");
    await waitForPhase(t.session, "ready");
    const provider = t.session.getSnapshot().provider!;
    await provider.request({ method: "connect" });
    t.session.update(t.hook({ authenticated: false }));
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "login",
      wallet: null,
      context: null,
      parties: null,
      partyId: null,
      provider: null,
    });
    await vi.waitFor(async () => {
      expect(await provider.request({ method: "isConnected" })).toMatchObject({
        isConnected: false,
      });
    });
  });
});

describe("session controller", () => {
  it("keeps each method's name and declared parameter count", async () => {
    const t = await setup();
    const shape = Object.fromEntries(
      Object.entries(t.session).map(([key, value]: [string, unknown]) => [
        key,
        typeof value === "function"
          ? { name: value.name, length: value.length }
          : typeof value,
      ]),
    );
    expect(shape).toEqual({
      subscribe: { name: "subscribe", length: 1 },
      getSnapshot: { name: "getSnapshot", length: 0 },
      update: { name: "update", length: 1 },
      setWallet: { name: "setWallet", length: 1 },
      createWallet: { name: "createWallet", length: 0 },
      load: { name: "load", length: 0 },
      refreshParties: { name: "refreshParties", length: 0 },
      choose: { name: "choose", length: 1 },
      create: { name: "create", length: 1 },
      retry: { name: "retry", length: 0 },
      clearError: { name: "clearError", length: 0 },
      createBlocker: { name: "createBlocker", length: 1 },
      connect: { name: "connect", length: 1 },
      restore: { name: "restore", length: 0 },
      live: "object",
      dispose: { name: "dispose", length: 0 },
    });
  });
});

describe("load and the returning visit", () => {
  it("loads the context and lists the key's parties", async () => {
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
    });
    t.session.update(t.hook());
    await expect(t.session.load()).resolves.toEqual({ status: "done" });
    const snapshot = t.session.getSnapshot();
    expect(snapshot.phase).toBe("choose-party");
    expect(snapshot.context).toEqual({
      audience: AUDIENCE,
      networkId: NETWORK_ID,
    });
    expect(snapshot.parties).toEqual([
      {
        partyId: `alice::${t.key.fingerprint}`,
        partyHint: "alice",
        hostedHere: true,
        current: false,
        stored: false,
        listed: true,
        blocker: null,
        missing: false,
      },
    ]);
    expect(snapshot.partiesComplete).toBe(true);
    expect(snapshot.suggestedHint).toBe("wallet");
    expect(t.purposes).toEqual(["list-parties"]);
  });

  it("recovers the app's stored party first, then the hint this wallet used last", async () => {
    const key = await createEd25519Key();
    const storage = memoryStorage({
      [`app.party-prefix:${key.address}`]: "bob",
    });
    const stored = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`, `bob::${k.fingerprint}`],
      partyPolicy: { storedPartyId: `alice::${key.fingerprint}` },
      storage,
      session: { storageKey: "app" },
    });
    stored.session.update(stored.hook());
    await stored.session.load({ recoverPreferred: true });
    expect(stored.session.getSnapshot().partyId).toBe(
      `alice::${key.fingerprint}`,
    );
    expect(stored.purposes.filter((p) => p !== "provider")).toEqual([
      "list-parties",
      "recover-party",
    ]);
    // Recovery is not a choice: nothing remembered, no lastChoice.
    expect(stored.session.getSnapshot().lastChoice).toBeNull();

    const remembered = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`, `bob::${k.fingerprint}`],
      storage,
      session: { storageKey: "app" },
    });
    remembered.session.update(remembered.hook());
    await remembered.session.load({ recoverPreferred: true });
    expect(remembered.session.getSnapshot().partyId).toBe(
      `bob::${key.fingerprint}`,
    );
  });

  it("does not restore a stored party whose hint has surrounding whitespace: the load succeeds at choose-party", async () => {
    const key = await createEd25519Key();
    const t = await setup({
      keys: [key],
      existing: (k) => [`spaced ::${k.fingerprint}`],
      partyPolicy: { storedPartyId: `spaced ::${key.fingerprint}` },
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "choose-party",
      partyId: null,
      error: null,
    });
    expect(t.purposes).not.toContain("recover-party");
  });

  it("waits for the user when nothing is preferred, and without recoverPreferred", async () => {
    const t = await setup({ existing: (key) => [`alice::${key.fingerprint}`] });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "choose-party",
      partyId: null,
    });
    const s = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      partyPolicy: { storedPartyId: "" },
    });
    s.session.update(s.hook());
    await s.session.load();
    expect(s.session.getSnapshot().partyId).toBeNull();
  });

  it("offers and recovers the stored party a truncated list left out", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `old-name::${key.fingerprint}`;
    const t = await setup({
      keys: [key],
      list: { complete: false },
      existing: () => [storedPartyId],
      partyPolicy: { storedPartyId },
    });
    // The participant's scan ran out before the stored party.
    t.partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    t.session.update(t.hook());
    await t.session.load();
    const snapshot = t.session.getSnapshot();
    expect(snapshot.partiesComplete).toBe(false);
    expect(snapshot.parties).toEqual([
      expect.objectContaining({
        partyId: storedPartyId,
        stored: true,
        listed: false,
        blocker: null,
      }),
    ]);
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot().partyId).toBe(storedPartyId);
  });

  it("recovers by lookup only: a stored party the participant lacks waits at choose-party", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const latch = nodeLikeLatch();
    const t = await setup({
      keys: [key],
      list: { complete: false },
      partyPolicy: { storedPartyId },
      session: { latch },
    });
    t.partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    t.session.update(t.hook());
    await expect(t.session.load({ recoverPreferred: true })).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "choose-party",
      partyId: null,
      error: null,
    });
    // Looked up; no approval, no signature, no topology, no allocation, nothing marked submitted.
    expect(t.partyLedger.findPartyMock).toHaveBeenCalledWith(
      expect.objectContaining({ partyId: storedPartyId }),
    );
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
    expect(t.partyLedger.parties.has(storedPartyId)).toBe(false);
    expect(latch.submitted).toEqual([]);
  });

  it("refuses to choose a stored party a recovery found missing, after looking it up again: choosing never allocates", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const latch = nodeLikeLatch();
    const t = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`],
      partyPolicy: { storedPartyId },
      session: { latch },
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({ partyHint: "alice", missing: false }),
      expect.objectContaining({
        partyId: storedPartyId,
        listed: false,
        missing: true,
      }),
    ]);
    t.partyLedger.findPartyMock.mockClear();
    await expect(t.session.choose("gone")).resolves.toEqual({
      status: "refused",
      reason: "missing-party",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "choose-party",
      partyId: null,
      lastChoice: null,
      error: null,
    });
    // A missing row is looked up again (read-only), never refused up front on the stale mark.
    expect(t.partyLedger.findPartyMock).toHaveBeenCalledTimes(1);
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
    expect(t.partyLedger.parties.has(storedPartyId)).toBe(false);
    expect(t.purposes).toContain("choose-party");
    expect(t.purposes).not.toContain("create-party");
    expect(latch.submitted).toEqual([]);
    // The missing row's hint is free to create (the user's explicit action); a listed party still chooses.
    expect(t.session.createBlocker("gone")).toBeNull();
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: `alice::${key.fingerprint}`,
      lastChoice: { partyId: `alice::${key.fingerprint}`, recovered: true },
    });
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
    expect(latch.submitted).toEqual([]);
    await waitForPhase(t.session, "ready");
  });

  it("refuses a choice whose lookup misses at choose time, marking the row missing", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const latch = nodeLikeLatch();
    const t = await setup({
      keys: [key],
      partyPolicy: { storedPartyId },
      session: { latch },
    });
    t.session.update(t.hook());
    // A plain load does not look the stored party up: the row is not yet known to be missing.
    await t.session.load();
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({ partyId: storedPartyId, missing: false }),
    ]);
    expect(t.session.createBlocker("gone")).toBe("taken");
    await expect(t.session.choose("gone")).resolves.toEqual({
      status: "refused",
      reason: "missing-party",
    });
    expect(t.partyLedger.findPartyMock).toHaveBeenCalledWith(
      expect.objectContaining({ partyId: storedPartyId }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "choose-party",
      partyId: null,
      lastChoice: null,
      error: null,
      parties: [
        expect.objectContaining({ partyId: storedPartyId, missing: true }),
      ],
    });
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
    expect(t.purposes).not.toContain("create-party");
    expect(latch.submitted).toEqual([]);
    // Creating it is the user's explicit action, and clears the marker.
    expect(t.session.createBlocker("gone")).toBeNull();
    await expect(t.session.create("gone")).resolves.toEqual({ status: "done" });
    expect(t.session.getSnapshot().partyId).toBe(storedPartyId);
    expect(t.session.getSnapshot().parties?.some((row) => row.missing)).toBe(
      false,
    );
    expect(latch.submitted).toEqual(["privy"]);
  });

  it("restores through restore() once logged in, once per session", async () => {
    const key = await createEd25519Key();
    const storage = memoryStorage({
      [`canton-privy.party-prefix:${key.address}`]: "alice",
    });
    const t = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`],
      storage,
    });
    const option = t.session;
    void option.restore();
    await flush();
    expect(t.loadContext).not.toHaveBeenCalled();
    t.session.update(t.hook());
    await waitForPhase(t.session, "ready");
    expect(option.live.getRetainKey()).toBe(`alice::${key.fingerprint}`);
    expect(option.live.getProvider()).toBe(t.session.getSnapshot().provider);
    void option.restore();
    t.session.update(t.hook({ wallets: [embedded(key)] }));
    await flush();
    expect(t.loadContext).toHaveBeenCalledTimes(1);
  });

  it("restores the new wallet's parties after a switch, though the backend context is kept", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const storage = memoryStorage({
      [`canton-privy.party-prefix:${a!.address}`]: "alice",
      [`canton-privy.party-prefix:${b!.address}`]: "bob",
    });
    const t = await setup({
      keys: [a!, b!],
      existing: (k) =>
        k === a ? [`alice::${k.fingerprint}`] : [`bob::${k.fingerprint}`],
      storage,
    });
    const option = t.session;
    void option.restore();
    t.session.update(t.hook({ wallets: [embedded(a!), embedded(b!)] }));
    await waitForPhase(t.session, "ready");
    t.session.setWallet(b!.address);
    // The old context is still there, but b's parties are not: restore loads them.
    await waitForPhase(t.session, "ready");
    expect(option.live.getRetainKey()).toBe(`bob::${b!.fingerprint}`);
    expect(t.loadContext).toHaveBeenCalledTimes(2);
  });

  it("restores for a new login when a logout superseded the pending restore", async () => {
    const key = await createEd25519Key();
    const storage = memoryStorage({
      [`canton-privy.party-prefix:${key.address}`]: "alice",
    });
    const gate = deferred<CantonPrivySessionContext>();
    const t = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`],
      storage,
    });
    t.loadContext.mockImplementationOnce(() => gate.promise);
    const option = t.session;
    void option.restore();
    t.session.update(t.hook());
    await vi.waitFor(() => {
      expect(t.session.getSnapshot().operation).toBe("load");
    });
    // Logout and a new login while the first restore is still pending.
    t.session.update(t.hook({ authenticated: false }));
    // A later login: Privy's embedded wallet is selected at once when `linkedAccounts` links it.
    t.session.update(t.hook({ user: linkedUser("alice", key) }));
    gate.resolve({ audience: AUDIENCE, networkId: NETWORK_ID });
    await waitForPhase(t.session, "ready");
    expect(option.live.getRetainKey()).toBe(`alice::${key.fingerprint}`);
    expect(t.loadContext).toHaveBeenCalledTimes(2);
  });

  it("restores again after a logout and a new login, and when asked again after a failure", async () => {
    const key = await createEd25519Key();
    const storage = memoryStorage({
      [`canton-privy.party-prefix:${key.address}`]: "alice",
    });
    const t = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`],
      storage,
    });
    const option = t.session;
    void option.restore();
    t.session.update(t.hook());
    await waitForPhase(t.session, "ready");
    t.session.update(t.hook({ authenticated: false }));
    expect(t.session.getSnapshot().partyId).toBeNull();
    // The next login recovers the party again, with no further restore() call.
    // A later login: Privy's embedded wallet is selected at once when `linkedAccounts` links it.
    t.session.update(t.hook({ user: linkedUser("alice", key) }));
    await waitForPhase(t.session, "ready");
    expect(t.loadContext).toHaveBeenCalledTimes(2);
    expect(option.live.getRetainKey()).toBe(`alice::${key.fingerprint}`);

    // A restore that failed runs again when restore() is called again.
    const failing = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`],
      storage,
    });
    failing.loadContext.mockRejectedValueOnce(new Error("offline"));
    const again = failing.session;
    void again.restore();
    failing.session.update(failing.hook());
    await vi.waitFor(() => {
      expect(failing.session.getSnapshot().error?.phase).toBe("load");
    });
    void again.restore();
    await waitForPhase(failing.session, "ready");
    expect(failing.loadContext).toHaveBeenCalledTimes(2);
  });

  it("holds the selected wallet, its party and provider while Privy's list is loading or empty", async () => {
    const [key, other] = [
      await createEd25519Key("a"),
      await createEd25519Key("b"),
    ];
    const t = await setup({
      keys: [key!, other!],
      existing: (k) => [`alice::${k.fingerprint}`],
    });
    t.session.update(t.hook({ wallets: [embedded(key!)] }));
    await t.session.load();
    await t.session.choose("alice");
    await waitForPhase(t.session, "ready");
    const { provider, partyId } = t.session.getSnapshot();
    t.session.update(t.hook({ walletsReady: false, wallets: [] }));
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "ready",
      provider,
      partyId,
    });
    t.session.update(t.hook({ wallets: [] }));
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "ready",
      provider,
      partyId,
    });
    expect(t.session.getSnapshot().wallet?.address).toBe(key!.address);
    // A definitive list without the wallet drops it.
    t.session.update(t.hook({ wallets: [embedded(other!)] }));
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: null,
      provider: null,
    });
    expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
  });

  it("observes a step's work even when its context ended before the guard, so a late rejection is handled", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      let session: CantonPrivySession<FakeWallet> | null = null;
      let hookState: CantonPrivyHookState<FakeWallet> | null = null;
      const late = new Error("aborted late");
      const t = await setup({
        session: {
          loadContext: () => {
            // The user logs out while the work starts: the step's signal is aborted before it is guarded.
            session!.update({ ...hookState!, authenticated: false });
            return new Promise((_resolve, reject) => {
              setTimeout(() => reject(late), 0);
            });
          },
        },
      });
      session = t.session;
      hookState = t.hook();
      t.session.update(hookState);
      await expect(t.session.load()).resolves.toEqual({
        status: "superseded",
      });
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("aborts a load whose wallet changed and publishes nothing", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const gate = deferred<CantonPrivySessionContext>();
    let seen: AbortSignal | null = null;
    const t = await setup({
      keys: [a!, b!],
      session: {
        loadContext: (signal) => {
          seen = signal;
          return gate.promise;
        },
      },
    });
    t.session.update(t.hook({ wallets: [embedded(a!), embedded(b!)] }));
    const pending = t.session.load();
    await flush();
    expect(t.session.getSnapshot()).toMatchObject({
      operation: "load",
      busy: true,
    });
    t.session.setWallet(b!.address);
    expect(seen!.aborted).toBe(true);
    await expect(pending).resolves.toEqual({ status: "superseded" });
    gate.resolve({ audience: AUDIENCE, networkId: NETWORK_ID });
    await flush();
    expect(t.session.getSnapshot()).toMatchObject({
      context: null,
      operation: null,
      busy: false,
      error: null,
    });
  });

  it("stores a failure with its step, and a new step clears it", async () => {
    const failure = new Error("no synchronizer");
    const loadContext = vi
      .fn<CantonPrivySessionOptions["loadContext"]>()
      .mockRejectedValueOnce(failure)
      .mockResolvedValue({ audience: AUDIENCE, networkId: NETWORK_ID });
    const t = await setup({ session: { loadContext } });
    t.session.update(t.hook());
    await expect(t.session.load()).resolves.toEqual({ status: "failed" });
    expect(t.session.getSnapshot().error).toEqual({
      phase: "load",
      error: failure,
    });
    t.session.clearError();
    expect(t.session.getSnapshot().error).toBeNull();
    loadContext.mockRejectedValueOnce(failure);
    await t.session.load();
    expect(t.session.getSnapshot().error).not.toBeNull();
    await expect(t.session.load()).resolves.toEqual({ status: "done" });
    expect(t.session.getSnapshot().error).toBeNull();
  });

  it("refuses steps without login, wallet or load", async () => {
    const t = await setup();
    await expect(t.session.load()).resolves.toEqual({
      status: "refused",
      reason: "logged-out",
    });
    t.session.update(t.hook({ wallets: [] }));
    await expect(t.session.load()).resolves.toEqual({
      status: "refused",
      reason: "no-wallet",
    });
    t.session.update(t.hook());
    await expect(t.session.refreshParties()).resolves.toEqual({
      status: "refused",
      reason: "not-loaded",
    });
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "refused",
      reason: "not-loaded",
    });
    await expect(t.session.create("alice")).resolves.toEqual({
      status: "refused",
      reason: "not-loaded",
    });
  });
});

describe("the party step", () => {
  it("refuses, without throwing, to choose a listed party whose hint has surrounding whitespace", async () => {
    const key = await createEd25519Key();
    const t = await setup({
      keys: [key],
      existing: (k) => [`spaced ::${k.fingerprint}`],
    });
    t.session.update(t.hook());
    await t.session.load();
    await expect(t.session.choose("spaced ")).resolves.toEqual({
      status: "refused",
      reason: "unsupported-hint",
    });
  });

  it("uses an existing party by its old hint without validating it, and remembers it", async () => {
    const key = await createEd25519Key();
    const oldHint = `fairmint-${"x".repeat(44)}`;
    const storage = memoryStorage();
    const t = await setup({
      keys: [key],
      existing: (k) => [`${oldHint}::${k.fingerprint}`],
      storage,
    });
    t.session.update(t.hook());
    await t.session.load();
    await expect(t.session.choose("nope")).resolves.toEqual({
      status: "refused",
      reason: "unknown-party",
    });
    // A hint is never trimmed: the listed hint exactly.
    await expect(t.session.choose(` ${oldHint} `)).resolves.toEqual({
      status: "refused",
      reason: "unknown-party",
    });
    await expect(t.session.choose(oldHint)).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: `${oldHint}::${key.fingerprint}`,
      lastChoice: {
        partyId: `${oldHint}::${key.fingerprint}`,
        recovered: true,
        policyFollowed: null,
      },
    });
    expect(t.purposes).toContain("choose-party");
    expect(storage.data.get(`canton-privy.party-prefix:${key.address}`)).toBe(
      oldHint,
    );
    await waitForPhase(t.session, "ready");
    expect(t.session.getSnapshot().parties?.[0]?.current).toBe(true);
  });

  it("blocks a create by policy or a taken hint, and checks the name", async () => {
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      partyPolicy: { choiceBlocker: "held elsewhere" },
    });
    t.session.update(t.hook());
    await t.session.load();
    expect(t.session.createBlocker("new")).toBe("policy");
    await expect(t.session.create("new")).resolves.toEqual({
      status: "refused",
      reason: "policy",
    });
    const s = await setup({ existing: (key) => [`alice::${key.fingerprint}`] });
    s.session.update(s.hook());
    await s.session.load();
    expect(s.session.createBlocker("alice")).toBe("taken");
    expect(s.session.createBlocker(" ")).toBe("empty");
    expect(s.session.createBlocker("a b")).toBe("charset");
    expect(s.session.createBlocker("x".repeat(41))).toBe("too-long");
    expect(s.session.createBlocker("bob")).toBeNull();
    await expect(s.session.create("alice")).resolves.toEqual({
      status: "refused",
      reason: "taken",
    });
  });

  it("creates a party, lists again and reports whether the stored party followed", async () => {
    const key = await createEd25519Key();
    const t = await setup({ keys: [key] });
    t.session.update(t.hook());
    await t.session.load();
    expect(t.session.getSnapshot().parties).toEqual([]);
    // The app's server stores the created party: the re-read policy names it.
    t.setPolicy({ storedPartyId: `bob::${key.fingerprint}` });
    await expect(t.session.create("bob")).resolves.toEqual({ status: "done" });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: `bob::${key.fingerprint}`,
      lastChoice: { recovered: false, policyFollowed: true },
      context: { partyPolicy: { storedPartyId: `bob::${key.fingerprint}` } },
    });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({
        partyHint: "bob",
        current: true,
        stored: true,
      }),
    ]);
    expect(t.purposes.filter((p) => p !== "provider")).toEqual([
      "list-parties",
      "create-party",
      "list-parties",
    ]);
    // Topology approved in the app's dialog (auto is not requested: Privy's prompt is the default).
    expect(t.signRawHash).toHaveBeenCalled();
  });

  it("reports a stored party that did not follow the choice, and a failed re-read as null", async () => {
    const key = await createEd25519Key();
    const t = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`, `bob::${k.fingerprint}`],
      partyPolicy: { storedPartyId: `alice::${key.fingerprint}` },
    });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("bob");
    expect(t.session.getSnapshot().lastChoice?.policyFollowed).toBe(false);
    const refreshPolicy = vi.fn(async () => {
      throw new Error("offline");
    });
    const s = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`],
      session: { refreshPolicy },
    });
    s.session.update(s.hook());
    await s.session.load();
    await expect(s.session.choose("alice")).resolves.toEqual({
      status: "done",
    });
    expect(s.session.getSnapshot().lastChoice?.policyFollowed).toBeNull();
  });

  it("replaces the cached policy after every successful refresh, and keeps it only when one fails", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `alice::${key.fingerprint}`;
    const refreshPolicy = vi
      .fn<
        (signal: AbortSignal) => Promise<CantonPrivyPartyPolicy | undefined>
      >()
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce(undefined);
    const t = await setup({
      keys: [key],
      existing: (k) => [`alice::${k.fingerprint}`, `bob::${k.fingerprint}`],
      partyPolicy: { storedPartyId },
      session: { refreshPolicy },
    });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("bob");
    // A failed refresh keeps the policy it had.
    expect(t.session.getSnapshot().context?.partyPolicy).toEqual({
      storedPartyId,
    });
    await t.session.choose("alice");
    // A successful refresh with no policy clears it.
    expect(t.session.getSnapshot().context?.partyPolicy).toBeUndefined();
    expect(refreshPolicy).toHaveBeenCalledTimes(2);
  });

  it("passes the backend's refusal reason through untouched", async () => {
    const refusal = new CantonProviderError(-32000, "Party not allowed.", {
      reason: "Trading records name your stored party.",
    });
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      deps: {
        findParty: async () => {
          throw refusal;
        },
      },
    });
    t.session.update(t.hook());
    await t.session.load();
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "failed",
    });
    expect(t.session.getSnapshot().partyId).toBeNull();
    const { error } = t.session.getSnapshot();
    expect(error?.phase).toBe("choose-party");
    expect(error?.error).toBe(refusal);
    expect((error?.error as CantonProviderError).reason).toBe(
      "Trading records name your stored party.",
    );
  });
});

/** `findParty` through the real client, with the backend answering -32601: a failed lookup, not an answer. */
const failingLookup: Partial<CantonPrivySessionDeps> = {
  findParty: (o) =>
    lookUpPartyCore({
      client: {
        call: async (op, account, params, options) => {
          if (op === "findParty") {
            throw new CantonProviderError(-32601, "Unknown operation.");
          }
          return o.transport.call(op, account, params, options);
        },
      },
      publicKeyDer: o.publicKeyDer,
      partyHint: o.partyHint,
      signal: o.signal,
    }),
};

describe("the party lookup: not found versus a failed lookup", () => {
  it("fails the choice when the lookup fails (-32601): binds nothing, and the listed hint stays taken", async () => {
    const latch = nodeLikeLatch();
    const onboardCalls = vi.fn();
    const onboard: CantonPrivySessionDeps["onboard"] = (o) => {
      onboardCalls();
      return onboardCantonPrivyParty(o);
    };
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      session: { latch },
      deps: { ...failingLookup, onboard },
    });
    t.session.update(t.hook());
    await t.session.load();
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({
        partyHint: "alice",
        listed: true,
        missing: false,
      }),
    ]);
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "failed",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: null,
      lastChoice: null,
      provider: null,
      error: expect.objectContaining({ phase: "choose-party" }),
      parties: [expect.objectContaining({ listed: true, missing: false })],
    });
    expect(t.session.createBlocker("alice")).toBe("taken");
    await expect(t.session.create("alice")).resolves.toEqual({
      status: "refused",
      reason: "taken",
    });
    expect(onboardCalls).not.toHaveBeenCalled();
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
    expect(latch.submitted).toEqual([]);
  });

  it("fails the recovery when the lookup fails: never marks an unlisted stored party missing, and binds nothing", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const latch = nodeLikeLatch();
    const onboardCalls = vi.fn();
    const onboard: CantonPrivySessionDeps["onboard"] = (o) => {
      onboardCalls();
      return onboardCantonPrivyParty(o);
    };
    // The participant has the party but its list leaves it out.
    const t = await setup({
      keys: [key],
      existing: () => [storedPartyId],
      list: { complete: false },
      partyPolicy: { storedPartyId },
      session: { latch },
      deps: { ...failingLookup, onboard },
    });
    t.partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    t.session.update(t.hook());
    await expect(t.session.load({ recoverPreferred: true })).resolves.toEqual({
      status: "failed",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: null,
      lastChoice: null,
      parties: [
        expect.objectContaining({
          partyId: storedPartyId,
          listed: false,
          missing: false,
        }),
      ],
    });
    // Not known to be missing, so its hint stays taken: creating it would sign a topology for an existing party.
    expect(t.session.createBlocker("gone")).toBe("taken");
    await expect(t.session.choose("gone")).resolves.toEqual({
      status: "failed",
    });
    await expect(t.session.create("gone")).resolves.toEqual({
      status: "refused",
      reason: "taken",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: null,
      lastChoice: null,
      parties: [expect.objectContaining({ missing: false })],
    });
    expect(onboardCalls).not.toHaveBeenCalled();
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
    expect(t.purposes).not.toContain("create-party");
    expect(latch.submitted).toEqual([]);
  });

  it("refuses a listed party the lookup positively misses, without marking it missing", async () => {
    const t = await setup({ existing: (key) => [`alice::${key.fingerprint}`] });
    t.session.update(t.hook());
    await t.session.load();
    t.partyLedger.findPartyMock.mockResolvedValueOnce({ exists: false });
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "refused",
      reason: "missing-party",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: null,
      parties: [expect.objectContaining({ listed: true, missing: false })],
    });
    expect(t.session.createBlocker("alice")).toBe("taken");
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("never binds a listed party this participant does not host, whether the lookup misses or fails", async () => {
    for (const deps of [failingLookup, {}]) {
      const latch = nodeLikeLatch();
      const t = await setup({
        notHosted: (key) => [`bob::${key.fingerprint}`],
        session: { latch },
        deps,
      });
      t.session.update(t.hook());
      await t.session.load();
      expect(t.session.getSnapshot().parties).toEqual([
        expect.objectContaining({
          partyHint: "bob",
          listed: true,
          blocker: "not-hosted",
          missing: false,
        }),
      ]);
      await expect(t.session.choose("bob")).resolves.toEqual(
        deps === failingLookup
          ? { status: "failed" }
          : { status: "refused", reason: "missing-party" },
      );
      expect(t.session.getSnapshot()).toMatchObject({
        partyId: null,
        lastChoice: null,
        provider: null,
        parties: [expect.objectContaining({ listed: true, missing: false })],
      });
      expect(t.session.createBlocker("bob")).toBe("taken");
      expect(t.partyLedger.allocate).not.toHaveBeenCalled();
      expect(latch.submitted).toEqual([]);
    }
  });

  it("never binds a listed preferred party by its listed ID when the lookup fails", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `alice::${key.fingerprint}`;
    const latch = nodeLikeLatch();
    const t = await setup({
      keys: [key],
      existing: () => [storedPartyId],
      partyPolicy: { storedPartyId },
      session: { latch },
      deps: failingLookup,
    });
    t.session.update(t.hook());
    await expect(t.session.load({ recoverPreferred: true })).resolves.toEqual({
      status: "failed",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: null,
      lastChoice: null,
      provider: null,
      parties: [expect.objectContaining({ listed: true, missing: false })],
    });
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
    expect(latch.submitted).toEqual([]);
  });

  it("keeps an unlisted party's missing mark when the parties are listed again", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const t = await setup({
      keys: [key],
      partyPolicy: { storedPartyId },
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({ partyId: storedPartyId, missing: true }),
    ]);
    expect(t.session.createBlocker("gone")).toBeNull();
    await expect(t.session.refreshParties()).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({
        partyId: storedPartyId,
        listed: false,
        missing: true,
      }),
    ]);
    expect(t.session.createBlocker("gone")).toBeNull();
    await expect(t.session.load()).resolves.toEqual({ status: "done" });
    expect(t.session.getSnapshot().parties?.[0]?.missing).toBe(true);
    // Listed again: the mark goes.
    t.partyLedger.parties.add(storedPartyId);
    await expect(t.session.refreshParties()).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({
        partyId: storedPartyId,
        listed: true,
        missing: false,
      }),
    ]);
    expect(t.session.createBlocker("gone")).toBe("taken");
  });

  it.each([
    [
      "refreshParties",
      (t: { session: CantonPrivySession<FakeWallet> }) =>
        t.session.refreshParties(),
    ],
    [
      "load",
      (t: { session: CantonPrivySession<FakeWallet> }) => t.session.load(),
    ],
  ] as const)(
    "drops a missing mark once %s lists the party, so it does not come back when delisted",
    async (_name, relist) => {
      const key = await createEd25519Key();
      const storedPartyId = `gone::${key.fingerprint}`;
      const t = await setup({ keys: [key], partyPolicy: { storedPartyId } });
      t.session.update(t.hook());
      await t.session.load({ recoverPreferred: true });
      expect(t.session.getSnapshot().parties).toEqual([
        expect.objectContaining({ partyId: storedPartyId, missing: true }),
      ]);
      // The party appears and a new list lists it.
      t.partyLedger.parties.add(storedPartyId);
      await expect(relist(t)).resolves.toEqual({ status: "done" });
      expect(t.session.getSnapshot().parties).toEqual([
        expect.objectContaining({
          partyId: storedPartyId,
          listed: true,
          missing: false,
        }),
      ]);
      // It leaves the list again: nothing looked it up since, so it is not known to be missing.
      t.partyLedger.parties.delete(storedPartyId);
      await expect(relist(t)).resolves.toEqual({ status: "done" });
      expect(t.session.getSnapshot()).toMatchObject({
        partyId: null,
        parties: [
          expect.objectContaining({
            partyId: storedPartyId,
            listed: false,
            missing: false,
          }),
        ],
      });
      expect(t.session.createBlocker("gone")).toBe("taken");
    },
  );

  it("never marks a listed party missing, so it does not show missing once delisted", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `alice::${key.fingerprint}`;
    const t = await setup({
      keys: [key],
      existing: () => [storedPartyId],
      partyPolicy: { storedPartyId },
    });
    t.session.update(t.hook());
    await t.session.load();
    t.partyLedger.findPartyMock.mockResolvedValueOnce({ exists: false });
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "refused",
      reason: "missing-party",
    });
    // The participant drops it from the list; nothing looked it up since, so it is not known to be missing.
    t.partyLedger.parties.delete(storedPartyId);
    await expect(t.session.refreshParties()).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({
        partyId: storedPartyId,
        listed: false,
        missing: false,
      }),
    ]);
    expect(t.session.createBlocker("alice")).toBe("taken");
  });

  it("chooses a missing party that appeared since, clearing its mark", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const t = await setup({
      keys: [key],
      list: { complete: false },
      partyPolicy: { storedPartyId },
    });
    t.partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({ partyId: storedPartyId, missing: true }),
    ]);
    // Another device created it meanwhile.
    t.partyLedger.parties.add(storedPartyId);
    await expect(t.session.choose("gone")).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: storedPartyId,
      lastChoice: { partyId: storedPartyId, recovered: true },
      parties: [
        expect.objectContaining({ partyId: storedPartyId, missing: false }),
      ],
    });
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("clears a missing mark when a later recovery finds the party", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const t = await setup({
      keys: [key],
      list: { complete: false },
      partyPolicy: { storedPartyId },
    });
    t.partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: null,
      parties: [
        expect.objectContaining({ partyId: storedPartyId, missing: true }),
      ],
    });
    // Another device created it meanwhile; the next recovery finds and binds it, and the mark goes.
    t.partyLedger.parties.add(storedPartyId);
    await expect(t.session.load({ recoverPreferred: true })).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      partyId: storedPartyId,
      parties: [
        expect.objectContaining({
          partyId: storedPartyId,
          current: true,
          listed: false,
          missing: false,
        }),
      ],
    });
    expect(t.session.createBlocker("gone")).toBe("taken");
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("drops a missing mark once a choice's re-list lists the party", async () => {
    const key = await createEd25519Key();
    const storedPartyId = `gone::${key.fingerprint}`;
    const t = await setup({
      keys: [key],
      partyPolicy: { storedPartyId },
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(t.session.getSnapshot().parties).toEqual([
      expect.objectContaining({ partyId: storedPartyId, missing: true }),
    ]);
    // The party appears, and the re-list after creating another one lists it: the mark goes.
    t.partyLedger.parties.add(storedPartyId);
    await expect(t.session.create("bob")).resolves.toEqual({ status: "done" });
    expect(
      t.session
        .getSnapshot()
        .parties?.find((row) => row.partyId === storedPartyId),
    ).toMatchObject({ listed: true, missing: false });
    // It leaves the list again: the old mark does not come back with it.
    t.partyLedger.parties.delete(storedPartyId);
    await expect(t.session.create("carol")).resolves.toEqual({
      status: "done",
    });
    expect(
      t.session
        .getSnapshot()
        .parties?.find((row) => row.partyId === storedPartyId),
    ).toMatchObject({ listed: false, missing: false });
  });

  it("passes an onboarding refusal's reason through untouched on create", async () => {
    const refusal = new CantonProviderError(-32000, "Party not allowed.", {
      reason: "Your organization does not allow another party.",
    });
    const t = await setup({
      deps: {
        onboard: async () => {
          throw refusal;
        },
      },
    });
    t.session.update(t.hook());
    await t.session.load();
    await expect(t.session.create("alice")).resolves.toEqual({
      status: "failed",
    });
    expect(t.session.getSnapshot().partyId).toBeNull();
    const { error } = t.session.getSnapshot();
    expect(error?.phase).toBe("create-party");
    expect(error?.error).toBe(refusal);
    expect((error?.error as CantonProviderError).reason).toBe(
      "Your organization does not allow another party.",
    );
  });
});

describe("the provider", () => {
  it("rebuilds on a party change and disconnects the old provider", async () => {
    const t = await setup({
      existing: (key) => [
        `alice::${key.fingerprint}`,
        `bob::${key.fingerprint}`,
      ],
    });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("alice");
    await waitForPhase(t.session, "ready");
    const first = t.session.getSnapshot().provider!;
    await first.request({ method: "connect" });
    const providerSignal = t.signals.find((s) => s.purpose === "provider")!;
    await t.session.choose("bob");
    expect(providerSignal.signal.aborted).toBe(true);
    await waitForPhase(t.session, "ready");
    const second = t.session.getSnapshot().provider!;
    expect(second).not.toBe(first);
    expect(await first.request({ method: "isConnected" })).toMatchObject({
      isConnected: false,
    });
    await second.request({ method: "connect" });
    expect(await second.request({ method: "getPrimaryAccount" })).toMatchObject(
      { partyId: `bob::${t.key.fingerprint}` },
    );
  });

  it("disconnects a provider whose build finished after its context ended", async () => {
    const builds: ReturnType<
      typeof deferred<Awaited<ReturnType<typeof createCantonPrivyProvider>>>
    >[] = [];
    const t = await setup({
      existing: (key) => [
        `alice::${key.fingerprint}`,
        `bob::${key.fingerprint}`,
      ],
      deps: {
        buildProvider: () => {
          const gate =
            deferred<Awaited<ReturnType<typeof createCantonPrivyProvider>>>();
          builds.push(gate);
          return gate.promise;
        },
      },
    });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("alice");
    expect(builds).toHaveLength(1);
    expect(t.session.getSnapshot().phase).toBe("build-provider");
    await t.session.choose("bob");
    expect(builds).toHaveLength(2);
    // The first build resolves late: it is disconnected, never published.
    const late = await createCantonPrivyProvider({
      wallet: {
        kind: "user",
        privyWallet: embedded(t.key),
        signRawHash: t.signRawHash,
        appConfirm: t.confirm,
      },
      audience: AUDIENCE,
      partyId: `alice::${t.key.fingerprint}`,
      networkId: NETWORK_ID,
      transport: { call: async () => ({}) as never },
    });
    await late.request({ method: "connect" });
    builds[0]!.resolve(late);
    await flush();
    expect(t.session.getSnapshot().provider).toBeNull();
    expect(await late.request({ method: "isConnected" })).toMatchObject({
      isConnected: false,
    });
  });

  it("stores a build failure and retries it", async () => {
    const failure = new Error("build failed");
    const buildProvider = vi
      .fn<(options: never) => ReturnType<typeof createCantonPrivyProvider>>()
      .mockRejectedValueOnce(failure)
      .mockImplementation((options) => createCantonPrivyProvider(options));
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      deps: { buildProvider: (options) => buildProvider(options as never) },
    });
    t.session.update(t.hook());
    expect(t.session.retry()).toEqual({
      status: "refused",
      reason: "nothing-to-retry",
    });
    await t.session.load();
    await t.session.choose("alice");
    await vi.waitFor(() => {
      expect(t.session.getSnapshot().error).toEqual({
        phase: "build-provider",
        error: failure,
      });
    });
    expect(t.session.getSnapshot().phase).toBe("build-provider");
    expect(t.session.retry()).toEqual({ status: "done" });
    await waitForPhase(t.session, "ready");
    expect(t.session.getSnapshot().error).toBeNull();
    expect(buildProvider).toHaveBeenCalledTimes(2);
  });

  it("keeps a failed build visible while other steps run, until retry", async () => {
    const failure = new Error("build failed");
    const buildProvider = vi
      .fn<(options: never) => ReturnType<typeof createCantonPrivyProvider>>()
      .mockRejectedValueOnce(failure)
      .mockImplementation((options) => createCantonPrivyProvider(options));
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      deps: { buildProvider: (options) => buildProvider(options as never) },
    });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("alice");
    const built = { phase: "build-provider", error: failure };
    await vi.waitFor(() => {
      expect(t.session.getSnapshot().error).toEqual(built);
    });
    expect(t.session.getSnapshot().buildFailed).toBe(true);
    await expect(t.session.refreshParties()).resolves.toEqual({
      status: "done",
    });
    t.session.clearError();
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "build-provider",
      buildFailed: true,
      error: built,
    });
    expect(buildProvider).toHaveBeenCalledTimes(1);
    expect(t.session.retry()).toEqual({ status: "done" });
    await waitForPhase(t.session, "ready");
    expect(t.session.getSnapshot()).toMatchObject({
      buildFailed: false,
      error: null,
    });
  });

  it("drops the old party's provider as soon as another party is chosen", async () => {
    const policyGate = deferred<undefined>();
    let gated = false;
    const refreshPolicy = vi.fn(() =>
      gated ? policyGate.promise : Promise.resolve(undefined),
    );
    const t = await setup({
      existing: (key) => [
        `alice::${key.fingerprint}`,
        `bob::${key.fingerprint}`,
      ],
      session: { refreshPolicy },
    });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("alice");
    await waitForPhase(t.session, "ready");
    const option = t.session;
    const alice = t.session.getSnapshot().provider!;
    await alice.request({ method: "connect" });
    gated = true;
    const choosing = t.session.choose("bob");
    await vi.waitFor(() => {
      expect(t.session.getSnapshot().partyId).toBe(`bob::${t.key.fingerprint}`);
    });
    // The policy re-read is still pending: no provider may sign as alice meanwhile.
    expect(t.session.getSnapshot()).toMatchObject({
      provider: null,
      operation: "choose-party",
    });
    expect(option.live.getProvider()).toBeNull();
    expect(option.live.getRetainKey()).toBe(`bob::${t.key.fingerprint}`);
    await vi.waitFor(async () => {
      expect(await alice.request({ method: "isConnected" })).toMatchObject({
        isConnected: false,
      });
    });
    policyGate.resolve(undefined);
    await expect(choosing).resolves.toEqual({ status: "done" });
    await waitForPhase(t.session, "ready");
  });

  it("asks the app's confirm for the topology it signs, and Privy raw-signs it for the canton wallet", async () => {
    const t = await setup();
    t.session.update(t.hook());
    await t.session.load();
    await expect(t.session.create("savings")).resolves.toEqual({
      status: "done",
    });
    expect(t.confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "party",
        partyId: `savings::${t.key.fingerprint}`,
      }),
      expect.anything(),
    );
    expect(t.signRawHash).toHaveBeenCalledWith(
      expect.objectContaining({ address: t.key.address, chainType: "canton" }),
    );
    await waitForPhase(t.session, "ready");
  });

  it("lists the user's linked canton embedded wallets when the app passes no wallet list", async () => {
    const t = await setup();
    const user = linkedUser("did:privy:a", t.key);
    const { wallets: _w, walletsReady: _r, ...state } = t.hook({ user });
    t.session.update(state);
    const first = t.session.getSnapshot();
    expect(first).toMatchObject({
      walletStep: "select",
      wallet: embedded(t.key),
      keyFingerprint: t.key.fingerprint,
      phase: "load",
    });
    // The same linked accounts again: the same snapshot (nothing republished).
    t.session.update({ ...state });
    expect(t.session.getSnapshot()).toBe(first);
    // Not ready yet: the list is loading.
    t.session.update({ ...state, ready: false });
    expect(t.session.getSnapshot().phase).toBe("login");
  });

  it("selects nothing that cannot sign: a wallet without its key, or whose address is not its key's fingerprint", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    for (const wallet of [
      { ...embedded(a!), publicKey: b!.privyPublicKey },
      { ...embedded(a!), publicKey: "" },
    ]) {
      t.session.update(t.hook({ wallets: [wallet] }));
      expect(t.session.getSnapshot()).toMatchObject({
        keyFingerprint: null,
      });
      await expect(t.session.load()).resolves.toEqual({
        status: "refused",
        reason: "no-wallet",
      });
    }
  });

  it("creates the wallet with Privy's extended-chains createWallet({ chainType: 'canton' })", async () => {
    const [created] = [await createEd25519Key("created")];
    const t = await setup({ keys: [created!] });
    const createWallet = vi.fn(
      async (_input: { readonly chainType: string }) => ({
        user: linkedUser("did:privy:a", created!),
        wallet: { address: created!.address, chain_type: "canton" },
      }),
    );
    t.session.update(t.hook({ wallets: [], createWallet }));
    await expect(t.session.createWallet()).resolves.toEqual({ status: "done" });
    expect(createWallet).toHaveBeenCalledWith({ chainType: "canton" });
    t.session.update(t.hook({ wallets: [embedded(created!)], createWallet }));
    expect(t.session.getSnapshot().wallet?.address).toBe(created!.address);
  });
});

describe("the write latch", () => {
  it("refuses a step while another holds the shared latch, and builds once it frees", async () => {
    let holder: { label: string } | null = null;
    const listeners = new Set<() => void>();
    const latch: CantonPrivyWriteLatch = {
      async run(label, fn) {
        if (holder) return { status: "refused", reason: "busy" };
        holder = { label };
        listeners.forEach((l) => l());
        try {
          await fn({ signal: new AbortController().signal });
          return { status: "done" };
        } finally {
          holder = null;
          listeners.forEach((l) => l());
        }
      },
      getSnapshot: () => ({ holder }),
      subscribe: (listener) => {
        listeners.add(listener);
        return () => listeners.delete(listener);
      },
    };
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      session: { latch, latchLabel: "setup" },
    });
    t.session.update(t.hook());
    await t.session.load();
    // A token write holds the latch.
    const write = deferred<void>();
    const writing = latch.run("token", () => write.promise);
    expect(t.session.getSnapshot().busy).toBe(true);
    await expect(t.session.refreshParties()).resolves.toEqual({
      status: "refused",
      reason: "busy",
    });
    write.resolve();
    await writing;
    expect(t.session.getSnapshot().busy).toBe(false);
    await t.session.choose("alice");
    await waitForPhase(t.session, "ready");
  });

  it("does not build the provider while another writer holds the latch", async () => {
    let holder: { label: string } | null = null;
    const listeners = new Set<() => void>();
    const latch: CantonPrivyWriteLatch = {
      async run(label, fn) {
        if (holder) return { status: "refused", reason: "busy" };
        holder = { label };
        listeners.forEach((l) => l());
        try {
          await fn({ signal: new AbortController().signal });
          return { status: "done" };
        } finally {
          holder = null;
          listeners.forEach((l) => l());
        }
      },
      getSnapshot: () => ({ holder }),
      subscribe: (listener) => {
        listeners.add(listener);
        return () => listeners.delete(listener);
      },
    };
    const buildProvider = vi
      .fn<(options: never) => ReturnType<typeof createCantonPrivyProvider>>()
      .mockRejectedValueOnce(new Error("first build failed"))
      .mockImplementation((options) => createCantonPrivyProvider(options));
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      session: { latch },
      deps: { buildProvider: (options) => buildProvider(options as never) },
    });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("alice");
    await vi.waitFor(() => {
      expect(t.session.getSnapshot().error?.phase).toBe("build-provider");
    });
    const write = deferred<void>();
    const writing = latch.run("token", () => write.promise);
    expect(t.session.retry()).toEqual({ status: "done" });
    await flush();
    expect(buildProvider).toHaveBeenCalledTimes(1);
    expect(t.session.getSnapshot().provider).toBeNull();
    write.resolve();
    await writing;
    await waitForPhase(t.session, "ready");
    expect(buildProvider).toHaveBeenCalledTimes(2);
  });

  it("runs one step at a time with its own latch", async () => {
    const gate = deferred<CantonPrivySessionContext>();
    const t = await setup({ session: { loadContext: () => gate.promise } });
    t.session.update(t.hook());
    const first = t.session.load();
    await flush();
    await expect(t.session.load()).resolves.toEqual({
      status: "refused",
      reason: "busy",
    });
    gate.resolve({ audience: AUDIENCE, networkId: NETWORK_ID });
    await expect(first).resolves.toEqual({ status: "done" });
  });

  it("reports a disposed shared latch as disposed, and a rejecting one as latch-unavailable", async () => {
    const latch = nodeLikeLatch();
    const t = await setup({ session: { latch } });
    t.session.update(t.hook());
    latch.dispose();
    await expect(t.session.load()).resolves.toEqual({
      status: "refused",
      reason: "disposed",
    });
    const rejecting: CantonPrivyWriteLatch = {
      run: () => Promise.reject(new Error("latch broke")),
    };
    const r = await setup({ session: { latch: rejecting } });
    r.session.update(r.hook());
    await expect(r.session.load()).resolves.toEqual({
      status: "refused",
      reason: "latch-unavailable",
    });
  });

  it("does not spin restoring against a latch that keeps refusing", async () => {
    // Without the fix, restore() then update() queued load() in a microtask forever and timers never ran.
    const disposedLatch: CantonPrivyWriteLatch = {
      run: async () => ({ status: "refused", reason: "disposed" }),
      getSnapshot: () => ({ holder: null }),
      subscribe: () => () => undefined,
    };
    const busyLatch: CantonPrivyWriteLatch = {
      run: vi.fn(async () => ({ status: "refused", reason: "busy" })),
    };
    for (const latch of [disposedLatch, busyLatch]) {
      const loadContext = vi.fn<CantonPrivySessionOptions["loadContext"]>();
      const t = await setup({ session: { latch, loadContext } });
      void t.session.restore();
      t.session.update(t.hook());
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(loadContext).not.toHaveBeenCalled();
      expect(t.session.getSnapshot().phase).toBe("load");
      t.session.dispose();
    }
    // A latch without getSnapshot that answers busy is asked again after a pause (100 ms), never in a tight loop.
    expect(busyLatch.run).toHaveBeenCalledTimes(1);
  });

  it("retries a restore refused busy once the shared latch frees", async () => {
    const latch = nodeLikeLatch();
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      partyPolicy: { storedPartyId: null },
      session: { latch },
    });
    const write = deferred<void>();
    const writing = latch.run("token", () => write.promise);
    void t.session.restore();
    t.session.update(t.hook());
    await flush();
    expect(t.loadContext).not.toHaveBeenCalled();
    write.resolve();
    await writing;
    await vi.waitFor(() => {
      expect(t.session.getSnapshot().phase).not.toBe("load");
    });
    expect(t.loadContext).toHaveBeenCalledTimes(1);
  });

  it("marks the run submitted before creating a party, never for a choice (a lookup)", async () => {
    const latch = nodeLikeLatch();
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      session: { latch, latchLabel: "privy" },
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    expect(latch.submitted).toEqual([]);
    await t.session.choose("alice");
    expect(latch.submitted).toEqual([]);
    await t.session.create("bob");
    expect(latch.submitted).toEqual(["privy"]);
  });

  it("keeps a created party and its notice when the latch abandons the follow-up re-read", async () => {
    const latch = nodeLikeLatch();
    const policyGate = deferred<undefined>();
    const refreshPolicy = vi.fn(() => policyGate.promise);
    const t = await setup({ session: { latch, refreshPolicy } });
    t.session.update(t.hook());
    await t.session.load();
    const creating = t.session.create("bob");
    await vi.waitFor(() => {
      expect(refreshPolicy).toHaveBeenCalled();
    });
    // A connector disconnect bumps the latch during the policy re-read.
    latch.bump();
    await expect(creating).resolves.toEqual({ status: "done" });
    const partyId = `bob::${t.key.fingerprint}`;
    expect(t.session.getSnapshot()).toMatchObject({
      partyId,
      lastChoice: { partyId, recovered: false, policyFollowed: null },
    });
    await waitForPhase(t.session, "ready");
  });

  it("treats a run the latch abandoned as superseded", async () => {
    const latch: CantonPrivyWriteLatch = {
      async run(_label, fn) {
        const controller = new AbortController();
        const running = fn({ signal: controller.signal });
        controller.abort();
        await running;
        return { status: "dropped" };
      },
    };
    const gate = deferred<CantonPrivySessionContext>();
    const t = await setup({
      session: { latch, loadContext: () => gate.promise },
    });
    t.session.update(t.hook());
    await expect(t.session.load()).resolves.toEqual({ status: "superseded" });
    expect(t.session.getSnapshot().context).toBeNull();
  });
});

/**
 * A gate on the `nth` call (1-based) of whatever `wrap` is given: that call does its work, then waits for `release()`
 * before answering, so the test releases it and lands a wallet switch or logout a chosen number of microtasks later.
 */
function gateCall(nth = 1) {
  let calls = 0;
  const arrived = deferred<void>();
  const gate = deferred<void>();
  return {
    arrived: arrived.promise,
    release: () => gate.resolve(),
    async wrap<R>(work: Promise<R>): Promise<R> {
      calls += 1;
      const mine = calls === nth;
      const value = await work;
      if (mine) {
        arrived.resolve();
        await gate.promise;
      }
      return value;
    },
  };
}

/** Runs `fn` once `ticks` more microtasks have run. */
function afterTicks(ticks: number, fn: () => void): void {
  let left = ticks;
  const step = () => {
    if (left <= 0) fn();
    else {
      left -= 1;
      queueMicrotask(step);
    }
  };
  queueMicrotask(step);
}

type RaceSetup = Awaited<ReturnType<typeof setup>>;

interface RaceSite {
  /** The session, with the gated call injected. */
  readonly build: (keys: readonly TestKey[]) => Promise<{
    readonly t: RaceSetup;
    readonly gate: { readonly arrived: Promise<void>; release(): void };
  }>;
  /**
   * Checks what the abandoned step could leave behind that the snapshot does not show right away (a missing mark only
   * shows once the parties are listed again).
   */
  readonly afterRace?: (t: RaceSetup) => Promise<void>;
  /** Readies the step (load, and so on), then starts it. */
  readonly start: (
    t: RaceSetup,
  ) => Promise<{ readonly pending: Promise<unknown> }>;
}

/** The real deps, each through `gate`. */
function gatedDeps(
  gate: ReturnType<typeof gateCall>,
  which: "listParties" | "onboard" | "findParty",
): Partial<CantonPrivySessionDeps> {
  switch (which) {
    case "listParties":
      return { listParties: (o) => gate.wrap(listCantonPrivyParties(o)) };
    case "onboard":
      return { onboard: (o) => gate.wrap(onboardCantonPrivyParty(o)) };
    case "findParty":
      return {
        findParty: (o) =>
          gate.wrap(
            lookUpPartyCore({
              client: o.transport,
              publicKeyDer: o.publicKeyDer,
              partyHint: o.partyHint,
              signal: o.signal,
            }),
          ),
      };
  }
}
const aliceOf = (key: TestKey) => [`alice::${key.fingerprint}`];

const RACE_SITES: Record<string, RaceSite> = {
  "load's list": {
    build: async (keys) => {
      const gate = gateCall();
      return {
        gate,
        t: await setup({ keys, deps: gatedDeps(gate, "listParties") }),
      };
    },
    start: async (t) => ({ pending: t.session.load() }),
  },
  "load's recovery": {
    build: async (keys) => {
      const gate = gateCall();
      const t = await setup({
        keys,
        existing: aliceOf,
        partyPolicy: { storedPartyId: `alice::${keys[0]!.fingerprint}` },
        deps: gatedDeps(gate, "findParty"),
      });
      return { gate, t };
    },
    start: async (t) => ({
      pending: t.session.load({ recoverPreferred: true }),
    }),
  },
  refreshParties: {
    build: async (keys) => {
      const gate = gateCall(2);
      return {
        gate,
        t: await setup({
          keys,
          existing: aliceOf,
          deps: gatedDeps(gate, "listParties"),
        }),
      };
    },
    start: async (t) => {
      await t.session.load();
      return { pending: t.session.refreshParties() };
    },
  },
  "choose's lookup": {
    build: async (keys) => {
      const gate = gateCall();
      return {
        gate,
        t: await setup({
          keys,
          existing: aliceOf,
          deps: gatedDeps(gate, "findParty"),
        }),
      };
    },
    start: async (t) => {
      await t.session.load();
      return { pending: t.session.choose("alice") };
    },
  },
  "choose's lookup of a missing row": {
    build: async (keys) => {
      // The first lookup (the recovery) marks the stored party missing; the second is choose's.
      const gate = gateCall(2);
      const t = await setup({
        keys,
        partyPolicy: { storedPartyId: `gone::${keys[0]!.fingerprint}` },
        deps: gatedDeps(gate, "findParty"),
      });
      return { gate, t };
    },
    start: async (t) => {
      await t.session.load({ recoverPreferred: true });
      return { pending: t.session.choose("gone") };
    },
    afterRace: async (t) => {
      // The interrupt reset the marks: a mark the abandoned lookup set afterwards would show on the stored row.
      await expect(t.session.load()).resolves.toEqual({ status: "done" });
      expect(t.session.getSnapshot().parties?.some((row) => row.missing)).toBe(
        false,
      );
    },
  },
  "create's onboarding": {
    build: async (keys) => {
      const gate = gateCall();
      return {
        gate,
        t: await setup({ keys, deps: gatedDeps(gate, "onboard") }),
      };
    },
    start: async (t) => {
      await t.session.load();
      return { pending: t.session.create("bob") };
    },
  },
  "create's follow-up list": {
    build: async (keys) => {
      const gate = gateCall(2);
      return {
        gate,
        t: await setup({ keys, deps: gatedDeps(gate, "listParties") }),
      };
    },
    start: async (t) => {
      await t.session.load();
      return { pending: t.session.create("bob") };
    },
  },
  "a choice's policy re-read": {
    build: async (keys) => {
      const gate = gateCall();
      const policy: CantonPrivyPartyPolicy = {
        storedPartyId: `alice::${keys[0]!.fingerprint}`,
      };
      const t = await setup({
        keys,
        existing: aliceOf,
        session: {
          refreshPolicy: () => gate.wrap(Promise.resolve(policy)),
        },
      });
      return { gate, t };
    },
    start: async (t) => {
      await t.session.load();
      return { pending: t.session.choose("alice") };
    },
  },
};

const INTERRUPTS: Record<string, (t: RaceSetup) => void> = {
  "a wallet switch": (t) => t.session.setWallet(t.keys[1]!.address),
  // Away and back: the old step's state must not reach the same wallet's new scope.
  "a wallet switch and back": (t) => {
    t.session.setWallet(t.keys[1]!.address);
    t.session.setWallet(t.keys[0]!.address);
  },
  // A logout and a login again with the same wallet: the old step's state must not reach the new login.
  "a logout": (t) => {
    t.session.update(t.hook({ authenticated: false }));
    // `linkedAccounts` links the wallets, so the login's first ready update selects the wallet.
    t.session.update(t.hook({ user: linkedUser("alice", ...t.keys) }));
  },
};

function stepState(session: CantonPrivySession<FakeWallet>) {
  const { context, parties, partyId, lastChoice, error, wallet } =
    session.getSnapshot();
  return { context, parties, partyId, lastChoice, error, wallet };
}

describe("a wallet switch or logout between a helper's last check and its caller", () => {
  const cases = Object.keys(RACE_SITES).flatMap((site) =>
    Object.keys(INTERRUPTS)
      // A missing mark the abandoned lookup set on another wallet's scope never shows: that wallet's rows do not
      // carry this key's stored party. Its way back to the same wallet is covered.
      .filter(
        (interrupt) =>
          site !== "choose's lookup of a missing row" ||
          interrupt !== "a wallet switch",
      )
      .map((interrupt) => [site, interrupt] as const),
  );
  it.each(cases)(
    "%s, interrupted by %s at any microtask, publishes nothing and reports superseded",
    async (site, interrupt) => {
      const keys = [await createEd25519Key("a"), await createEd25519Key("b")];
      const runs: {
        readonly ticks: number;
        readonly running: boolean;
        readonly result: unknown;
        readonly state: ReturnType<typeof stepState>;
        readonly after: ReturnType<typeof stepState> | null;
      }[] = [];
      for (let ticks = 0; ticks <= 40; ticks += 1) {
        const { t, gate } = await RACE_SITES[site]!.build(keys);
        t.session.update(t.hook({ wallets: keys.map(embedded) }));
        const { pending } = await RACE_SITES[site]!.start(t);
        await gate.arrived;
        let running = false;
        let after: ReturnType<typeof stepState> | null = null;
        gate.release();
        afterTicks(ticks, () => {
          running = t.session.getSnapshot().operation !== null;
          INTERRUPTS[interrupt]!(t);
          after = stepState(t.session);
        });
        const result = await pending;
        await flush();
        runs.push({
          ticks,
          running,
          result,
          state: stepState(t.session),
          after,
        });
        await RACE_SITES[site]!.afterRace?.(t);
        if (!running) break;
      }
      // No state from the abandoned step lands after the switch or logout, whenever it came.
      for (const run of runs) {
        expect({ ticks: run.ticks, state: run.state }).toEqual({
          ticks: run.ticks,
          state: run.after,
        });
      }
      // An interrupt before the step's last check supersedes it; once past it, the step reports its own result (its
      // body returns a few microtasks before `operation` clears). So the superseded runs come first, then none.
      const superseded = runs.map(
        (run) => (run.result as { status: string }).status === "superseded",
      );
      expect(superseded[0]).toBe(true);
      const firstOwn = superseded.indexOf(false);
      if (firstOwn !== -1) {
        expect(superseded.slice(firstOwn)).not.toContain(true);
      }
    },
  );
});

describe("createWallet with an embedded wallet listed", () => {
  it("refuses wallet-exists while an external wallet is selected and linkedAccounts is stale or absent", async () => {
    const [other, mine] = [
      await createEd25519Key("o"),
      await createEd25519Key("m"),
    ];
    const t = await setup({ keys: [other!, mine!] });
    const createWallet = vi.fn(async () => ({ address: other!.address }));
    for (const user of [null, {}, { linkedAccounts: [] }]) {
      t.session.update(
        t.hook({
          wallets: [external(other!), embedded(mine!)],
          createWallet,
          user,
        }),
      );
      t.session.setWallet(other!.address);
      expect(t.session.getSnapshot()).toMatchObject({ walletStep: "select" });
      expect(t.session.getSnapshot().wallet?.address).toBe(other!.address);
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "refused",
        reason: "wallet-exists",
      });
    }
    expect(createWallet).not.toHaveBeenCalled();
  });

  it("refuses wallet-exists with the selection cleared", async () => {
    const [other, mine] = [
      await createEd25519Key("o"),
      await createEd25519Key("m"),
    ];
    const t = await setup({ keys: [other!, mine!] });
    const createWallet = vi.fn(async () => ({ address: other!.address }));
    t.session.update(
      t.hook({
        wallets: [external(other!), embedded(mine!)],
        createWallet,
        user: {},
      }),
    );
    t.session.setWallet(null);
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "select",
      wallet: null,
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).not.toHaveBeenCalled();
  });

  it("offers create from the current list only: a list that drops the embedded wallet is not remembered", async () => {
    const [a, x] = [await createEd25519Key("a"), await createEd25519Key("x")];
    const t = await setup({ keys: [a!, x!] });
    const createWallet = vi.fn(async () => ({ address: a!.address }));
    const listed = [external(x!), embedded(a!)];
    const user = { id: "A" };
    t.session.update(t.hook({ wallets: listed, createWallet, user }));
    t.session.update(t.hook({ wallets: listed, createWallet, user }));
    t.session.setWallet(x!.address);
    t.session.update(t.hook({ wallets: [external(x!)], createWallet, user }));
    // Privy itself refuses a second embedded wallet; here its create answers, and the session holds it.
    expect(t.session.getSnapshot().walletStep).toBe("select");
    await expect(t.session.createWallet()).resolves.toEqual({ status: "done" });
    expect(createWallet).toHaveBeenCalledTimes(1);
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
  });

  it("answers Privy's already-exists refusal wallet-exists, releases the hold and selects the wallet once listed", async () => {
    const [a] = [await createEd25519Key("a")];
    const t = await setup({ keys: [a!] });
    // Privy's createWallet({ chainType: "canton" }), for a user who has an embedded wallet it has not listed yet.
    const createWallet = vi.fn(async (...args: unknown[]) => {
      expect(args).toEqual([{ chainType: "canton" }]);
      throw new Error("User already has an embedded wallet.");
    });
    const user = { id: "A" };
    t.session.update(t.hook({ wallets: [], createWallet, user }));
    expect(t.session.getSnapshot().walletStep).toBe("create");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(t.session.getSnapshot().error).toBeNull();
    // The in-flight hold is released: nothing is remembered, Privy answers again.
    expect(t.session.getSnapshot().walletStep).toBe("create");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(2);
    // Once Privy lists the wallet, it is selected.
    t.session.update(t.hook({ wallets: [embedded(a!)], createWallet, user }));
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
    // An error carrying Privy's code is the same refusal.
    const coded = await setup({ keys: [a!] });
    const codedCreate = vi.fn(async () => {
      throw Object.assign(new Error("refused"), {
        code: "embedded_wallet_already_exists",
      });
    });
    coded.session.update(
      coded.hook({ wallets: [], createWallet: codedCreate, user }),
    );
    await expect(coded.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    // Any other rejection is a failure.
    const failing = await setup({ keys: [a!] });
    failing.session.update(
      failing.hook({
        wallets: [],
        createWallet: async () => {
          throw new Error("network");
        },
        user,
      }),
    );
    await expect(failing.session.createWallet()).resolves.toEqual({
      status: "failed",
    });
  });

  it("refuses not-ready while Privy's list is not ready", async () => {
    const [other, mine] = [
      await createEd25519Key("o"),
      await createEd25519Key("m"),
    ];
    const t = await setup({ keys: [other!, mine!] });
    const createWallet = vi.fn(async () => ({ address: mine!.address }));
    // A returning user's first load: Privy has not listed the embedded wallet it already has.
    t.session.update(
      t.hook({ walletsReady: false, wallets: [], createWallet, user: {} }),
    );
    expect(t.session.getSnapshot().walletStep).toBe("loading");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "not-ready",
    });
    // After an embedded wallet was listed and an external one selected, the list goes back to loading.
    t.session.update(
      t.hook({
        wallets: [external(other!), embedded(mine!)],
        createWallet,
        user: {},
      }),
    );
    t.session.setWallet(other!.address);
    t.session.update(
      t.hook({ walletsReady: false, wallets: [], createWallet, user: {} }),
    );
    expect(t.session.getSnapshot().walletStep).toBe("loading");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "not-ready",
    });
    expect(createWallet).not.toHaveBeenCalled();
  });
  it("re-checks the hold when a shared latch runs the create later", async () => {
    const [a] = [await createEd25519Key("a")];
    let gate = deferred<void>();
    const latch: CantonPrivyWriteLatch = {
      async run(_label, fn) {
        await gate.promise;
        await fn({ signal: new AbortController().signal });
        return { status: "done" };
      },
    };
    const t = await setup({ keys: [a!], session: { latch } });
    const createWallet = vi.fn(async () => ({ address: a!.address }));
    t.session.update(t.hook({ wallets: [], createWallet, user: {} }));
    expect(t.session.getSnapshot().walletStep).toBe("create");
    let creating = t.session.createWallet();
    // While the latch holds the step, Privy links the user's embedded wallet (the list has not caught up).
    const linked = {
      linkedAccounts: [
        { type: "wallet", walletClientType: "privy", chainType: "canton" },
      ],
    };
    t.session.update(t.hook({ wallets: [], createWallet, user: linked }));
    gate.resolve();
    await expect(creating).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    // Or the list goes back to loading while the latch holds the step.
    t.session.update(t.hook({ wallets: [], createWallet, user: {} }));
    gate = deferred<void>();
    creating = t.session.createWallet();
    t.session.update(
      t.hook({ walletsReady: false, wallets: [], createWallet, user: {} }),
    );
    gate.resolve();
    await expect(creating).resolves.toEqual({
      status: "refused",
      reason: "not-ready",
    });
    expect(createWallet).not.toHaveBeenCalled();
  });
});

describe("embedded wallets across logins", () => {
  it.each([
    ["a logout", "logout"],
    ["a logout and a loading first update", "logout-loading"],
    ["an in-place switch", "switch"],
    ["a logout, with no ids", "no-ids"],
  ])(
    "a list that lags %s does not select A's wallet on B's first ready update, and B with no wallet is offered create",
    async (_name, how) => {
      const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
      const t = await setup({ keys: [a!, b!] });
      const createWallet = vi.fn(async () => ({ address: b!.address }));
      const userA = how === "no-ids" ? {} : { id: "A" };
      const userB = how === "no-ids" ? {} : { id: "B" };
      t.session.update(
        t.hook({ wallets: [embedded(a!)], createWallet, user: userA }),
      );
      expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
      if (how !== "switch") {
        t.session.update(
          t.hook({
            authenticated: false,
            wallets: [],
            createWallet,
            user: null,
          }),
        );
      }
      if (how === "logout-loading") {
        t.session.update(
          t.hook({
            walletsReady: false,
            wallets: [],
            createWallet,
            user: userB,
          }),
        );
      }
      t.session.update(
        t.hook({ wallets: [embedded(a!)], createWallet, user: userB }),
      );
      expect(t.session.getSnapshot().wallet).toBeNull();
      // Privy catches up: B has no wallet. Nothing remembered blocks B's create.
      t.session.update(t.hook({ wallets: [], createWallet, user: userB }));
      expect(t.session.getSnapshot().walletStep).toBe("create");
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "done",
      });
      expect(t.session.getSnapshot().walletStep).toBe("unlisted");
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "refused",
        reason: "wallet-exists",
      });
      expect(createWallet).toHaveBeenCalledTimes(1);
    },
  );

  it.each([
    ["a switch", false],
    ["a logout", true],
  ])(
    "selects B's own wallet on B's first ready update after %s, whether or not linkedAccounts links it",
    async (_name, viaLogout) => {
      const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
      for (const linked of [true, false]) {
        const t = await setup({ keys: [a!, b!] });
        const createWallet = vi.fn(async () => ({ address: b!.address }));
        t.session.update(
          t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "A" } }),
        );
        if (viaLogout) {
          t.session.update(
            t.hook({
              authenticated: false,
              wallets: [],
              createWallet,
              user: null,
            }),
          );
        }
        const userB = linked ? linkedUser("B", b!) : { id: "B" };
        t.session.update(
          t.hook({ wallets: [embedded(b!)], createWallet, user: userB }),
        );
        // B's wallet is not one of A's: it is selected at once.
        expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
        await expect(t.session.createWallet()).resolves.toEqual({
          status: "refused",
          reason: "wallet-exists",
        });
        for (let i = 0; i < 3; i += 1) {
          t.session.update(
            t.hook({ wallets: [embedded(b!)], createWallet, user: userB }),
          );
          expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
        }
        const userBLinked = linkedUser("B", b!);
        t.session.update(
          t.hook({ wallets: [embedded(b!)], createWallet, user: userBLinked }),
        );
        expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
        // Held over a momentary empty list: no second create.
        t.session.update(
          t.hook({ wallets: [], createWallet, user: userBLinked }),
        );
        expect(t.session.getSnapshot().walletStep).toBe("unlisted");
        await expect(t.session.createWallet()).resolves.toEqual({
          status: "refused",
          reason: "wallet-exists",
        });
        expect(createWallet).not.toHaveBeenCalled();
      }
    },
  );

  it("never selects or holds a create that settles after a user switch for the new user", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    const pending = deferred<{ address: string }>();
    const createWallet = vi.fn(() => pending.promise);
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "A" } }));
    const creating = t.session.createWallet();
    await vi.waitFor(() => expect(createWallet).toHaveBeenCalledTimes(1));
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "B" } }));
    pending.resolve({ address: a!.address });
    await expect(creating).resolves.toEqual({ status: "superseded" });
    await flush();
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "B" } }));
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      walletStep: "create",
    });
  });

  it("selects B's wallet once linkedAccounts links it when a list led the switch", async () => {
    const [b] = [await createEd25519Key("b")];
    const t = await setup({ keys: [b!] });
    const createWallet = vi.fn(async () => ({ address: b!.address }));
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "A" } }));
    // Privy's list updates before user.id: a ready update for A already lists B's wallet.
    t.session.update(
      t.hook({ wallets: [embedded(b!)], createWallet, user: { id: "A" } }),
    );
    t.session.update(
      t.hook({ wallets: [embedded(b!)], createWallet, user: { id: "B" } }),
    );
    expect(t.session.getSnapshot().wallet).toBeNull();
    t.session.update(
      t.hook({ wallets: [embedded(b!)], createWallet, user: { id: "B" } }),
    );
    expect(t.session.getSnapshot().wallet).toBeNull();
    t.session.update(
      t.hook({
        wallets: [embedded(b!)],
        createWallet,
        user: linkedUser("B", b!),
      }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
    // A logging in again with nothing listed is offered create: nothing was remembered for A.
    t.session.update(
      t.hook({ authenticated: false, wallets: [], createWallet, user: null }),
    );
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "A" } }));
    expect(t.session.getSnapshot().walletStep).toBe("create");
  });

  it.each([
    ["a logout", true],
    ["an in-place switch", false],
  ])(
    "a lagging list repeated on every render after %s never selects or holds A's wallet for B",
    async (_name, viaLogout) => {
      const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
      const t = await setup({ keys: [a!, b!] });
      const createWallet = vi.fn(async () => ({ address: b!.address }));
      t.session.update(
        t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "A" } }),
      );
      expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
      if (viaLogout) {
        t.session.update(
          t.hook({
            authenticated: false,
            wallets: [],
            createWallet,
            user: null,
          }),
        );
      }
      // The app calls update() on every render with the same lagging state object.
      const lagging = t.hook({
        wallets: [embedded(a!)],
        createWallet,
        user: { id: "B" },
      });
      for (let i = 0; i < 5; i += 1) {
        t.session.update(lagging);
        expect(t.session.getSnapshot().wallet).toBeNull();
      }
      // Privy catches up: B has no wallet, nothing is held over the empty list, and B gets exactly one create.
      t.session.update(
        t.hook({ wallets: [], createWallet, user: { id: "B" } }),
      );
      expect(t.session.getSnapshot()).toMatchObject({
        wallet: null,
        walletStep: "create",
      });
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "done",
      });
      expect(t.session.getSnapshot().walletStep).toBe("unlisted");
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "refused",
        reason: "wallet-exists",
      });
      expect(createWallet).toHaveBeenCalledTimes(1);
    },
  );

  it.each([
    ["a logout", true],
    ["an in-place switch", false],
  ])(
    "after %s and a lagging list, selects B's wallet once Privy's list changes to include it",
    async (_name, viaLogout) => {
      const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
      const t = await setup({ keys: [a!, b!] });
      const createWallet = vi.fn(async () => ({ address: b!.address }));
      t.session.update(
        t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "A" } }),
      );
      if (viaLogout) {
        t.session.update(
          t.hook({
            authenticated: false,
            wallets: [],
            createWallet,
            user: null,
          }),
        );
      }
      const lagging = t.hook({
        wallets: [embedded(a!)],
        createWallet,
        user: { id: "B" },
      });
      t.session.update(lagging);
      t.session.update(lagging);
      expect(t.session.getSnapshot().wallet).toBeNull();
      // Privy's list changes to B's own wallet (linkedAccounts not given): it is selected.
      const caughtUp = t.hook({
        wallets: [embedded(b!)],
        createWallet,
        user: { id: "B" },
      });
      t.session.update(caughtUp);
      expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
      t.session.update(caughtUp);
      expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
      await expect(t.session.createWallet()).resolves.toEqual({
        status: "refused",
        reason: "wallet-exists",
      });
      expect(createWallet).not.toHaveBeenCalled();
    },
  );

  it("after a logout, B's first ready list empty: A's lagging wallet repeated is never selected or held, and B creates once", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    const createWallet = vi.fn(async () => ({ address: b!.address }));
    t.session.update(
      t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "A" } }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
    t.session.update(
      t.hook({ authenticated: false, wallets: [], createWallet, user: null }),
    );
    // B's first ready list is empty, then Privy's lagging list shows A's wallet, on every render.
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "B" } }));
    expect(t.session.getSnapshot().walletStep).toBe("create");
    const lagging = t.hook({
      wallets: [embedded(a!)],
      createWallet,
      user: { id: "B" },
    });
    for (let i = 0; i < 4; i += 1) {
      t.session.update(lagging);
      expect(t.session.getSnapshot()).toMatchObject({
        wallet: null,
        walletStep: "select",
      });
    }
    // Privy catches up: nothing is held over B's empty list, and B is offered create.
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "B" } }));
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      walletStep: "create",
    });
    await expect(t.session.createWallet()).resolves.toEqual({ status: "done" });
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("B may create while only A's lagging wallet is listed, and creates once", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    const createWallet = vi.fn(async () => ({ address: b!.address }));
    t.session.update(
      t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "A" } }),
    );
    t.session.update(
      t.hook({ authenticated: false, wallets: [], createWallet, user: null }),
    );
    t.session.update(
      t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "B" } }),
    );
    expect(t.session.getSnapshot().wallet).toBeNull();
    await expect(t.session.createWallet()).resolves.toEqual({ status: "done" });
    // Privy lists B's created wallet: it is selected, and no second create runs.
    t.session.update(
      t.hook({
        wallets: [embedded(a!), embedded(b!)],
        createWallet,
        user: { id: "B" },
      }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["a logout", true],
    ["an in-place switch", false],
  ])(
    "after %s, a lagging list with A's wallet and B's unlinked one selects B's",
    async (_name, viaLogout) => {
      const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
      const t = await setup({ keys: [a!, b!] });
      t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
      if (viaLogout) {
        t.session.update(
          t.hook({ authenticated: false, wallets: [], user: null }),
        );
      }
      t.session.update(t.hook({ wallets: [], user: { id: "B" } }));
      t.session.update(
        t.hook({ wallets: [embedded(a!), embedded(b!)], user: { id: "B" } }),
      );
      expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
    },
  );

  it("a returning user with the same id gets their wallet auto-selected without linkedAccounts", async () => {
    const [a] = [await createEd25519Key("a")];
    const t = await setup({ keys: [a!] });
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
    t.session.update(t.hook({ authenticated: false, wallets: [], user: null }));
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
  });

  it("A, then B with A's lagging wallet before B's own, then A again: A's wallet is auto-selected for A", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
    t.session.update(t.hook({ authenticated: false, wallets: [], user: null }));
    // B's first ready list still shows A's wallet, then Privy lists B's own.
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "B" } }));
    expect(t.session.getSnapshot().wallet).toBeNull();
    t.session.update(t.hook({ wallets: [embedded(b!)], user: { id: "B" } }));
    expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
    t.session.update(t.hook({ authenticated: false, wallets: [], user: null }));
    // A returns with no linkedAccounts: A's own wallet is A's, not B's.
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
  });

  it("A, then B whose list is never ready, then C with A's lagging wallet: never selected or held for C, and C is offered create", async () => {
    const [a] = [await createEd25519Key("a")];
    const t = await setup({ keys: [a!] });
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
    t.session.update(t.hook({ authenticated: false, wallets: [], user: null }));
    t.session.update(
      t.hook({ walletsReady: false, wallets: [], user: { id: "B" } }),
    );
    t.session.update(t.hook({ authenticated: false, wallets: [], user: null }));
    for (let i = 0; i < 3; i += 1) {
      t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "C" } }));
      expect(t.session.getSnapshot().wallet).toBeNull();
    }
    t.session.update(t.hook({ wallets: [], user: { id: "C" } }));
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      walletStep: "create",
    });
  });

  it("an in-place switch with a lagging list that empties and lags again never selects or holds A's wallet", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    const createWallet = vi.fn(async () => ({ address: b!.address }));
    t.session.update(
      t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "A" } }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "B" } }));
    for (let i = 0; i < 3; i += 1) {
      t.session.update(
        t.hook({ wallets: [embedded(a!)], createWallet, user: { id: "B" } }),
      );
      expect(t.session.getSnapshot().wallet).toBeNull();
    }
    t.session.update(t.hook({ wallets: [], createWallet, user: { id: "B" } }));
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      walletStep: "create",
    });
  });

  it("selects B's own wallet beside A's lagging one when linkedAccounts links it, and keeps a manual pick of A's", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
    t.session.update(t.hook({ authenticated: false, wallets: [], user: null }));
    // A's wallet listed after B's: linkedAccounts picks B's.
    t.session.update(
      t.hook({
        wallets: [embedded(a!), embedded(b!)],
        user: linkedUser("B", b!),
      }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
    // The user picks A's wallet by hand: kept while listed, never held over an empty list.
    t.session.setWallet(a!.address);
    t.session.update(
      t.hook({
        wallets: [embedded(a!), embedded(b!)],
        user: linkedUser("B", b!),
      }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
    t.session.update(t.hook({ wallets: [], user: linkedUser("B", b!) }));
    expect(t.session.getSnapshot().wallet).toBeNull();
  });

  it("after a lagging list, selects B's wallet as soon as linkedAccounts links it", async () => {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    t.session.update(t.hook({ wallets: [embedded(a!)], user: { id: "A" } }));
    t.session.update(t.hook({ authenticated: false, wallets: [], user: null }));
    const lagging = t.hook({ wallets: [embedded(a!)], user: { id: "B" } });
    t.session.update(lagging);
    t.session.update(lagging);
    // Privy's list shows A's wallet and B's own, and linkedAccounts links B's: B's is selected, never A's.
    t.session.update(
      t.hook({
        wallets: [embedded(a!), embedded(b!)],
        user: linkedUser("B", b!),
      }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(b!.address);
  });
});

describe("connect() while Privy's list lags a logout or user switch", () => {
  /** A logged in, then B: Privy's list still shows only A's wallet, so nothing is selected. */
  async function switchedToB(
    createWallet?: () => Promise<{ readonly address: string }>,
  ) {
    const [a, b] = [await createEd25519Key("a"), await createEd25519Key("b")];
    const t = await setup({ keys: [a!, b!] });
    const extra = createWallet ? { createWallet } : {};
    t.session.update(
      t.hook({ wallets: [embedded(a!)], user: { id: "A" }, ...extra }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(a!.address);
    t.session.update(
      t.hook({ wallets: [embedded(a!)], user: { id: "B" }, ...extra }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      walletStep: "select",
    });
    return { t, a: a!, b: b!, extra };
  }

  it("creates the new user's wallet when nothing holds the create, and finishes the setup", async () => {
    const created: { address: string }[] = [];
    const { t, b } = await switchedToB(async () => {
      created.push({ address: "b" });
      return { address: b.address };
    });
    const connecting = t.session.connect();
    await vi.waitFor(() => expect(created).toHaveLength(1));
    // Privy lists the created wallet on its next render (until then it is not selected over A's listed wallet).
    t.session.update(
      t.hook({
        wallets: [embedded(b)],
        user: { id: "B" },
        createWallet: async () => ({ address: b.address }),
      }),
    );
    const provider = await connecting;
    expect(created).toHaveLength(1);
    expect(t.session.getSnapshot().wallet?.address).toBe(b.address);
    expect(provider).toBe(t.session.getSnapshot().provider);
    t.session.dispose();
  });

  it("waits for Privy's list to catch up when no create can run, then selects the new user's wallet", async () => {
    const { t, b, extra } = await switchedToB();
    const connecting = t.session.connect();
    let settled = false;
    connecting.then(
      () => (settled = true),
      () => (settled = true),
    );
    await flush();
    expect(settled).toBe(false);
    t.session.update(
      t.hook({ wallets: [embedded(b)], user: { id: "B" }, ...extra }),
    );
    const provider = await connecting;
    expect(provider).toBe(t.session.getSnapshot().provider);
    expect(t.session.getSnapshot().wallet?.address).toBe(b.address);
    t.session.dispose();
  });

  it("rejects NO_CANTON_WALLET only once the bounded wait for the list passes, and honours the signal", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const { t } = await switchedToB();
      const connecting = t.session.connect();
      let outcome: unknown = "pending";
      connecting.catch((caught: unknown) => (outcome = caught));
      await vi.advanceTimersByTimeAsync(CONNECT_WALLET_WAIT_MS - 1);
      expect(outcome).toBe("pending");
      await vi.advanceTimersByTimeAsync(1);
      expect(outcome).toMatchObject({ code: "NO_CANTON_WALLET" });

      const controller = new AbortController();
      const aborted = t.session.connect({ signal: controller.signal });
      await flush();
      controller.abort();
      await expect(aborted).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
      t.session.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it("still rejects NO_CANTON_WALLET at once when the listed wallets are the user's own and none can sign", async () => {
    const [key] = [await createEd25519Key()];
    const t = await setup({ keys: [key!] });
    t.session.update(t.hook({ wallets: [external(key!)], user: { id: "A" } }));
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      walletStep: "select",
    });
    await expect(t.session.connect()).rejects.toMatchObject({
      code: "NO_CANTON_WALLET",
    });
    t.session.dispose();
  });
});

describe("dispose", () => {
  it("aborts calls, disconnects the provider and refuses afterwards", async () => {
    const t = await setup({ existing: (key) => [`alice::${key.fingerprint}`] });
    t.session.update(t.hook());
    await t.session.load();
    await t.session.choose("alice");
    await waitForPhase(t.session, "ready");
    const provider = t.session.getSnapshot().provider!;
    await provider.request({ method: "connect" });
    t.session.dispose();
    t.session.dispose();
    expect(t.session.getSnapshot().provider).toBeNull();
    await vi.waitFor(async () => {
      expect(await provider.request({ method: "isConnected" })).toMatchObject({
        isConnected: false,
      });
    });
    await expect(t.session.load()).resolves.toEqual({
      status: "refused",
      reason: "disposed",
    });
    expect(t.session.retry()).toEqual({
      status: "refused",
      reason: "disposed",
    });
  });

  it("remembers nothing when storage throws", async () => {
    const throwing: CantonPrivyStorageLike = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("denied");
      },
      removeItem: () => {
        throw new Error("denied");
      },
    };
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      storage: throwing,
    });
    t.session.update(t.hook());
    await t.session.load({ recoverPreferred: true });
    await expect(t.session.choose("alice")).resolves.toEqual({
      status: "done",
    });
  });
});

/** Overrides the fake hook's list with none, so the session derives it from `user.linkedAccounts`. */
const LINKED_LIST = undefined as never;

describe("excludedWalletAddresses (an organization's wallet is never the user's)", () => {
  it("drops an excluded wallet from the default list and selects the user's own", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    const t = await setup({ keys: [org!, own!] });
    const user = linkedUser("u1", org!, own!);
    t.session.update(
      t.hook({
        user,
        wallets: LINKED_LIST,
        excludedWalletAddresses: [org!.address],
      }),
    );
    const snapshot = t.session.getSnapshot();
    expect(snapshot.wallets.map((w) => w.address)).toEqual([own!.address]);
    expect(snapshot.wallet?.address).toBe(own!.address);
    expect(snapshot.walletStep).toBe("select");
  });

  it("offers and runs a create when the only linked wallet is excluded", async () => {
    const [org, created] = [
      await createEd25519Key("org"),
      await createEd25519Key("new"),
    ];
    const t = await setup({ keys: [org!, created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    const user = linkedUser("u1", org!);
    // Without the option, the linked organization wallet holds off the create (an app-passed empty list).
    t.session.update(t.hook({ user, wallets: [], createWallet }));
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    // With it, the user has no wallet of their own: create.
    t.session.update(
      t.hook({
        user,
        wallets: LINKED_LIST,
        createWallet,
        excludedWalletAddresses: [org!.address],
      }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "create",
      wallet: null,
      wallets: [],
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
    expect(createWallet).toHaveBeenCalledWith({ chainType: "canton" });
  });

  it("filters an app-passed list", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    const t = await setup({ keys: [org!, own!] });
    t.session.update(
      t.hook({
        user: linkedUser("u1", org!, own!),
        wallets: [embedded(org!), embedded(own!)],
        excludedWalletAddresses: [org!.address],
      }),
    );
    expect(t.session.getSnapshot().wallets.map((w) => w.address)).toEqual([
      own!.address,
    ]);
    expect(t.session.getSnapshot().wallet?.address).toBe(own!.address);
  });

  it("never selects an excluded wallet by setWallet, and deselects one a later update excludes", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    const t = await setup({ keys: [org!, own!] });
    const user = linkedUser("u1", org!, own!);
    const excluded = [org!.address];
    t.session.update(
      t.hook({ user, wallets: LINKED_LIST, excludedWalletAddresses: excluded }),
    );
    t.session.setWallet(org!.address);
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      phase: "wallet",
      keyFingerprint: null,
    });
    // Before the backend answered, the organization wallet was selected and its provider built.
    const late = await setup({ keys: [org!, own!] });
    late.session.update(late.hook({ user, wallets: LINKED_LIST }));
    expect(late.session.getSnapshot().wallet?.address).toBe(org!.address);
    await late.session.load();
    await late.session.create("orgparty");
    await waitForPhase(late.session, "ready");
    const provider = late.session.getSnapshot().provider;
    expect(provider).not.toBeNull();
    late.session.update(
      late.hook({
        user,
        wallets: LINKED_LIST,
        excludedWalletAddresses: excluded,
      }),
    );
    const snapshot = late.session.getSnapshot();
    expect(snapshot.wallet?.address).toBe(own!.address);
    expect(snapshot.partyId).toBeNull();
    expect(snapshot.provider).toBeNull();
  });

  it("never holds an excluded wallet over the list it left empty", async () => {
    const org = await createEd25519Key("org");
    const t = await setup({ keys: [org!] });
    const user = linkedUser("u1", org!);
    t.session.update(t.hook({ user, wallets: LINKED_LIST }));
    expect(t.session.getSnapshot().wallet?.address).toBe(org!.address);
    t.session.update(
      t.hook({
        user,
        wallets: LINKED_LIST,
        excludedWalletAddresses: [org!.address],
        createWallet: async () => ({}),
      }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      walletStep: "create",
    });
  });

  it("records no excluded wallet as a later login's own, and lets that login create", async () => {
    const [first, org, created] = [
      await createEd25519Key("first"),
      await createEd25519Key("org"),
      await createEd25519Key("new"),
    ];
    const t = await setup({ keys: [first!, org!, created!] });
    t.session.update(
      t.hook({ user: linkedUser("u1", first!), wallets: LINKED_LIST }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(first!.address);
    t.session.update(t.hook({ authenticated: false, user: null, wallets: [] }));
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    const second = linkedUser("u2", org!);
    t.session.update(
      t.hook({
        user: second,
        wallets: LINKED_LIST,
        createWallet,
        excludedWalletAddresses: [org!.address],
      }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "create",
      wallet: null,
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(createWallet).toHaveBeenCalledTimes(1);
  });

  it("keeps the same snapshot for the same hook state and excluded list", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    const t = await setup({ keys: [org!, own!] });
    const user = linkedUser("u1", org!, own!);
    t.session.update(
      t.hook({
        user,
        wallets: LINKED_LIST,
        excludedWalletAddresses: [org!.address],
      }),
    );
    const before = t.session.getSnapshot();
    t.session.update(
      t.hook({
        user,
        wallets: LINKED_LIST,
        excludedWalletAddresses: [org!.address],
      }),
    );
    expect(t.session.getSnapshot()).toBe(before);
  });

  it("refuses an excluded list that is not an array of strings", async () => {
    const t = await setup();
    expect(() =>
      t.session.update(t.hook({ excludedWalletAddresses: "1220abc" as never })),
    ).toThrow(/excludedWalletAddresses/u);
  });

  it("does not keep a just-created wallet selected once it is excluded", async () => {
    const [own, created] = [
      await createEd25519Key("own"),
      await createEd25519Key("new"),
    ];
    const t = await setup({ keys: [own!, created!] });
    const createWallet = vi.fn(async () => ({ address: created!.address }));
    t.session.update(t.hook({ wallets: [], createWallet }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    t.session.update(
      t.hook({
        wallets: [embedded(created!), embedded(own!)],
        createWallet,
        excludedWalletAddresses: [created!.address],
      }),
    );
    expect(t.session.getSnapshot().wallet?.address).toBe(own!.address);
  });
});

describe("excludedWalletAddresses: a retained signer after exclusion", () => {
  it("refuses to sign for an address excluded after the provider was built, and signs again once it is not", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    let retained: { signRawHash: (i: never) => Promise<unknown> } | null = null;
    const t = await setup({
      keys: [org!, own!],
      deps: {
        buildProvider: (options) => {
          retained = (options as { wallet: typeof retained }).wallet;
          return createCantonPrivyProvider(options);
        },
      },
    });
    const user = linkedUser("u1", org!, own!);
    t.session.update(t.hook({ user, wallets: LINKED_LIST }));
    expect(t.session.getSnapshot().wallet?.address).toBe(org!.address);
    await t.session.load();
    await t.session.create("orgparty");
    await waitForPhase(t.session, "ready");
    const provider = t.session.getSnapshot().provider;
    expect(provider).not.toBeNull();
    expect(retained).not.toBeNull();
    const input = {
      address: org!.address,
      chainType: "canton",
      hash: `0x${"00".repeat(32)}`,
    } as never;
    // Before the exclusion the retained signer reaches Privy.
    await expect(retained!.signRawHash(input)).resolves.toBeDefined();
    t.signRawHash.mockClear();

    t.session.update(
      t.hook({
        user,
        wallets: LINKED_LIST,
        excludedWalletAddresses: [org!.address],
      }),
    );
    expect(t.session.getSnapshot().provider).toBeNull();
    // The signer an app kept from before the list arrived is refused, and Privy is never asked.
    await expect(retained!.signRawHash(input)).rejects.toMatchObject({
      code: "PRIVY_LINKED_WALLET_REQUIRED",
    });
    expect(t.signRawHash).not.toHaveBeenCalled();
    // The provider the app kept answers no signing either: it was disconnected with the wallet.
    await expect(
      provider!.request({ method: "isConnected" }),
    ).resolves.toMatchObject({ isConnected: false });

    // The list is read at the moment of signing: a list without the address signs again.
    t.session.update(t.hook({ user, wallets: LINKED_LIST }));
    await expect(retained!.signRawHash(input)).resolves.toBeDefined();
  });
});

describe("excludedWalletAddresses: holds a later exclusion drops", () => {
  it("supersedes a pending party creation for a wallet excluded while Privy's list is loading", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    const t = await setup({ keys: [org!, own!] });
    const user = linkedUser("u1", org!, own!);
    t.session.update(t.hook({ user, wallets: LINKED_LIST }));
    expect(t.session.getSnapshot().wallet?.address).toBe(org!.address);
    await t.session.load();
    const answer = deferred<boolean>();
    t.confirm.mockImplementationOnce(() => answer.promise);
    const pending = t.session.create("orgparty");
    await vi.waitFor(() => expect(t.confirm).toHaveBeenCalledTimes(1));
    // The backend answers while Privy's list is loading again: the organization wallet is dropped at once.
    t.session.update(
      t.hook({
        user,
        wallets: LINKED_LIST,
        walletsReady: false,
        excludedWalletAddresses: [org!.address],
      }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      wallet: null,
      partyId: null,
    });
    answer.resolve(true);
    await expect(pending).resolves.toEqual({ status: "superseded" });
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.session.getSnapshot().provider).toBeNull();
  });

  it("drops the created-wallet hold once its address is excluded, so a create is offered again", async () => {
    const [made, next] = [
      await createEd25519Key("made"),
      await createEd25519Key("next"),
    ];
    const t = await setup({ keys: [made!, next!] });
    const createWallet = vi
      .fn()
      .mockResolvedValueOnce({ address: made!.address })
      .mockResolvedValueOnce({ address: next!.address });
    t.session.update(t.hook({ wallets: [], createWallet }));
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(t.session.getSnapshot().walletStep).toBe("unlisted");
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "refused",
      reason: "wallet-exists",
    });
    t.session.update(
      t.hook({
        wallets: [],
        createWallet,
        excludedWalletAddresses: [made!.address],
      }),
    );
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "create",
      wallet: null,
    });
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(createWallet).toHaveBeenCalledTimes(2);
  });

  it("sets no hold and no selection for a create that finishes after its address was excluded", async () => {
    const made = await createEd25519Key("made");
    const t = await setup({ keys: [made!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi.fn(() => gate.promise);
    t.session.update(t.hook({ wallets: [], createWallet }));
    const result = t.session.createWallet();
    await flush();
    expect(createWallet).toHaveBeenCalledTimes(1);
    // Excluded while the create step runs (an update `autoSelect` otherwise leaves alone).
    t.session.update(
      t.hook({
        wallets: [],
        createWallet,
        excludedWalletAddresses: [made!.address],
      }),
    );
    gate.resolve({ address: made!.address });
    await result;
    expect(t.session.getSnapshot()).toMatchObject({
      walletStep: "create",
      wallet: null,
    });
  });

  it("sets no hold for a superseded create Privy finishes after its address was excluded", async () => {
    const [other, made, next] = [
      await createEd25519Key("o"),
      await createEd25519Key("made"),
      await createEd25519Key("next"),
    ];
    const t = await setup({ keys: [other!, made!, next!] });
    const gate = deferred<{ readonly address: string }>();
    const createWallet = vi
      .fn()
      .mockImplementationOnce(() => gate.promise)
      .mockResolvedValueOnce({ address: next!.address });
    t.session.update(t.hook({ wallets: [external(other!)], createWallet }));
    t.session.setWallet(null);
    const result = t.session.createWallet();
    await flush();
    t.session.setWallet(other!.address);
    await expect(result).resolves.toEqual({ status: "superseded" });
    t.session.update(
      t.hook({
        wallets: [external(other!)],
        createWallet,
        excludedWalletAddresses: [made!.address],
      }),
    );
    // Privy finishes the superseded create after the exclusion: no `update()` or step follows to drop a hold.
    gate.resolve({ address: made!.address });
    await flush();
    await expect(t.session.createWallet()).resolves.toEqual({
      status: "done",
    });
    expect(createWallet).toHaveBeenCalledTimes(2);
  });

  it("keeps the same snapshot when the app passes an identical list holding an excluded wallet", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    const t = await setup({ keys: [org!, own!] });
    const user = linkedUser("u1", org!, own!);
    const wallets = [embedded(org!), embedded(own!)];
    const listener = vi.fn();
    t.session.update(
      t.hook({
        user,
        wallets: [...wallets],
        excludedWalletAddresses: [org!.address],
      }),
    );
    const before = t.session.getSnapshot();
    t.session.subscribe(listener);
    t.session.update(
      t.hook({
        user,
        wallets: [...wallets],
        excludedWalletAddresses: [org!.address],
      }),
    );
    expect(t.session.getSnapshot()).toBe(before);
    expect(listener).not.toHaveBeenCalled();
  });
});

describe("connect() over an incomplete party list", () => {
  const incomplete = { parties: [], complete: false };

  it("never creates a second party: refused after a second scan, unless the caller names the hint", async () => {
    const key = await createEd25519Key();
    const t = await setup({
      keys: [key],
      existing: () => [`old-name::${key.fingerprint}`],
    });
    t.partyLedger.listPartiesMock.mockResolvedValue(incomplete);
    t.session.update(t.hook());
    await expect(t.session.connect()).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      outcome: "not-submitted",
      retryable: true,
    });
    expect(t.partyLedger.listPartiesMock).toHaveBeenCalledTimes(2);
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(t.partyLedger.allocate).not.toHaveBeenCalled();

    await t.session.connect({ partyHint: "chosen" });
    expect(t.session.getSnapshot().partyId).toBe(`chosen::${key.fingerprint}`);
  });

  it("uses the party the second scan finds, or creates one when it is complete", async () => {
    for (const found of [true, false]) {
      const key = await createEd25519Key();
      const partyId = `old-name::${key.fingerprint}`;
      const t = await setup({
        keys: [key],
        existing: () => (found ? [partyId] : []),
      });
      t.partyLedger.listPartiesMock.mockResolvedValueOnce(incomplete);
      t.session.update(t.hook());
      await t.session.connect();
      expect(t.session.getSnapshot().partyId).toBe(
        found ? partyId : `wallet::${key.fingerprint}`,
      );
      expect(t.partyLedger.allocate).toHaveBeenCalledTimes(found ? 0 : 1);
    }
  });
});

describe("two connect() calls at once", () => {
  it("run one after the other in one tick, and share one provider and one approval", async () => {
    const t = await setup();
    t.session.update(t.hook());
    const [first, second] = await Promise.all([
      t.session.connect(),
      t.session.connect(),
    ]);
    expect(second).toBe(first);
    expect(t.confirm).toHaveBeenCalledTimes(1);
    t.session.dispose();
  });

  it("each use their own hint", async () => {
    const t = await setup();
    t.session.update(t.hook());
    await Promise.all([
      t.session.connect({ partyHint: "savings" }),
      t.session.connect({ partyHint: "spending" }),
    ]);
    expect([...t.partyLedger.parties].sort()).toEqual([
      `savings::${t.key.fingerprint}`,
      `spending::${t.key.fingerprint}`,
    ]);
    t.session.dispose();
  });

  it("tell the declined one that the user declined, though the other one starts at once", async () => {
    const t = await setup();
    t.confirm.mockResolvedValueOnce(false);
    t.session.update(t.hook());
    const [first, second] = await Promise.allSettled([
      t.session.connect(),
      t.session.connect(),
    ]);
    expect(first).toMatchObject({
      status: "rejected",
      reason: { code: "USER_REJECTED" },
    });
    expect(second.status).toBe("fulfilled");
    t.session.dispose();
  });

  it("ask a shared latch that does not show its holder again after a pause, until the signal aborts", async () => {
    let refusals = 3;
    const latch: CantonPrivyWriteLatch = {
      run: vi.fn(async (_label, fn) => {
        if (refusals > 0) {
          refusals -= 1;
          return { status: "refused", reason: "busy" };
        }
        await fn({ signal: new AbortController().signal });
        return { status: "done" };
      }),
    };
    const t = await setup({ session: { latch } });
    t.session.update(t.hook());
    await expect(t.session.connect()).resolves.toBeDefined();
    t.session.dispose();

    refusals = Number.POSITIVE_INFINITY;
    const held = await setup({ session: { latch } });
    held.session.update(held.hook());
    const abort = new AbortController();
    vi.mocked(latch.run).mockClear();
    const connected = held.session.connect({ signal: abort.signal });
    setTimeout(() => abort.abort(), 150);
    await expect(connected).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(vi.mocked(latch.run).mock.calls.length).toBeLessThan(5);
    held.session.dispose();
  });
});

describe("connect() of a user who left", () => {
  const leave = async (t: Awaited<ReturnType<typeof setup>>, how: string) => {
    const [, bob] = t.keys;
    if (how === "a logout") {
      t.session.update(t.hook({ authenticated: false }));
      await flush();
    }
    t.session.update(
      t.hook({
        user: linkedUser("did:privy:bob", bob!),
        wallets: [embedded(bob!)],
      }),
    );
  };
  const alone = async () => {
    const t = await setup({
      keys: [await createEd25519Key(), await createEd25519Key()],
    });
    const [alice] = t.keys;
    const user = linkedUser("did:privy:alice", alice!);
    return { ...t, user, wallets: [embedded(alice!)] };
  };

  it.each(["a logout", "a switch"])(
    "never creates a party for the next user after %s, while it waited for the wallet list",
    async (how) => {
      const t = await alone();
      const { user, wallets } = t;
      t.session.update(t.hook({ user, wallets, walletsReady: false }));
      const connected = t.session.connect();
      await flush();
      const refused = expect(connected).rejects.toMatchObject({
        code: "SIGNING_ABORTED",
      });
      await leave(t, how);
      await refused;
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(t.confirm).not.toHaveBeenCalled();
      expect(t.partyLedger.parties.size).toBe(0);
      // The next user's own call works.
      await t.session.connect();
      expect(t.confirm).toHaveBeenCalledTimes(1);
      t.session.dispose();
    },
  );

  it.each(["a logout", "a switch"])(
    "never creates a party for the next user after %s, while it waited for another call",
    async (how) => {
      const t = await alone();
      const { user, wallets } = t;
      t.confirm.mockImplementationOnce(() => new Promise<boolean>(() => {}));
      t.session.update(t.hook({ user, wallets }));
      const calls = Promise.allSettled([
        t.session.connect(),
        t.session.connect(),
      ]);
      await vi.waitFor(() => expect(t.confirm).toHaveBeenCalledTimes(1));
      await leave(t, how);
      expect((await calls).map((call) => call.status)).toEqual([
        "rejected",
        "rejected",
      ]);
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(t.confirm).toHaveBeenCalledTimes(1);
      expect(t.partyLedger.parties.size).toBe(0);
      t.session.dispose();
    },
  );
});

describe("connect() whose caller stops asking while the parties load", () => {
  /** A shared latch that runs `after` when the first `load` has ended, before its caller hears of it. */
  const latchThen = (after: () => void): CantonPrivyWriteLatch => {
    let first = true;
    return {
      run: async (_label, fn) => {
        await fn({ signal: new AbortController().signal });
        if (first) {
          first = false;
          after();
          await flush();
        }
        return { status: "done" };
      },
    };
  };

  it.each([undefined, "chosen"])(
    "never sets up the next user after a switch (partyHint %s)",
    async (partyHint) => {
      let leave = () => {};
      const t = await setup({
        keys: [await createEd25519Key(), await createEd25519Key()],
        session: { latch: latchThen(() => leave()) },
      });
      const [alice, bob] = t.keys;
      const as = (id: string, key: TestKey) =>
        t.hook({ user: linkedUser(id, key), wallets: [embedded(key)] });
      leave = () => t.session.update(as("did:privy:bob", bob!));
      t.session.update(as("did:privy:alice", alice!));
      await expect(
        t.session.connect(partyHint === undefined ? {} : { partyHint }),
      ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
      expect(t.confirm).not.toHaveBeenCalled();
      expect(t.partyLedger.parties.size).toBe(0);
      // Only Alice's list was read.
      expect(t.purposes).toEqual(["list-parties"]);
      t.session.dispose();
    },
  );

  it.each([
    [undefined, true],
    [undefined, false],
    ["chosen", true],
  ])(
    "never asks for an approval once its signal aborted (partyHint %s, complete list %s)",
    async (partyHint, complete) => {
      const abort = new AbortController();
      const t = await setup({
        list: { complete },
        session: { latch: latchThen(() => abort.abort()) },
      });
      t.session.update(t.hook());
      await expect(
        t.session.connect({
          signal: abort.signal,
          ...(partyHint === undefined ? {} : { partyHint }),
        }),
      ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
      expect(t.confirm).not.toHaveBeenCalled();
      expect(t.purposes).toEqual(["list-parties"]);
      t.session.dispose();
    },
  );
});

describe("connect() aborted while a step runs", () => {
  const connecting = async (
    make: (abort: AbortController) => Parameters<typeof setup>[0],
  ) => {
    const abort = new AbortController();
    const t = await setup(make(abort));
    t.session.update(t.hook());
    const connected = t.session.connect({ signal: abort.signal });
    connected.catch(() => {});
    return { ...t, abort, connected };
  };

  it("opens no approval when it aborts before the party is prepared", async () => {
    const t = await connecting((abort) => ({
      deps: {
        onboard: (options) => {
          abort.abort();
          return onboardCantonPrivyParty(options);
        },
      },
    }));
    await expect(t.connected).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "not-submitted",
    });
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.partyLedger.parties.size).toBe(0);
    t.session.dispose();
  });

  it("closes an open approval, and a late yes creates nothing", async () => {
    const answer = deferred<boolean>();
    let dialog: AbortSignal | undefined;
    const confirm = vi.fn(
      (_intent: unknown, options: { readonly signal: AbortSignal }) => {
        dialog = options.signal;
        return answer.promise;
      },
    );
    const t = await connecting(() => ({ session: { confirm } }));
    await vi.waitFor(() => expect(dialog).toBeDefined());
    t.abort.abort();
    await expect(t.connected).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "not-submitted",
    });
    expect(dialog!.aborted).toBe(true);
    answer.resolve(true);
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(t.signRawHash).not.toHaveBeenCalled();
    expect(t.partyLedger.parties.size).toBe(0);
    t.session.dispose();
  });

  it("ends a load that never answers", async () => {
    const loadContext = vi.fn(
      () => new Promise<CantonPrivySessionContext>(() => {}),
    );
    const t = await connecting(() => ({ session: { loadContext } }));
    await vi.waitFor(() => expect(loadContext).toHaveBeenCalled());
    t.abort.abort();
    await expect(t.connected).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
    });
    t.session.dispose();
  });

  it("says the party may exist once its creation was sent, and the next connect finds it", async () => {
    const t = await connecting((abort) => ({
      deps: {
        onboard: (options) =>
          onboardCantonPrivyParty({
            ...options,
            transport: {
              call: async (op, account, params, callOptions) => {
                const answer = await options.transport.call(
                  op,
                  account,
                  params,
                  callOptions,
                );
                if (op === "allocateParty") abort.abort();
                return answer;
              },
            },
          }),
      },
    }));
    await expect(t.connected).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "unknown",
    });
    expect(t.partyLedger.parties.size).toBe(1);
    await expect(t.session.connect()).resolves.toBeDefined();
    expect(t.confirm).toHaveBeenCalledTimes(1);
    expect(t.partyLedger.parties.size).toBe(1);
    t.session.dispose();
  });
});

describe("after an aborted connect()", () => {
  const stored = async (
    deps: (abort: AbortController) => Partial<CantonPrivySessionDeps>,
  ) => {
    const abort = new AbortController();
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      deps: deps(abort),
    });
    t.setPolicy({ storedPartyId: `alice::${t.key.fingerprint}` });
    t.session.update(t.hook());
    return { ...t, abort };
  };

  it("restore() still finds the stored party", async () => {
    let lookups = 0;
    const t = await stored((abort) => ({
      findParty: (options) => {
        lookups += 1;
        if (lookups === 1) abort.abort();
        return lookUpPartyCore({
          client: options.transport,
          publicKeyDer: options.publicKeyDer,
          partyHint: options.partyHint,
          signal: options.signal,
        });
      },
    }));
    const connected = t.session.connect({ signal: t.abort.signal });
    const refused = expect(connected).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
    });
    await vi.waitFor(() => expect(lookups).toBe(1));
    await expect(t.session.restore()).resolves.not.toBeNull();
    await refused;
    expect(t.confirm).not.toHaveBeenCalled();
    t.session.dispose();
  });

  it.each(["before", "after"])(
    "restore() finds it after two connects, the second called %s the first aborted, abort in turn",
    async (when) => {
      const gates: ReturnType<typeof deferred<void>>[] = [];
      const t = await stored(() => ({
        findParty: async (options) => {
          if (gates.length < 2) {
            const gate = deferred<void>();
            gates.push(gate);
            await gate.promise;
          }
          return lookUpPartyCore({
            client: options.transport,
            publicKeyDer: options.publicKeyDer,
            partyHint: options.partyHint,
            signal: options.signal,
          });
        },
      }));
      const second = new AbortController();
      const connect = (signal: AbortSignal) =>
        expect(t.session.connect({ signal })).rejects.toMatchObject({
          code: "SIGNING_ABORTED",
        });
      const calls = [connect(t.abort.signal)];
      await vi.waitFor(() => expect(gates).toHaveLength(1));
      if (when === "before") calls.push(connect(second.signal));
      t.abort.abort();
      if (when === "after") calls.push(connect(second.signal));
      await vi.waitFor(() => expect(gates).toHaveLength(2));
      second.abort();
      await expect(t.session.restore()).resolves.not.toBeNull();
      await Promise.all(calls);
      t.session.dispose();
    },
  );

  it("restore() answers null at once when the parties are loaded and none is known, each time", async () => {
    const t = await setup();
    t.session.update(t.hook());
    await t.session.load();
    await expect(t.session.restore()).resolves.toBeNull();
    await expect(t.session.restore()).resolves.toBeNull();
    t.session.dispose();
  });

  it("keeps a list the page had loaded before it", async () => {
    const t = await setup();
    t.session.update(t.hook());
    await t.session.load();
    t.confirm.mockImplementationOnce(() => new Promise<boolean>(() => {}));
    const abort = new AbortController();
    const connected = t.session.connect({ signal: abort.signal });
    connected.catch(() => {});
    await vi.waitFor(() => expect(t.confirm).toHaveBeenCalled());
    abort.abort();
    await expect(connected).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(t.session.getSnapshot()).toMatchObject({
      phase: "choose-party",
      parties: [],
    });
    t.session.dispose();
  });

  it.each(["fails", "succeeds"])(
    "another connect() goes on once the wallet create it left behind %s, however long that takes",
    async (how) => {
      const t = await setup();
      const first = deferred<unknown>();
      const createWallet = vi.fn<() => Promise<unknown>>(async () => {
        t.session.update(t.hook());
        return { address: t.key.address };
      });
      createWallet.mockImplementationOnce(() => first.promise);
      t.session.update(t.hook({ wallets: [], createWallet }));
      const abort = new AbortController();
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      let second: Promise<unknown>;
      try {
        const aborted = t.session.connect({ signal: abort.signal });
        aborted.catch(() => {});
        second = t.session.connect();
        second.catch(() => {});
        await vi.advanceTimersByTimeAsync(0);
        expect(createWallet).toHaveBeenCalledTimes(1);
        abort.abort();
        await expect(aborted).rejects.toMatchObject({
          code: "SIGNING_ABORTED",
        });
        await vi.advanceTimersByTimeAsync(CONNECT_WALLET_WAIT_MS + 5_000);
        if (how === "fails") first.reject(new Error("Privy is down"));
        else {
          first.resolve({ address: t.key.address });
          await vi.advanceTimersByTimeAsync(0);
          t.session.update(t.hook());
        }
        await vi.advanceTimersByTimeAsync(0);
      } finally {
        vi.useRealTimers();
      }
      await expect(second).resolves.toBeDefined();
      expect(createWallet).toHaveBeenCalledTimes(how === "fails" ? 2 : 1);
      t.session.dispose();
    },
  );
});

describe("a shared latch that lets a step wait", () => {
  it.each(["createWallet", "connect"] as const)(
    "never creates a wallet for the next user from a %s() that waited through a logout",
    async (method) => {
      const free = deferred<void>();
      const latch: CantonPrivyWriteLatch = {
        run: async (_label, fn) => {
          await free.promise;
          await fn({ signal: new AbortController().signal });
          return { status: "done" };
        },
      };
      const t = await setup({ session: { latch } });
      const createWallet = vi.fn(async () => ({}));
      const as = (id: string) =>
        t.hook({ user: { id, linkedAccounts: [] }, wallets: [], createWallet });
      t.session.update(as("did:privy:alice"));
      const asked = Promise.resolve(t.session[method]()).catch(() => null);
      await flush();
      t.session.update(t.hook({ authenticated: false, wallets: [] }));
      t.session.update(as("did:privy:bob"));
      free.resolve();
      await asked;
      expect(createWallet).not.toHaveBeenCalled();
      t.session.dispose();
    },
  );

  it("restore() asks a held latch without subscribe again until it frees", async () => {
    let holder: object | null = null;
    const latch: CantonPrivyWriteLatch = {
      getSnapshot: () => ({ holder }),
      run: async (_label, fn) => {
        if (holder) return { status: "refused", reason: "busy" };
        await fn({ signal: new AbortController().signal });
        return { status: "done" };
      },
    };
    const t = await setup({
      existing: (key) => [`alice::${key.fingerprint}`],
      session: { latch },
    });
    t.setPolicy({ storedPartyId: `alice::${t.key.fingerprint}` });
    t.session.update(t.hook());
    const restored = t.session.restore();
    holder = {};
    setTimeout(() => (holder = null), 250);
    await expect(restored).resolves.not.toBeNull();
    t.session.dispose();
  });

  it("connect() goes on once a held latch without subscribe frees, before its steps and before the provider", async () => {
    let holder: object | null = {};
    const latch: CantonPrivyWriteLatch = {
      getSnapshot: () => ({ holder }),
      run: async (_label, fn) => {
        if (holder) return { status: "refused", reason: "busy" };
        await fn({ signal: new AbortController().signal });
        // Someone else takes it the moment the step ends.
        holder = {};
        setTimeout(() => (holder = null), 150);
        return { status: "done" };
      },
    };
    const t = await setup({ session: { latch } });
    t.session.update(t.hook());
    setTimeout(() => (holder = null), 150);
    await expect(t.session.connect()).resolves.toBeDefined();
    t.session.dispose();
  });

  it("restore() keeps one retry running, however many updates come meanwhile", async () => {
    const latch: CantonPrivyWriteLatch = {
      run: vi.fn(async () => ({ status: "refused", reason: "busy" })),
    };
    const t = await setup({ session: { latch } });
    void t.session.restore();
    for (let i = 0; i < 20; i += 1) {
      t.session.update(t.hook());
      await flush();
    }
    vi.mocked(latch.run).mockClear();
    await new Promise((resolve) => setTimeout(resolve, 350));
    expect(vi.mocked(latch.run).mock.calls.length).toBeLessThanOrEqual(4);
    t.session.dispose();
  });

  it.each(["an abort", "a logout"])(
    "ends a connect() at once on %s, though the latch still holds its step back",
    async (how) => {
      const free = deferred<void>();
      const ended = vi.fn();
      const latch: CantonPrivyWriteLatch = {
        run: async (_label, fn) => {
          await free.promise;
          await fn({ signal: new AbortController().signal });
          ended();
          return { status: "done" };
        },
      };
      const t = await setup({ session: { latch } });
      t.session.update(t.hook());
      const abort = new AbortController();
      const connected = t.session.connect({ signal: abort.signal });
      connected.catch(() => {});
      await flush();
      if (how === "an abort") abort.abort();
      else t.session.update(t.hook({ authenticated: false }));
      await expect(connected).rejects.toMatchObject({
        code: "SIGNING_ABORTED",
      });
      // The latch gets to the step later: it does nothing, and the session is not left busy.
      free.resolve();
      await vi.waitFor(() => expect(ended).toHaveBeenCalled());
      expect(t.loadContext).not.toHaveBeenCalled();
      expect(t.session.getSnapshot()).toMatchObject({
        busy: false,
        operation: null,
      });
      t.session.dispose();
    },
  );

  it.each(["that does not show its holder", "that does"])(
    "restore() waits for its retry when a latch %s was busy",
    async (which) => {
      const shown = nodeLikeLatch();
      let refusals = 2;
      const hidden: CantonPrivyWriteLatch = {
        run: async (_label, fn) => {
          if (refusals-- > 0) return { status: "refused", reason: "busy" };
          await fn({ signal: new AbortController().signal });
          return { status: "done" };
        },
      };
      const latch = which === "that does" ? shown : hidden;
      const t = await setup({
        existing: (key) => [`alice::${key.fingerprint}`],
        partyPolicy: undefined,
        session: { latch },
      });
      t.setPolicy({ storedPartyId: `alice::${t.key.fingerprint}` });
      t.session.update(t.hook());
      const restored = t.session.restore();
      const write = deferred<void>();
      // Another writer takes the latch in the same tick, before the restore's own step.
      if (latch === shown) void shown.run("token", () => write.promise);
      setTimeout(() => write.resolve(), 30);
      await expect(restored).resolves.not.toBeNull();
      expect(t.session.getSnapshot().phase).toBe("ready");
      t.session.dispose();
    },
  );
});

describe("connect() and a disconnected provider", () => {
  it("never reconnects a provider the session already dropped", async () => {
    const built = deferred<Cip103Provider>();
    let provider: Cip103Provider | undefined;
    const t = await setup({
      existing: (key) => [`wallet::${key.fingerprint}`],
      deps: {
        buildProvider: async (options) => {
          provider = await createCantonPrivyProvider(options);
          return built.promise;
        },
      },
    });
    t.session.update(t.hook());
    const connected = t.session.connect();
    connected.catch(() => {});
    await vi.waitFor(() => expect(provider).toBeDefined());
    await flush();
    // Heard after connect() took the provider, in the same tick: the user logs out before connect() goes on.
    t.session.subscribe(() => {
      if (t.session.getSnapshot().provider !== null) {
        t.session.update(t.hook({ authenticated: false }));
      }
    });
    built.resolve(provider!);
    await expect(connected).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    await expect(
      provider!.request({ method: "isConnected" }),
    ).resolves.toMatchObject({ isConnected: false });
    t.session.dispose();
  });
});

describe("maxPreparedTtlMs", () => {
  it.each([0, 0.5, Number.NaN, 24 * 60 * 60_000 + 1])(
    "refuses %s when the session is created",
    async (maxPreparedTtlMs) => {
      await expect(
        setup({ session: { maxPreparedTtlMs } }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    },
  );

  it("bounds both the new party and the provider", async () => {
    const onboard = vi.fn(onboardCantonPrivyParty);
    const buildProvider = vi.fn(createCantonPrivyProvider);
    const t = await setup({
      session: { maxPreparedTtlMs: 600_000 },
      deps: { onboard, buildProvider },
    });
    t.session.update(t.hook());
    await t.session.connect();
    for (const call of [onboard, buildProvider]) {
      expect(call).toHaveBeenCalledWith(
        expect.objectContaining({ maxPreparedTtlMs: 600_000 }),
      );
    }
    t.session.dispose();
  });
});
