/**
 * `useCantonPrivy` and `useConfirmQueue` of `/react` and `/expo`, rendered with React over faked Privy hooks and the
 * real backend in memory, with and without StrictMode.
 */
import { act, createElement, useEffect, useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { CantonPrivyStorageLike } from "../../../src/internal/observable.js";
import * as expoEntry from "../../../src/expo.js";
import * as reactEntry from "../../../src/react.js";
import {
  createEd25519Key,
  createTestBackend,
  createTestPartyLedger,
  privyCantonWallet,
  signRawHashWith,
  type TestKey,
} from "../../support/index.js";
import { mount } from "../../support/render.js";

/** What Privy's hooks answer at the next render. */
const privy = vi.hoisted(() => ({
  ready: true,
  user: null as { id: string; linkedAccounts: unknown[] } | null,
  signRawHash: async (_input: never): Promise<unknown> => {
    throw new Error("no key");
  },
}));

vi.mock("@privy-io/react-auth", () => ({
  usePrivy: () => ({
    ready: privy.ready,
    authenticated: privy.user !== null,
    user: privy.user,
    getAccessToken: async () => "access",
  }),
  useIdentityToken: () => ({ identityToken: "identity" }),
  useLogin: ({ onError }: { onError: (error: unknown) => void }) => ({
    // The user closes Privy's modal.
    login: () => onError("exited_auth_flow"),
  }),
  getIdentityToken: async () => "identity",
}));
vi.mock("@privy-io/expo", () => ({
  usePrivy: () => ({
    isReady: privy.ready,
    user: privy.user,
    getAccessToken: async () => "access",
  }),
  useIdentityToken: () => ({ getIdentityToken: async () => "identity" }),
}));
const extendedChains = vi.hoisted(() => () => ({
  useCreateWallet: () => ({
    createWallet: async () => {
      throw new Error("no create in these tests");
    },
  }),
  useSignRawHash: () => ({
    signRawHash: (input: never) => privy.signRawHash(input),
  }),
}));
vi.mock("@privy-io/react-auth/extended-chains", extendedChains);
vi.mock("@privy-io/expo/extended-chains", extendedChains);

type Options = reactEntry.UseCantonPrivyOptions;
type Result = reactEntry.UseCantonPrivyResult;

function logIn(id: string, key: TestKey, ...others: TestKey[]) {
  privy.user = {
    id,
    linkedAccounts: [...others, key].map((one) => privyCantonWallet(one)),
  };
  privy.signRawHash = signRawHashWith(key) as typeof privy.signRawHash;
}

afterEach(() => {
  privy.ready = true;
  privy.user = null;
});

async function backend(existing: readonly string[] = []) {
  const { server } = await createTestBackend({
    partyLedger: createTestPartyLedger({ existing }),
  });
  return vi.fn(async (input: string | URL | Request, init?: RequestInit) =>
    server.handle(new Request(input, init), {
      caller: { type: "session", subject: "alice" } as never,
    }),
  );
}

/**
 * Lets the session's steps, all in memory, run and render. One `act` per look: React 18 renders nothing until the `act`
 * around it ends.
 */
async function settle(until: () => boolean): Promise<void> {
  await vi.waitFor(async () => {
    await act(async () => {});
    expect(until()).toBe(true);
  });
}

const cases = (
  [
    ["/react", reactEntry],
    ["/expo", expoEntry],
  ] as const
).flatMap(([name, entry]) =>
  [false, true].map((strict) => ({ name, entry, strict })),
);

describe.each(cases)("$name rendered (StrictMode: $strict)", (testCase) => {
  const { entry, strict } = testCase;

  /** Renders the hook with the options `make` answers at each render. */
  async function renderHook(make: () => Options) {
    const seen = { renders: 0, result: null as Result | null };
    const Wallet = (_props: { readonly tick: number }) => {
      seen.renders += 1;
      seen.result = entry.useCantonPrivy(make());
      return null;
    };
    const root = await mount(Wallet, { tick: 0 }, { strict });
    let tick = 0;
    return {
      seen,
      get result() {
        return seen.result!;
      },
      rerender: () => root.render({ tick: ++tick }),
      connect: () => act(async () => seen.result!.connect()),
      unmount: root.unmount,
    };
  }

  const url = "https://app.example/api/canton";
  const confirm = async () => true;

  it("connects, and disconnects when it unmounts", async () => {
    const key = await createEd25519Key();
    logIn("did:privy:alice", key);
    const fetch = await backend();
    const hook = await renderHook(() => ({ url, fetch, confirm }));
    await hook.connect();
    expect(hook.result.error).toBeNull();
    expect(hook.result.snapshot.partyId).toBe(`wallet::${key.fingerprint}`);
    const provider = hook.result.provider!;
    await hook.unmount();
    await expect(
      provider.request({ method: "isConnected" }),
    ).resolves.toMatchObject({ isConnected: false });
  });

  it("keeps one session when every object option is made inline", async () => {
    const key = await createEd25519Key();
    logIn("did:privy:alice", key);
    const fetch = await backend();
    const data = new Map<string, string>();
    const hook = await renderHook(() => ({
      url,
      fetch: (input, init) => fetch(input as string, init),
      getHeaders: () => ({ authorization: "Bearer access" }),
      describers: [],
      knownContracts: () => ({}),
      partyPolicy: { storedPartyId: null },
      excludedWalletAddresses: [],
      storage: {
        getItem: (name) => data.get(name) ?? null,
        setItem: (name, value) => void data.set(name, value),
        removeItem: (name) => void data.delete(name),
      } satisfies CantonPrivyStorageLike,
    }));
    await settle(() => hook.result.snapshot.phase === "choose-party");
    const calls = fetch.mock.calls.length;
    const { renders } = hook.seen;
    for (let i = 0; i < 5; i += 1) await hook.rerender();
    expect(hook.seen.renders - renders).toBeLessThanOrEqual(strict ? 10 : 5);
    expect(fetch).toHaveBeenCalledTimes(calls);
    expect(hook.result.snapshot.phase).toBe("choose-party");
    await hook.unmount();
  });

  it("starts a new session for a new url or limit", async () => {
    const key = await createEd25519Key();
    logIn("did:privy:alice", key);
    const fetch = await backend([`wallet::${key.fingerprint}`]);
    let options: Options = { url, fetch, confirm };
    const hook = await renderHook(() => options);
    await hook.connect();
    let { provider } = hook.result;
    for (const change of [
      { url: `${url}/v2` },
      { hintBase: "acme" },
      { maxPreparedTtlMs: 600_000 },
      { timeoutMs: 60_000 },
    ]) {
      options = { ...options, ...change };
      await hook.rerender();
      expect(hook.result.provider).toBeNull();
      await hook.connect();
      expect(hook.result.error).toBeNull();
      expect(hook.result.provider).not.toBe(provider);
      provider = hook.result.provider;
    }
    await hook.unmount();
  });

  it("takes no wallet until excludedWalletAddresses is known", async () => {
    const organization = await createEd25519Key();
    const key = await createEd25519Key();
    logIn("did:privy:alice", key, organization);
    const fetch = await backend([
      `wallet::${organization.fingerprint}`,
      `wallet::${key.fingerprint}`,
    ]);
    let excludedWalletAddresses: readonly string[] | null = null;
    const hook = await renderHook(() => ({
      url,
      fetch,
      confirm,
      excludedWalletAddresses,
    }));
    let connected = false;
    void hook.result.connect().then(() => (connected = true));
    await hook.rerender();
    expect(hook.result.snapshot).toMatchObject({ wallet: null, wallets: [] });
    expect(fetch).not.toHaveBeenCalled();
    expect(connected).toBe(false);
    excludedWalletAddresses = [organization.address];
    await hook.rerender();
    await settle(() => connected);
    expect(hook.result.error).toBeNull();
    expect(hook.result.snapshot.partyId).toBe(`wallet::${key.fingerprint}`);
    await hook.unmount();
  });

  it("clears a failure once the user logs in, and shows none of it to the next user", async () => {
    const alice = await createEd25519Key();
    const bob = await createEd25519Key();
    const fetch = await backend([`wallet::${alice.fingerprint}`]);
    let approve = false;
    const hook = await renderHook(() => ({
      url,
      fetch,
      confirm: async () => approve,
    }));
    await hook.connect();
    expect(hook.result.error?.code).toBe("PRIVY_IDENTITY_REQUIRED");
    logIn("did:privy:alice", alice);
    await hook.rerender();
    expect(hook.result.error).toBeNull();
    await hook.connect();
    await act(async () => hook.result.onboard({ partyHint: "savings" }));
    expect(hook.result.error?.code).toBe("USER_REJECTED");
    logIn("did:privy:bob", bob);
    await hook.rerender();
    expect(hook.result.error).toBeNull();
    approve = true;
    await hook.connect();
    expect(hook.result.snapshot.partyId).toBe(`wallet::${bob.fingerprint}`);
    await hook.unmount();
  });

  it("runs a mount effect's connect, and useConfirmQueue shows and answers its request", async () => {
    const key = await createEd25519Key();
    logIn("did:privy:alice", key);
    const fetch = await backend();
    const seen: {
      result: Result | null;
      queue: reactEntry.UseConfirmQueueResult | null;
    } = { result: null, queue: null };
    const App = () => {
      const result = entry.useCantonPrivy({ url, fetch });
      const { connect } = result;
      seen.result = result;
      seen.queue = entry.useConfirmQueue();
      useEffect(() => {
        void connect();
      }, [connect]);
      return null;
    };
    const root = await mount(App, {}, { strict });
    await settle(() => seen.queue!.current !== null);
    expect(seen.queue!.current?.intent).toMatchObject({ kind: "party" });
    await act(async () => seen.queue!.approve(seen.queue!.current!.id));
    await settle(() => seen.result!.provider !== null);
    expect(seen.result!.error).toBeNull();
    expect(seen.queue!.current).toBeNull();
    await root.unmount();
  });

  it("connects the user a child's effect sees, when one user replaces another in one render", async () => {
    const alice = await createEd25519Key();
    const bob = await createEd25519Key();
    const fetch = await backend();
    const seen = { result: null as Result | null };
    const Child = (props: {
      readonly user: string;
      readonly connect: Result["connect"];
    }) => {
      const { user, connect } = props;
      useEffect(() => {
        void connect();
      }, [user, connect]);
      return null;
    };
    const App = (_props: { readonly tick: number }) => {
      const result = entry.useCantonPrivy({ url, fetch, confirm });
      seen.result = result;
      return createElement(Child, {
        user: privy.user!.id,
        connect: result.connect,
      });
    };
    logIn("did:privy:alice", alice);
    const root = await mount(App, { tick: 0 }, { strict });
    await settle(() => seen.result!.provider !== null);
    logIn("did:privy:bob", bob);
    await root.render({ tick: 1 });
    await settle(
      () =>
        seen.result!.snapshot.partyId === `wallet::${bob.fingerprint}` &&
        seen.result!.provider !== null,
    );
    expect(seen.result!.error).toBeNull();
    await root.unmount();
  });

  it("never restores the previous user's provider to a child's effect", async () => {
    const alice = await createEd25519Key();
    const bob = await createEd25519Key();
    const fetch = await backend();
    const seen = { result: null as Result | null };
    const parties: (string | undefined)[] = [];
    const Child = (props: {
      readonly user: string;
      readonly session: Result["session"];
    }) => {
      const { user, session } = props;
      useEffect(() => {
        if (user !== "did:privy:bob") return;
        void session.restore().then(async (provider) => {
          const account = await provider?.request({
            method: "getPrimaryAccount",
          });
          parties.push(account?.partyId);
        });
      }, [user, session]);
      return null;
    };
    const App = (_props: { readonly tick: number }) => {
      const result = entry.useCantonPrivy({ url, fetch, confirm });
      seen.result = result;
      return createElement(Child, {
        user: privy.user!.id,
        session: result.session,
      });
    };
    logIn("did:privy:alice", alice);
    const root = await mount(App, { tick: 0 }, { strict });
    await act(async () => seen.result!.connect());
    logIn("did:privy:bob", bob);
    await root.render({ tick: 1 });
    await settle(() => parties.length > 0);
    expect(parties).not.toContain(`wallet::${alice.fingerprint}`);
    await root.unmount();
  });

  it("gives each call its own session", async () => {
    const key = await createEd25519Key();
    logIn("did:privy:alice", key);
    const fetch = await backend();
    const results: Result[] = [];
    const Page = () => {
      const [options] = useState<Options>({ url, fetch, confirm });
      results[0] = entry.useCantonPrivy(options);
      results[1] = entry.useCantonPrivy(options);
      return null;
    };
    const root = await mount(Page, {}, { strict });
    await act(async () => results[0]!.connect());
    expect(results.map(({ snapshot }) => snapshot.phase)).toEqual([
      "ready",
      "choose-party",
    ]);
    await root.unmount();
  });
});
