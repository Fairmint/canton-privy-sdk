/**
 * The controller behind `/react` and `/expo`'s `useCantonPrivy` (framework-free): Privy's headers on every call, the
 * session it drives, `connect`/`onboard` errors kept in state, and the shared approval queue `useConfirmQueue` shows.
 */
import { describe, expect, it, vi } from "vitest";

import {
  createCantonPrivyHookController,
  INITIAL_STATE,
  sharedConfirmQueue,
  type PrivyHookInputs,
} from "../../../src/browser/session/hooks.js";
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
  const controller = createCantonPrivyHookController(
    {
      url: "https://app.example/api/canton",
      fetch: fetch as never,
      storage: null,
    },
    () => inputs.current,
    () => confirm,
  );
  controller.session.update(inputs.current.state);
  return { controller, headers, confirm, inputs };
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

  it("asks the user through the shared queue useConfirmQueue renders", async () => {
    const queue = sharedConfirmQueue();
    expect(sharedConfirmQueue()).toBe(queue);
    const answer = queue.ask({ title: "Approve", lines: [["Action", "Test"]] });
    const open = queue.getSnapshot();
    expect(open?.title).toBe("Approve");
    queue.settle(open!.id, true);
    await expect(answer).resolves.toBe(true);
  });
});
