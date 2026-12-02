/**
 * `grantCantonPrivyServerSigner` and `revokeCantonPrivyServerSigner`: the user's grant goes through the app's `confirm`
 * with a `delegation` intent before Privy's `useSigners().addSigners` is called; revoking calls `removeSigners`.
 * Structural over react-auth's hook (its published `UseSignersInterface` is assignable).
 */
import type { useSigners } from "@privy-io/react-auth";
import { describe, expect, it, vi } from "vitest";

import {
  type CantonPrivyAppConfirm,
  createCantonPrivyConfirmQueue,
  grantCantonPrivyServerSigner,
  type GrantCantonPrivyServerSignerOptions,
  revokeCantonPrivyServerSigner,
  type RevokeCantonPrivyServerSignerOptions,
} from "../../../src/browser.js";
import {
  CantonPrivyError,
  describeCantonPrivySigningIntent,
  type CantonPrivySigningIntent,
} from "../../../src/index.js";
import { createEd25519Key, privyCantonWallet } from "../../support/index.js";

async function setup(confirmed: unknown = true) {
  const key = await createEd25519Key("ada");
  const wallet = privyCantonWallet(key);
  const confirm = vi.fn<CantonPrivyAppConfirm>(
    async () => confirmed as boolean,
  );
  const addSigners = vi.fn(async () => ({ user: {} }));
  const removeSigners = vi.fn(async () => ({ user: {} }));
  return { key, wallet, confirm, addSigners, removeSigners };
}

describe("grantCantonPrivyServerSigner", () => {
  it("asks confirm with a delegation intent, then adds exactly the app's signer and policy", async () => {
    const s = await setup();
    await grantCantonPrivyServerSigner({
      wallet: s.wallet,
      addSigners: s.addSigners,
      signerId: "kq-app",
      policyIds: ["pol-1"],
      confirm: s.confirm,
    });
    const [intent] = s.confirm.mock.calls[0] ?? [];
    expect(intent).toEqual({
      kind: "delegation",
      address: s.key.address,
      signerId: "kq-app",
      policyIds: ["pol-1"],
    });
    expect(s.addSigners).toHaveBeenCalledWith({
      address: s.key.address,
      signers: [{ signerId: "kq-app", policyIds: ["pol-1"] }],
    });
    expect(s.confirm.mock.invocationCallOrder[0]).toBeLessThan(
      s.addSigners.mock.invocationCallOrder[0] ?? 0,
    );
    // The intent is describable for the app's dialog.
    const described = describeCantonPrivySigningIntent(
      intent as CantonPrivySigningIntent,
    );
    expect(described.lines).toEqual([
      ["Action", "Let this app sign for you"],
      ["Wallet", s.key.address],
      ["App signer", "kq-app"],
      ["Privy policy", "pol-1"],
    ]);
    expect(described.buttonText).toBe("Allow");
  });

  it("sends no policy when none is given, and works with the SDK's confirm queue", async () => {
    const s = await setup();
    const queue = createCantonPrivyConfirmQueue();
    const granted = grantCantonPrivyServerSigner({
      wallet: s.wallet,
      addSigners: s.addSigners,
      signerId: "kq-app",
      policyIds: [],
      confirm: queue.confirm,
    });
    await vi.waitFor(() => expect(queue.getSnapshot()).not.toBeNull());
    const open = queue.getSnapshot();
    expect(open?.lines).toContainEqual([
      "Privy policy",
      "The wallet's own policies",
    ]);
    queue.settle(open?.id ?? 0, true);
    await granted;
    expect(s.addSigners).toHaveBeenCalledWith({
      address: s.key.address,
      signers: [{ signerId: "kq-app" }],
    });
    queue.dispose();
  });

  it("refuses a decline, a failing or malformed confirm, and bad input, before Privy is called", async () => {
    const declined = await setup(false);
    await expect(
      grantCantonPrivyServerSigner({
        wallet: declined.wallet,
        addSigners: declined.addSigners,
        signerId: "kq-app",
        policyIds: [],
        confirm: declined.confirm,
      }),
    ).rejects.toMatchObject({
      code: "USER_REJECTED",
      safeContext: { declinedIn: "app-confirm" },
    });
    const odd = await setup("yes");
    await expect(
      grantCantonPrivyServerSigner({
        wallet: odd.wallet,
        addSigners: odd.addSigners,
        signerId: "kq-app",
        policyIds: [],
        confirm: odd.confirm,
      }),
    ).rejects.toMatchObject({
      code: "PRIVY_SIGNING_FAILED",
      outcome: "not-submitted",
    });
    const s = await setup();
    const base: GrantCantonPrivyServerSignerOptions = {
      wallet: s.wallet,
      addSigners: s.addSigners,
      signerId: "kq-app",
      policyIds: [],
      confirm: s.confirm,
    };
    for (const options of [
      { ...base, wallet: { ...s.wallet, chainType: "solana" } },
      { ...base, wallet: { ...s.wallet, address: "0xabc" } },
      { ...base, signerId: "" },
      { ...base, signerId: "kq app" },
      { ...base, policyIds: ["a", "b"] },
      { ...base, policyIds: [""] },
      { ...base, addSigners: undefined },
    ]) {
      await expect(
        grantCantonPrivyServerSigner(
          options as GrantCantonPrivyServerSignerOptions,
        ),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    const aborted = new AbortController();
    aborted.abort();
    await expect(
      grantCantonPrivyServerSigner({ ...base, signal: aborted.signal }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(s.confirm).not.toHaveBeenCalled();
    for (const env of [declined, odd, s]) {
      expect(env.addSigners).not.toHaveBeenCalled();
    }
  });

  it("maps Privy's failures by code, never quoting its message", async () => {
    const s = await setup();
    const grant = (addSigners: () => Promise<unknown>) =>
      grantCantonPrivyServerSigner({
        wallet: s.wallet,
        addSigners,
        signerId: "kq-app",
        policyIds: [],
        confirm: s.confirm,
      }).catch((error: unknown) => error);
    const cancelled = await grant(async () => {
      throw Object.assign(new Error("secret-detail"), { code: "mfa_canceled" });
    });
    expect(cancelled).toMatchObject({
      code: "USER_REJECTED",
      safeContext: { declinedIn: "privy-mfa" },
    });
    const failed = await grant(async () => {
      throw new Error("secret-detail");
    });
    expect(failed).toBeInstanceOf(CantonPrivyError);
    expect(failed).toMatchObject({
      code: "PRIVY_SIGNING_FAILED",
      outcome: "not-submitted",
    });
    expect((failed as Error).message).not.toContain("secret-detail");
    expect((failed as Error).cause).toBeUndefined();
  });
});

describe("revokeCantonPrivyServerSigner", () => {
  it("removes the wallet's signers without asking confirm, and maps failures", async () => {
    const s = await setup();
    await revokeCantonPrivyServerSigner({
      wallet: s.wallet,
      removeSigners: s.removeSigners,
    });
    expect(s.removeSigners).toHaveBeenCalledWith({ address: s.key.address });
    await expect(
      revokeCantonPrivyServerSigner({
        wallet: { ...s.wallet, chainType: "ethereum" },
        removeSigners: s.removeSigners,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      revokeCantonPrivyServerSigner({
        wallet: s.wallet,
        removeSigners: async () => {
          throw new Error("down");
        },
      }),
    ).rejects.toMatchObject({ code: "PRIVY_SIGNING_FAILED" });
    expect(s.removeSigners).toHaveBeenCalledTimes(1);
  });

  it("takes react-auth's useSigners() as it is", () => {
    // Type-level: Privy's hook result is assignable to both helpers' options.
    const hook = {} as ReturnType<typeof useSigners>;
    const grant: Pick<GrantCantonPrivyServerSignerOptions, "addSigners"> = {
      addSigners: hook.addSigners,
    };
    const revoke: Pick<RevokeCantonPrivyServerSignerOptions, "removeSigners"> =
      { removeSigners: hook.removeSigners };
    expect([grant, revoke]).toHaveLength(2);
  });
});
