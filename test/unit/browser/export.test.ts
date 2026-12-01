/**
 * `exportCantonPrivyKey`: the user's key export goes through the app's `confirm` with an `export` intent before Privy's
 * `useExportWallet().exportWallet` opens its modal. The key itself never reaches the SDK. Structural over react-auth's
 * extended-chains hook (its published `UseExportWalletInterface` is assignable).
 */
import type { useExportWallet } from "@privy-io/react-auth/extended-chains";
import { describe, expect, it, vi } from "vitest";

import {
  type CantonPrivyAppConfirm,
  createCantonPrivyConfirmQueue,
  exportCantonPrivyKey,
  type ExportCantonPrivyKeyOptions,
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
  const exportWallet = vi.fn(async (_input: { address: string }) => undefined);
  return { key, wallet, confirm, exportWallet };
}

describe("exportCantonPrivyKey", () => {
  it("asks confirm with an export intent, then opens Privy's export modal for exactly that wallet", async () => {
    const s = await setup();
    await exportCantonPrivyKey({
      wallet: s.wallet,
      exportWallet: s.exportWallet,
      confirm: s.confirm,
    });
    const [intent] = s.confirm.mock.calls[0] ?? [];
    expect(intent).toEqual({ kind: "export", address: s.key.address });
    expect(s.exportWallet).toHaveBeenCalledWith({ address: s.key.address });
    expect(s.confirm.mock.invocationCallOrder[0]).toBeLessThan(
      s.exportWallet.mock.invocationCallOrder[0] ?? 0,
    );
    const described = describeCantonPrivySigningIntent(
      intent as CantonPrivySigningIntent,
    );
    expect(described.lines).toEqual([
      ["Action", "Export your private key"],
      ["Wallet", s.key.address],
      ["After export", "The app's server no longer signs with this wallet"],
    ]);
    expect(described.buttonText).toBe("Show private key");
  });

  it("works with the SDK's confirm queue", async () => {
    const s = await setup();
    const queue = createCantonPrivyConfirmQueue();
    const exported = exportCantonPrivyKey({
      wallet: s.wallet,
      exportWallet: s.exportWallet,
      confirm: queue.confirm,
    });
    await vi.waitFor(() => expect(queue.getSnapshot()).not.toBeNull());
    const open = queue.getSnapshot();
    expect(open?.title).toBe("Export your private key");
    queue.settle(open?.id ?? 0, true);
    await exported;
    expect(s.exportWallet).toHaveBeenCalledTimes(1);
    queue.dispose();
  });

  it("refuses a decline, a failing or malformed confirm, an abort and bad input, before Privy is called", async () => {
    const declined = await setup(false);
    await expect(
      exportCantonPrivyKey({
        wallet: declined.wallet,
        exportWallet: declined.exportWallet,
        confirm: declined.confirm,
      }),
    ).rejects.toMatchObject({
      code: "USER_REJECTED",
      safeContext: { declinedIn: "app-confirm" },
    });
    const odd = await setup("yes");
    await expect(
      exportCantonPrivyKey({
        wallet: odd.wallet,
        exportWallet: odd.exportWallet,
        confirm: odd.confirm,
      }),
    ).rejects.toMatchObject({
      code: "PRIVY_SIGNING_FAILED",
      outcome: "not-submitted",
    });
    const s = await setup();
    const base: ExportCantonPrivyKeyOptions = {
      wallet: s.wallet,
      exportWallet: s.exportWallet,
      confirm: s.confirm,
    };
    for (const options of [
      { ...base, wallet: { ...s.wallet, chainType: "ethereum" } },
      { ...base, wallet: { ...s.wallet, walletClientType: "metamask" } },
      { ...base, wallet: { ...s.wallet, address: "0xabc" } },
      { ...base, exportWallet: undefined },
      { ...base, confirm: undefined },
    ]) {
      await expect(
        exportCantonPrivyKey(options as ExportCantonPrivyKeyOptions),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    const aborted = new AbortController();
    aborted.abort();
    await expect(
      exportCantonPrivyKey({ ...base, signal: aborted.signal }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(s.confirm).not.toHaveBeenCalled();
    for (const env of [declined, odd, s]) {
      expect(env.exportWallet).not.toHaveBeenCalled();
    }
  });

  it("maps Privy's failures by code, never quoting its message", async () => {
    const s = await setup();
    const run = (exportWallet: () => Promise<unknown>) =>
      exportCantonPrivyKey({
        wallet: s.wallet,
        exportWallet,
        confirm: s.confirm,
      }).catch((error: unknown) => error);
    const cancelled = await run(async () => {
      throw Object.assign(new Error("secret-detail"), { code: "mfa_canceled" });
    });
    expect(cancelled).toMatchObject({
      code: "USER_REJECTED",
      safeContext: { declinedIn: "privy-mfa" },
    });
    const failed = await run(async () => {
      throw new Error("key 0xdeadbeef secret-detail");
    });
    expect(failed).toBeInstanceOf(CantonPrivyError);
    expect(failed).toMatchObject({
      code: "PRIVY_SIGNING_FAILED",
      outcome: "not-submitted",
    });
    expect((failed as Error).message).not.toContain("secret-detail");
    expect((failed as Error).cause).toBeUndefined();
    expect(JSON.stringify(failed)).not.toContain("deadbeef");
  });

  it("types: react-auth's extended-chains exportWallet is assignable", () => {
    const exportWallet: ReturnType<
      typeof useExportWallet
    >["exportWallet"] = async () => undefined;
    const options: ExportCantonPrivyKeyOptions = {
      wallet: { address: `1220${"0".repeat(64)}` },
      exportWallet,
      confirm: async () => false,
    };
    expect(typeof options.exportWallet).toBe("function");
  });
});
