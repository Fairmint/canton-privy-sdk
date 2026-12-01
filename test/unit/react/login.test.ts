import { describe, expect, it, vi } from "vitest";
import { createModalLoginBridge } from "../../../src/react/login.js";

describe("modal login bridge", () => {
  it("rejects at once when Privy reports the modal closed", async () => {
    const bridge = createModalLoginBridge();
    const open = vi.fn();
    const pending = bridge.login(open);
    expect(open).toHaveBeenCalledOnce();
    bridge.fail("exited_auth_flow");
    await expect(pending).rejects.toBe("exited_auth_flow");
  });

  it("resolves when Privy completes the login", async () => {
    const bridge = createModalLoginBridge();
    const pending = bridge.login(() => {});
    bridge.complete();
    await expect(pending).resolves.toBeUndefined();
  });

  it("ignores callbacks with no login waiting, and a second login ends the first", async () => {
    const bridge = createModalLoginBridge();
    bridge.complete();
    bridge.fail(new Error("stray"));
    const first = bridge.login(() => {});
    const second = bridge.login(() => {});
    await expect(first).rejects.toThrow("superseded");
    bridge.complete();
    await expect(second).resolves.toBeUndefined();
  });

  it("rejects when opening the modal throws", async () => {
    const bridge = createModalLoginBridge();
    await expect(
      bridge.login(() => {
        throw new Error("no provider");
      }),
    ).rejects.toThrow("no provider");
  });
});
