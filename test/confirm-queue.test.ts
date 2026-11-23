/**
 * The app's approval dialog queue (`createCantonPrivyConfirmQueue`), ported from the apiv2 Canton Wallet playground's
 * `useAppConfirm` hook.
 */
import { describe, expect, it, vi } from "vitest";

import {
  describeCantonPrivySigningIntent,
  type CantonPrivySigningIntent,
} from "../src/index.js";
import { createCantonPrivyConfirmQueue } from "../src/browser.js";

const PARTY = `alice::1220${"ab".repeat(32)}`;

function messageIntent(message: string): CantonPrivySigningIntent {
  return { kind: "message", partyId: PARTY, message };
}

describe("createCantonPrivyConfirmQueue", () => {
  it("opens one request at a time and declines a second one", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const listener = vi.fn();
    queue.subscribe(listener);
    expect(queue.getSnapshot()).toBeNull();
    const first = queue.ask({ title: "Send", lines: [["Amount", "10"]] });
    const open = queue.getSnapshot();
    expect(open).toEqual({ id: 1, title: "Send", lines: [["Amount", "10"]] });
    expect(Object.isFrozen(open)).toBe(true);
    await expect(queue.ask({ title: "Other", lines: [] })).resolves.toBe(false);
    expect(queue.getSnapshot()).toBe(open);
    queue.settle(true);
    await expect(first).resolves.toBe(true);
    expect(queue.getSnapshot()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(2);
    const next = queue.ask({ title: "Again", lines: [] });
    expect(queue.getSnapshot()?.id).toBe(2);
    queue.settle(false);
    await expect(next).resolves.toBe(false);
  });

  it("ignores a repeated settle and one with nothing open", async () => {
    const queue = createCantonPrivyConfirmQueue();
    queue.settle(true);
    const first = queue.ask({ title: "Send", lines: [] });
    queue.settle(false);
    queue.settle(true);
    await expect(first).resolves.toBe(false);
    const second = queue.ask({ title: "Send", lines: [] });
    expect(queue.getSnapshot()).not.toBeNull();
    queue.settle(true);
    await expect(second).resolves.toBe(true);
  });

  it("closes as declined when the signal aborts, or was already aborted", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const controller = new AbortController();
    const pending = queue.ask({ title: "Send", lines: [] }, controller.signal);
    controller.abort();
    await expect(pending).resolves.toBe(false);
    expect(queue.getSnapshot()).toBeNull();
    await expect(
      queue.ask({ title: "Send", lines: [] }, controller.signal),
    ).resolves.toBe(false);
    expect(queue.getSnapshot()).toBeNull();
  });

  it("describes an intent with the known contracts and asks", async () => {
    const knownContracts = vi.fn(() => ({ mintOffers: [] }));
    const queue = createCantonPrivyConfirmQueue({ knownContracts });
    const intent = messageIntent("Sign in to Fairmint");
    const pending = queue.confirm(intent, {
      signal: new AbortController().signal,
    });
    const described = describeCantonPrivySigningIntent(intent);
    expect(queue.getSnapshot()).toEqual({
      id: 1,
      title: described.title,
      lines: described.lines,
    });
    expect(knownContracts).toHaveBeenCalledTimes(1);
    queue.settle(true);
    await expect(pending).resolves.toBe(true);
  });

  it("declines an intent too large to show in full, and survives a throwing getter", async () => {
    const queue = createCantonPrivyConfirmQueue({
      knownContracts: () => {
        throw new Error("not loaded");
      },
    });
    const signal = new AbortController().signal;
    await expect(
      queue.confirm(messageIntent("x".repeat(9_000)), { signal }),
    ).resolves.toBe(false);
    expect(queue.getSnapshot()).toBeNull();
    const pending = queue.confirm(messageIntent("ok"), { signal });
    expect(queue.getSnapshot()).not.toBeNull();
    queue.settle(true);
    await expect(pending).resolves.toBe(true);
  });

  it("declines the open request and every later one once disposed", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const pending = queue.ask({ title: "Send", lines: [] });
    queue.dispose();
    queue.dispose();
    await expect(pending).resolves.toBe(false);
    await expect(queue.ask({ title: "Send", lines: [] })).resolves.toBe(false);
    expect(queue.getSnapshot()).toBeNull();
  });
});
