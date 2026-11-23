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
    queue.settle(1, true);
    await expect(first).resolves.toBe(true);
    expect(queue.getSnapshot()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(2);
    const next = queue.ask({ title: "Again", lines: [] });
    expect(queue.getSnapshot()?.id).toBe(2);
    queue.settle(2, false);
    await expect(next).resolves.toBe(false);
  });

  it("ignores a repeated settle and one with nothing open", async () => {
    const queue = createCantonPrivyConfirmQueue();
    queue.settle(1, true);
    const first = queue.ask({ title: "Send", lines: [] });
    const firstId = queue.getSnapshot()!.id;
    queue.settle(firstId, false);
    queue.settle(firstId, true);
    await expect(first).resolves.toBe(false);
    const second = queue.ask({ title: "Send", lines: [] });
    // The dialog binds its buttons to the request it rendered, never to getSnapshot() read at click time.
    const rendered = queue.getSnapshot()!;
    queue.settle(rendered.id, true);
    await expect(second).resolves.toBe(true);
  });

  it("ignores a settle for an id that is not the open request's", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const listener = vi.fn();
    queue.subscribe(listener);
    const pending = queue.ask({ title: "Send", lines: [] });
    const open = queue.getSnapshot()!;
    queue.settle(open.id + 1, true);
    queue.settle(0, false);
    expect(queue.getSnapshot()).toBe(open);
    expect(listener).toHaveBeenCalledTimes(1);
    queue.settle(open.id, true);
    await expect(pending).resolves.toBe(true);
  });

  it.each([true, false])(
    "a stale handler of an aborted request (approved: %s) never answers the next one",
    async (approved) => {
      const queue = createCantonPrivyConfirmQueue();
      const controller = new AbortController();
      const a = queue.ask({ title: "A", lines: [] }, controller.signal);
      const aId = queue.getSnapshot()!.id;
      // The dialog's handler captured A's id; A aborts and B opens before the click lands.
      const staleHandler = () => queue.settle(aId, approved);
      controller.abort();
      await expect(a).resolves.toBe(false);
      let bAnswer: boolean | undefined;
      const b = queue.ask({ title: "B", lines: [] });
      void b.then((answer) => {
        bAnswer = answer;
      });
      const bOpen = queue.getSnapshot()!;
      expect(bOpen.id).not.toBe(aId);
      staleHandler();
      await Promise.resolve();
      await Promise.resolve();
      expect(queue.getSnapshot()).toBe(bOpen);
      expect(bAnswer).toBeUndefined();
      queue.settle(bOpen.id, !approved);
      await expect(b).resolves.toBe(!approved);
    },
  );

  it("a stale handler of an answered request never answers the next one", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const a = queue.ask({ title: "A", lines: [] });
    const aId = queue.getSnapshot()!.id;
    queue.settle(aId, false);
    await expect(a).resolves.toBe(false);
    const b = queue.ask({ title: "B", lines: [] });
    const bOpen = queue.getSnapshot()!;
    // A double click: the second settle for A lands while B is open.
    queue.settle(aId, true);
    expect(queue.getSnapshot()).toBe(bOpen);
    queue.settle(bOpen.id, false);
    await expect(b).resolves.toBe(false);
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
    queue.settle(1, true);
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
    const rendered = queue.getSnapshot()!;
    queue.settle(rendered.id, true);
    await expect(pending).resolves.toBe(true);
  });

  it("declines the open request and every later one once disposed", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const pending = queue.ask({ title: "Send", lines: [] });
    const id = queue.getSnapshot()!.id;
    queue.dispose();
    queue.dispose();
    // The dialog's handler, still holding the disposed request's id, answers nothing.
    queue.settle(id, true);
    await expect(pending).resolves.toBe(false);
    await expect(queue.ask({ title: "Send", lines: [] })).resolves.toBe(false);
    queue.settle(id + 1, true);
    expect(queue.getSnapshot()).toBeNull();
  });
});
