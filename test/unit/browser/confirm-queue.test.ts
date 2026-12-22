/**
 * The app's approval dialog queue (`createCantonPrivyConfirmQueue`).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  describeCantonPrivySigningIntent,
  type CantonChoiceDescriber,
  type CantonPrivySigningIntent,
} from "../../../src/index.js";
import { createCantonPrivyConfirmQueue } from "../../../src/browser.js";

const PARTY = `alice::1220${"ab".repeat(32)}`;

function messageIntent(message: string): CantonPrivySigningIntent {
  return { kind: "message", partyId: PARTY, message };
}

/** The pause between one request closing and the next one opening. */
const NEXT_REQUEST_DELAY_MS = 600;
const pause = () => vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS);

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("createCantonPrivyConfirmQueue", () => {
  it("opens one request at a time", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const listener = vi.fn();
    queue.subscribe(listener);
    expect(queue.getSnapshot()).toBeNull();
    const first = queue.ask({ title: "Send", lines: [["Amount", "10"]] });
    const open = queue.getSnapshot();
    expect(open).toEqual({
      id: expect.any(Number),
      title: "Send",
      lines: [["Amount", "10"]],
    });
    const firstId = open!.id;
    expect(Object.isFrozen(open)).toBe(true);
    expect(queue.getSnapshot()).toBe(open);
    queue.settle(firstId, true);
    await expect(first).resolves.toBe(true);
    expect(queue.getSnapshot()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(2);
    await pause();
    const next = queue.ask({ title: "Again", lines: [] });
    const nextId = queue.getSnapshot()!.id;
    expect(nextId).toBeGreaterThan(firstId);
    queue.settle(nextId, false);
    await expect(next).resolves.toBe(false);
  });

  it("shows waiting requests in order, each only a moment after the one before it closed", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const listener = vi.fn();
    queue.subscribe(listener);
    const signal = new AbortController().signal;
    const answers: [string, boolean][] = [];
    const note = (name: string) => (answer: boolean) => {
      answers.push([name, answer]);
    };
    void queue.ask({ title: "A", lines: [] }).then(note("A"));
    // Two providers on one queue: the second request waits, it is not a decline.
    void queue.confirm(messageIntent("B"), { signal }).then(note("B"));
    void queue.ask({ title: "C", lines: [] }).then(note("C"));
    const a = queue.getSnapshot()!;
    expect(a.title).toBe("A");
    expect(listener).toHaveBeenCalledTimes(1);

    queue.settle(a.id, true);
    // A double click: nothing is open for the second click, whatever id it reads.
    expect(queue.getSnapshot()).toBeNull();
    queue.settle(a.id, true);
    await vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS - 1);
    expect(queue.getSnapshot()).toBeNull();
    expect(answers).toEqual([["A", true]]);
    // A request made during the pause goes behind the ones already waiting.
    void queue.ask({ title: "D", lines: [] }).then(note("D"));
    expect(queue.getSnapshot()).toBeNull();

    await vi.advanceTimersByTimeAsync(1);
    const b = queue.getSnapshot()!;
    expect(b.intent).toEqual(messageIntent("B"));
    queue.settle(b.id, false);
    await vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS);
    const c = queue.getSnapshot()!;
    expect(c.title).toBe("C");
    queue.settle(c.id, true);
    await vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS);
    queue.settle(queue.getSnapshot()!.id, true);
    await vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS);
    expect(answers).toEqual([
      ["A", true],
      ["B", false],
      ["C", true],
      ["D", true],
    ]);
    expect(new Set([a.id, b.id, c.id]).size).toBe(3);
    // Nothing waits, and the pause is over: the next one opens at once.
    void queue.ask({ title: "E", lines: [] });
    expect(queue.getSnapshot()?.title).toBe("E");
  });

  it("never opens a request made just after one closed under a double click, with none waiting", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const first = queue.ask({ title: "A", lines: [] });
    queue.settle(queue.getSnapshot()!.id, true);
    await expect(first).resolves.toBe(true);
    // The first signature was fast: the same provider's next request comes before the second click.
    await vi.advanceTimersByTimeAsync(100);
    const answer = vi.fn();
    void queue.ask({ title: "B", lines: [] }).then(answer);
    expect(queue.getSnapshot()).toBeNull();
    await vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS - 101);
    expect(queue.getSnapshot()).toBeNull();
    await vi.advanceTimersByTimeAsync(1);
    expect(queue.getSnapshot()?.title).toBe("B");
    expect(answer).not.toHaveBeenCalled();
  });

  it("removes a waiting request when its own signal aborts, and never shows it", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const first = queue.ask({ title: "A", lines: [] });
    const controller = new AbortController();
    const second = queue.confirm(messageIntent("B"), {
      signal: controller.signal,
    });
    const third = queue.ask({ title: "C", lines: [] });
    const open = queue.getSnapshot()!;
    controller.abort();
    await expect(second).resolves.toBe(false);
    expect(queue.getSnapshot()).toBe(open);
    queue.settle(open.id, true);
    await expect(first).resolves.toBe(true);
    await vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS);
    expect(queue.getSnapshot()?.title).toBe("C");
    queue.settle(queue.getSnapshot()!.id, true);
    await expect(third).resolves.toBe(true);
  });

  it("bounds the line at 8 waiting: ask answers false, confirm fails rather than declining", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const { signal } = new AbortController();
    const asked = Array.from({ length: 9 }, (_, index) =>
      queue.ask({ title: String(index), lines: [] }),
    );
    await expect(queue.ask({ title: "9", lines: [] })).resolves.toBe(false);
    await expect(
      queue.confirm(messageIntent("x"), { signal }),
    ).rejects.toMatchObject({
      code: "PRIVY_SIGNING_FAILED",
      outcome: "not-submitted",
      retryable: true,
    });
    queue.dispose();
    // Disposed: the open request and all 8 waiting are declined, and none opens later.
    await expect(Promise.all(asked)).resolves.toEqual(Array(9).fill(false));
    expect(queue.getSnapshot()).toBeNull();
  });

  it("opens nothing after dispose, even in the pause before a waiting request", async () => {
    const queue = createCantonPrivyConfirmQueue();
    void queue.ask({ title: "A", lines: [] });
    const waiting = queue.ask({ title: "B", lines: [] });
    queue.settle(queue.getSnapshot()!.id, true);
    queue.dispose();
    await expect(waiting).resolves.toBe(false);
    await vi.advanceTimersByTimeAsync(NEXT_REQUEST_DELAY_MS);
    expect(queue.getSnapshot()).toBeNull();
  });

  it("ignores a repeated settle and one with nothing open", async () => {
    const queue = createCantonPrivyConfirmQueue();
    queue.settle(0, true);
    const first = queue.ask({ title: "Send", lines: [] });
    const firstId = queue.getSnapshot()!.id;
    queue.settle(firstId, false);
    queue.settle(firstId, true);
    await expect(first).resolves.toBe(false);
    await pause();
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
      await pause();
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
    await pause();
    const bOpen = queue.getSnapshot()!;
    // A late click: the second settle for A lands while B is open.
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
    const rendered = queue.getSnapshot()!;
    expect(rendered).toEqual({
      id: expect.any(Number),
      title: described.title,
      lines: described.lines,
      intent,
    });
    // The very object confirm received, and none for the app's own ask.
    expect(rendered.intent).toBe(intent);
    expect(knownContracts).toHaveBeenCalledTimes(1);
    queue.settle(rendered.id, true);
    await expect(pending).resolves.toBe(true);
    void queue.ask({ title: "Own", lines: [], intent } as never);
    await pause();
    expect(queue.getSnapshot()).not.toHaveProperty("intent");
  });

  it("rejects an intent too large to show in full, never as a decline, and survives a throwing getter", async () => {
    const queue = createCantonPrivyConfirmQueue({
      knownContracts: () => {
        throw new Error("not loaded");
      },
    });
    const signal = new AbortController().signal;
    await expect(
      queue.confirm(messageIntent("x".repeat(9_000)), { signal }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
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

  it("never repeats an id across queues, so a dialog keyed by it from an old queue never answers a new one", async () => {
    // An app that creates the queue per session or per component: the old queue's dialog stays mounted, keyed and
    // bound by its request's id, while the new queue opens its first request.
    const oldQueue = createCantonPrivyConfirmQueue();
    const oldPending = oldQueue.ask({ title: "Old", lines: [] });
    const oldRendered = oldQueue.getSnapshot()!;
    const seen = new Set<number>([oldRendered.id]);
    oldQueue.dispose();
    await expect(oldPending).resolves.toBe(false);

    const newQueue = createCantonPrivyConfirmQueue();
    const newPending = newQueue.ask({ title: "New", lines: [] });
    const newRendered = newQueue.getSnapshot()!;
    expect(newRendered.id).not.toBe(oldRendered.id);
    // The old dialog's Approve, bound to its own request's id, answers nothing in the new queue.
    newQueue.settle(oldRendered.id, true);
    expect(newQueue.getSnapshot()).toBe(newRendered);
    newQueue.settle(newRendered.id, false);
    await expect(newPending).resolves.toBe(false);

    // Interleaved queues alive at once never share an id either.
    const queues = Array.from({ length: 5 }, () =>
      createCantonPrivyConfirmQueue(),
    );
    for (let round = 0; round < 3; round += 1) {
      for (const queue of queues) {
        const pending = queue.ask({ title: "Send", lines: [] });
        const id = queue.getSnapshot()!.id;
        expect(seen.has(id)).toBe(false);
        seen.add(id);
        queue.settle(id, true);
        await expect(pending).resolves.toBe(true);
      }
      await pause();
    }
  });

  it("shows an app's own choice with its describer, and as raw JSON without one", async () => {
    const note = "#example-note:Example.Note:Note";
    const intent: CantonPrivySigningIntent = {
      kind: "transaction",
      partyId: PARTY,
      commandId: "cmd-1",
      commands: [
        {
          ExerciseCommand: {
            templateId: note,
            contractId: `00${"ab".repeat(32)}`,
            choice: "Note_Give",
            choiceArgument: { newOwner: "bob" },
          },
        },
      ],
      disclosedContracts: [],
      prepared: {
        expiresAt: "2026-11-24T12:05:00.000Z",
      } as Extract<
        CantonPrivySigningIntent,
        { kind: "transaction" }
      >["prepared"],
    };
    const describer: CantonChoiceDescriber = {
      templateId: note,
      choice: "Note_Give",
      describe: () => ({
        title: "Give note",
        description: "Give your note to bob.",
        buttonText: "Give",
      }),
    };
    const controller = new AbortController();
    for (const describers of [[describer], undefined]) {
      const queue = createCantonPrivyConfirmQueue(
        describers ? { describers } : {},
      );
      const pending = queue.confirm(intent, { signal: controller.signal });
      const open = queue.getSnapshot();
      const expected = describeCantonPrivySigningIntent(
        intent,
        describers ? { describers } : {},
      );
      expect(open?.title).toBe(expected.title);
      expect(open?.title).toBe(describers ? "Give note" : expected.title);
      if (open) queue.settle(open.id, false);
      await expect(pending).resolves.toBe(false);
    }
    expect(
      describeCantonPrivySigningIntent(intent, { describers: [describer] })
        .title,
    ).not.toBe(describeCantonPrivySigningIntent(intent).title);
  });
});
