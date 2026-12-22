/**
 * The app's own approval dialog (the wallet's `appConfirm`), as a framework-free queue: the page renders `getSnapshot()` and answers
 * with `settle(request.id, approved)`. Browser-safe; re-exported from `@fairmint/canton-privy-sdk/browser`.
 */
import { CantonPrivyError } from "../core/errors.js";
import {
  type CantonChoiceDescriber,
  type CantonKnownContracts,
  type CantonPrivySigningIntent,
  describeCantonPrivySigningIntent,
} from "../core/intent.js";
import type { CantonPrivyAppConfirm } from "./user-wallet.js";
import { notifyListeners } from "../internal/observable.js";

/**
 * One counter for every queue: a queue made per session or per component (recreated on logout, a wallet change or a
 * remount) never repeats an id an earlier queue's dialog was keyed or bound by.
 */
let lastRequestId = 0;

/** How many requests may wait behind the open one, as in one provider's own line (`CIP103_MAX_QUEUED_REQUESTS`). */
const MAX_WAITING_REQUESTS = 8;

/**
 * How long the dialog stays closed before the next request opens. Longer than a double click, so the second click on
 * one request's button never lands on the next request's, which the user has not read.
 */
const NEXT_REQUEST_DELAY_MS = 600;

/** The request the app's dialog shows. */
export interface CantonPrivyConfirmRequest {
  /**
   * Unique across every queue in the page (drawn from one module-wide counter), so a dialog keyed by it is remounted
   * for every new request, even one from a queue created after another (per session, per component, after a logout).
   */
  readonly id: number;
  /** The dialog's title: what the user is about to approve. */
  readonly title: string;
  /**
   * Every value in full: never shorten one (this dialog is the only consent). A label may repeat (a
   * `Warning` line); the order is fixed.
   */
  readonly lines: readonly (readonly [label: string, value: string])[];
  /**
   * What is being signed, as `confirm` received it (its binding token already removed), for an app that lays out or
   * translates its own dialog: read facts from it, never from `title` or `lines`, whose wording may change. Every line
   * must still be reachable in the dialog. Absent for a request made with `ask`.
   */
  readonly intent?: CantonPrivySigningIntent;
}

/** One request in the queue: what the dialog shows, and the answer to its caller. */
interface QueuedRequest {
  readonly request: CantonPrivyConfirmRequest;
  readonly finish: (approved: boolean) => void;
}

/**
 * One approval dialog at a time, observable with `subscribe` and `getSnapshot` (`useSyncExternalStore`).
 * Requests made while one is open wait their turn, first in, first out (at most 8), whichever provider or `ask` made
 * them. When the open one closes, `getSnapshot` is null for a moment (600 ms) before the next one opens, one made in that
 * moment included, so a double click cannot answer it unread. Any other request made while none is open opens at once.
 */
export interface CantonPrivyConfirmQueue {
  /** Calls `listener` when the open request changes; returns the unsubscribe function. */
  subscribe(listener: () => void): () => void;
  /** The open request, or null. The same object until the request changes. */
  getSnapshot(): CantonPrivyConfirmRequest | null;
  /**
   * Pass it as `appConfirm` (or the session's `confirm`): it describes the intent with
   * `describeCantonPrivySigningIntent(intent, { knownContracts })` and asks. It resolves false only when the user
   * declined, the `signal` aborted or the queue was disposed. A request the user cannot be shown rejects instead, and
   * nothing is signed: an intent too large to show in full with the describer's `CantonPrivyError`
   * (`INVALID_SIGNING_REQUEST`), one past the 8 that may wait with `PRIVY_SIGNING_FAILED` (retryable).
   */
  readonly confirm: CantonPrivyAppConfirm;
  /**
   * Asks with ready content (an app's own routes). It waits its turn behind the open request; with 8 already waiting it
   * resolves false at once. An aborted (or already aborted) `signal` closes the request, open or waiting, as false.
   * Never rejects.
   */
  ask(
    content: Omit<CantonPrivyConfirmRequest, "id" | "intent">,
    signal?: AbortSignal,
  ): Promise<boolean>;
  /**
   * The dialog's answer for the request it shows: pass the `id` of the snapshot the dialog rendered (bound when it
   * rendered, through its props or the render's closure), never `getSnapshot().id` read inside the click handler,
   * which would be whatever request is open when the click lands. It answers only
   * while that request is the open one; an `id` that is not the open request's (a request that already closed, by an
   * answer, an abort or `dispose`, or one that was never shown) does nothing, so a late click from a closed dialog can
   * never answer the next request. Calling it again, or with no request open, does nothing.
   */
  settle(id: number, approved: boolean): void;
  /** Declines the open request, every waiting one and every later one. Idempotent. */
  dispose(): void;
}

/** The options of {@link createCantonPrivyConfirmQueue}. */
export interface CantonPrivyConfirmQueueOptions {
  /** The contracts the app already read, so an approval that only names a contract can say what it is. */
  readonly knownContracts?: () => CantonKnownContracts | null | undefined;
  /**
   * The app's describers, as `describeCantonPrivySigningIntent` takes them: the dialog shows a command a describer
   * matches with the app's prompt instead of the SDK's description or raw JSON, on any template (token-standard, Amulet
   * and DA Utility Registry commands included).
   */
  readonly describers?: readonly CantonChoiceDescriber[];
}

/**
 * Creates the approval dialog's queue. `knownContracts` is read at each request, so an accept, reject, withdraw or
 * cancel names the contract it acts on (the contracts the app already read); a getter that throws is ignored.
 */
export function createCantonPrivyConfirmQueue(
  options: CantonPrivyConfirmQueueOptions = {},
): CantonPrivyConfirmQueue {
  return createConfirmQueue(options).queue;
}

/** A queue, and its `confirm` with one caller's own description options. Internal: the hooks share one queue. */
export interface ConfirmQueueParts {
  readonly queue: CantonPrivyConfirmQueue;
  /** `queue.confirm`, describing this request with `options` instead of the queue's own. */
  readonly confirmWith: (
    options: CantonPrivyConfirmQueueOptions,
    ...request: Parameters<CantonPrivyAppConfirm>
  ) => Promise<boolean>;
}

/** {@link createCantonPrivyConfirmQueue} with its {@link ConfirmQueueParts}. Internal. */
export function createConfirmQueue(
  queueOptions: CantonPrivyConfirmQueueOptions = {},
): ConfirmQueueParts {
  const listeners = new Set<() => void>();
  const waiting: QueuedRequest[] = [];
  let open: QueuedRequest | null = null;
  let nextTimer: ReturnType<typeof setTimeout> | null = null;
  let disposed = false;

  /** Closes the open request with its answer; the next one opens after {@link NEXT_REQUEST_DELAY_MS} at the earliest. */
  function closeOpen(approved: boolean): void {
    const closing = open;
    if (closing === null) return;
    open = null;
    closing.finish(approved);
    // Also with none waiting: the same provider's next request may come before the second click does.
    if (!disposed) {
      nextTimer = setTimeout(() => {
        nextTimer = null;
        openRequest(waiting.shift());
      }, NEXT_REQUEST_DELAY_MS);
    }
    notifyListeners(listeners);
  }

  function openRequest(next: QueuedRequest | undefined): void {
    if (next === undefined) return;
    open = next;
    notifyListeners(listeners);
  }

  /** Opens the request, or puts it in line. Null when the line is full: the request is never shown. */
  function enqueue(
    content: Omit<CantonPrivyConfirmRequest, "id">,
    signal: AbortSignal | undefined,
  ): Promise<boolean> | null {
    if (disposed || signal?.aborted) return Promise.resolve(false);
    const free = open === null && nextTimer === null;
    if (!free && waiting.length >= MAX_WAITING_REQUESTS) return null;
    return new Promise<boolean>((resolve) => {
      const onAbort = () => {
        if (open === queued) {
          closeOpen(false);
          return;
        }
        const index = waiting.indexOf(queued);
        if (index === -1) return;
        waiting.splice(index, 1);
        queued.finish(false);
      };
      const queued: QueuedRequest = {
        request: Object.freeze({
          id: ++lastRequestId,
          title: String(content.title),
          lines: Object.freeze(
            Array.from(content.lines, ([label, value]) =>
              Object.freeze([String(label), String(value)] as const),
            ),
          ),
          ...(content.intent !== undefined ? { intent: content.intent } : {}),
        }),
        finish: (approved) => {
          signal?.removeEventListener("abort", onAbort);
          resolve(approved);
        },
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      if (free) openRequest(queued);
      else waiting.push(queued);
    });
  }

  const confirmWith: ConfirmQueueParts["confirmWith"] = async (
    options,
    intent,
    { signal },
  ) => {
    let knownContracts: CantonKnownContracts | null | undefined;
    try {
      knownContracts = options.knownContracts?.();
    } catch {
      knownContracts = undefined;
    }
    // Too large to show in full (or not describable): it throws, so the request fails rather than being shown cut, and
    // rather than being reported as a decline by a user who never saw it.
    const { title, lines } = describeCantonPrivySigningIntent(intent, {
      ...(knownContracts ? { knownContracts } : {}),
      ...(options.describers ? { describers: options.describers } : {}),
    });
    const answer = enqueue({ title, lines, intent }, signal);
    if (answer === null) {
      throw new CantonPrivyError(
        "PRIVY_SIGNING_FAILED",
        "browser-sign",
        "Too many requests are already waiting for approval; nothing was signed.",
        { retryable: true },
      );
    }
    return answer;
  };

  const queue: CantonPrivyConfirmQueue = {
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getSnapshot: () => open?.request ?? null,
    confirm: (intent, confirmOptions) =>
      confirmWith(queueOptions, intent, confirmOptions),
    ask: ({ title, lines }, signal) =>
      enqueue({ title, lines }, signal) ?? Promise.resolve(false),
    settle(id, approved) {
      // Bound to the shown request: a stale handler (an earlier, closed request's) never answers the open one.
      if (open === null || open.request.id !== id) return;
      closeOpen(approved === true);
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      if (nextTimer !== null) clearTimeout(nextTimer);
      nextTimer = null;
      for (const queued of waiting.splice(0)) queued.finish(false);
      closeOpen(false);
    },
  };
  return { queue, confirmWith };
}
