/**
 * The app's own approval dialog (the wallet's `appConfirm`), as a framework-free queue: the page renders `getSnapshot()` and answers
 * with `settle(request.id, approved)`. Browser-safe; re-exported from `@fairmint/canton-privy-sdk/browser`.
 */
import {
  type CantonChoiceDescriber,
  type CantonKnownContracts,
  describeCantonPrivySigningIntent,
} from "../core/intent.js";
import type { CantonPrivyAppConfirm } from "./user-wallet.js";
import { notifyListeners } from "../internal/observable.js";

/**
 * One counter for every queue: a queue made per session or per component (recreated on logout, a wallet change or a
 * remount) never repeats an id an earlier queue's dialog was keyed or bound by.
 */
let lastRequestId = 0;

/** The request the app's dialog shows. */
export interface CantonPrivyConfirmRequest {
  /**
   * Unique across every queue in the page (drawn from one module-wide counter), so a dialog keyed by it is remounted
   * for every new request, even one from a queue created after another (per session, per component, after a logout).
   */
  readonly id: number;
  readonly title: string;
  /**
   * Every value in full: never shorten one (this dialog is the only consent). A label may repeat (a
   * `Warning` line); the order is fixed.
   */
  readonly lines: readonly (readonly [label: string, value: string])[];
}

/** One approval dialog at a time, observable with `subscribe` and `getSnapshot` (`useSyncExternalStore`). */
export interface CantonPrivyConfirmQueue {
  subscribe(listener: () => void): () => void;
  /** The open request, or null. The same object until the request changes. */
  getSnapshot(): CantonPrivyConfirmRequest | null;
  /**
   * Pass it as `appConfirm` (or the session's `confirm`): it describes the intent with
   * `describeCantonPrivySigningIntent(intent, { knownContracts })` and asks. A description that throws (an intent too
   * large to show in full) declines.
   */
  readonly confirm: CantonPrivyAppConfirm;
  /**
   * Asks with ready content (an app's own routes). One at a time: a second request while one is open resolves false
   * at once. An aborted (or already aborted) `signal` closes the request as false. Never rejects.
   */
  ask(
    content: Omit<CantonPrivyConfirmRequest, "id">,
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
  /** Declines the open request and every later one. Idempotent. */
  dispose(): void;
}

/** The options of {@link createCantonPrivyConfirmQueue}. */
export interface CantonPrivyConfirmQueueOptions {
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
  const listeners = new Set<() => void>();
  let open: CantonPrivyConfirmRequest | null = null;
  let resolveOpen: ((approved: boolean) => void) | null = null;
  let disposed = false;

  /** Closes whatever request is open (abort and dispose); never exposed. */
  function closeOpen(approved: boolean): void {
    const resolve = resolveOpen;
    if (!resolve) return;
    resolveOpen = null;
    open = null;
    resolve(approved);
    notifyListeners(listeners);
  }

  function ask(
    content: Omit<CantonPrivyConfirmRequest, "id">,
    signal?: AbortSignal,
  ): Promise<boolean> {
    if (disposed || resolveOpen !== null || signal?.aborted) {
      return Promise.resolve(false);
    }
    return new Promise<boolean>((resolve) => {
      const onAbort = () => {
        if (resolveOpen === finish) closeOpen(false);
      };
      const finish = (approved: boolean) => {
        signal?.removeEventListener("abort", onAbort);
        resolve(approved);
      };
      open = Object.freeze({
        id: ++lastRequestId,
        title: String(content.title),
        lines: Object.freeze(
          Array.from(content.lines, ([label, value]) =>
            Object.freeze([String(label), String(value)] as const),
          ),
        ),
      });
      resolveOpen = finish;
      signal?.addEventListener("abort", onAbort, { once: true });
      notifyListeners(listeners);
    });
  }

  const confirm: CantonPrivyAppConfirm = (intent, { signal }) => {
    let content: Omit<CantonPrivyConfirmRequest, "id">;
    try {
      let knownContracts: CantonKnownContracts | null | undefined;
      try {
        knownContracts = options.knownContracts?.();
      } catch {
        knownContracts = undefined;
      }
      const described = describeCantonPrivySigningIntent(intent, {
        ...(knownContracts ? { knownContracts } : {}),
        ...(options.describers ? { describers: options.describers } : {}),
      });
      content = { title: described.title, lines: described.lines };
    } catch {
      // Too large to show in full (or not describable): the signature is declined rather than shown cut.
      return Promise.resolve(false);
    }
    return ask(content, signal);
  };

  return {
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getSnapshot: () => open,
    confirm,
    ask,
    settle(id, approved) {
      // Bound to the shown request: a stale handler (an earlier, closed request's) never answers the open one.
      if (open === null || open.id !== id) return;
      closeOpen(approved === true);
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      closeOpen(false);
    },
  };
}
