/**
 * The session's one-call setup (`connect`) and silent recovery (`restore`), built on its steps: they wait on the
 * session's own snapshots, so the page's `update()` calls drive them as they drive the UI.
 */

import { CantonPrivyError, isCantonPrivyError } from "../../core/errors.js";
import type { Cip103Provider } from "../../provider/core.js";
import type { PrivyCantonBrowserWallet } from "../user-wallet.js";
import type { SessionContext } from "./context.js";
import { authenticated } from "./derived.js";
import { sync } from "./contexts.js";
import type {
  CantonPrivySession,
  CantonPrivySessionConnectOptions,
  CantonPrivySessionErrorPhase,
  CantonPrivySessionResult,
  CantonPrivySessionSnapshot,
} from "./types.js";

/** The steps that only read: a failure there submitted nothing. */
const READ_ONLY_PHASES: ReadonlySet<CantonPrivySessionErrorPhase> = new Set([
  "load",
  "list-parties",
  "choose-party",
  "build-provider",
]);

function aborted(message: string): CantonPrivyError {
  return new CantonPrivyError("SIGNING_ABORTED", "state", message);
}

/**
 * A session failure as a `CantonPrivyError`: the step's own `CantonPrivyError` as is, anything else (a backend
 * refusal, a transport failure) wrapped, with the phase in `safeContext` and the original as `cause`.
 */
export function sessionFailure(
  failure: CantonPrivySessionSnapshot["error"],
): CantonPrivyError {
  if (failure === null) {
    return new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "The Canton wallet setup failed.",
      { retryable: true },
    );
  }
  if (isCantonPrivyError(failure.error)) return failure.error;
  return new CantonPrivyError(
    "BACKEND_REFUSED",
    "backend",
    `The Canton wallet setup failed (${failure.phase}).`,
    {
      cause: failure.error,
      retryable: true,
      safeContext: { phase: failure.phase },
      ...(READ_ONLY_PHASES.has(failure.phase)
        ? { outcome: "not-submitted" as const }
        : {}),
    },
  );
}

/**
 * Resolves with `read()`'s first answer other than `undefined`, read now and after every snapshot the session
 * publishes (and every settled restore). Rejects when `read` throws, the session is disposed or `signal` aborts.
 */
function waitFor<TWallet extends PrivyCantonBrowserWallet, T>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  read: () => T | undefined,
  signal?: AbortSignal,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let done = false;
    const finish = () => {
      done = true;
      unsubscribe();
      session.restoreSettled.delete(check);
      signal?.removeEventListener("abort", onAbort);
    };
    const check = () => {
      if (done) return;
      try {
        if (session.disposed) throw aborted("The session was disposed.");
        if (signal?.aborted) throw aborted("connect was aborted.");
        const value = read();
        if (value === undefined) return;
        finish();
        resolve(value);
      } catch (caught) {
        finish();
        reject(caught);
      }
    };
    const onAbort = () => check();
    const unsubscribe = controller.subscribe(check);
    session.restoreSettled.add(check);
    signal?.addEventListener("abort", onAbort, { once: true });
    check();
  });
}

/** Throws the session's refusal or failure as a `CantonPrivyError`; returns on `done`. */
function expectDone<TWallet extends PrivyCantonBrowserWallet>(
  controller: CantonPrivySession<TWallet>,
  result: CantonPrivySessionResult,
): void {
  if (result.status === "done") return;
  if (result.status === "failed") {
    throw sessionFailure(controller.getSnapshot().error);
  }
  const reason = result.status === "refused" ? result.reason : "superseded";
  throw new CantonPrivyError(
    "STATE_CONFLICT",
    "state",
    `The Canton wallet setup was refused (${reason}).`,
    {
      retryable: reason === "busy" || reason === "superseded",
      safeContext: { reason },
    },
  );
}

/** Waits until no step, restore or other latch holder runs. */
function idle<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  signal?: AbortSignal,
): Promise<true> {
  return waitFor(
    session,
    controller,
    () =>
      !controller.getSnapshot().busy && !session.restoreInFlight
        ? true
        : undefined,
    signal,
  );
}

/** See {@link CantonPrivySession.connect}. */
export async function connectSession<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  options: CantonPrivySessionConnectOptions = {},
): Promise<Cip103Provider> {
  const signal = options.signal;
  const snapshot = () => controller.getSnapshot();

  // 1. Privy is ready, and the user is logged in.
  await waitFor(
    session,
    controller,
    () => (session.hook?.ready === true ? true : undefined),
    signal,
  );
  if (!authenticated(session)) {
    const login = session.hook?.login;
    if (typeof login !== "function") {
      throw new CantonPrivyError(
        "PRIVY_IDENTITY_REQUIRED",
        "identity",
        "The user is not logged in to Privy: pass login (usePrivy().login) in the hook state, or log in first.",
      );
    }
    try {
      await login.call(session.hook);
    } catch (caught) {
      throw new CantonPrivyError(
        "PRIVY_IDENTITY_REQUIRED",
        "identity",
        "Privy's login failed.",
        { cause: caught },
      );
    }
    await waitFor(
      session,
      controller,
      () => (authenticated(session) ? true : undefined),
      signal,
    );
  }

  // 2. The user's canton wallet: selected, or created when the user has none.
  await waitFor(
    session,
    controller,
    () => (snapshot().walletStep !== "loading" ? true : undefined),
    signal,
  );
  if (snapshot().wallet === null) {
    if (snapshot().walletStep === "create") {
      await idle(session, controller, signal);
      const created = await controller.createWallet();
      if (!(
        created.status === "refused" && created.reason === "wallet-exists"
      )) {
        expectDone(controller, created);
      }
    }
    await waitFor(
      session,
      controller,
      () => {
        const current = snapshot();
        if (current.wallet !== null) return true;
        if (current.walletStep === "select") {
          throw new CantonPrivyError(
            "NO_CANTON_WALLET",
            "wallet",
            "None of the user's listed wallets is a Privy canton embedded wallet that can sign here.",
          );
        }
        return undefined;
      },
      signal,
    );
  }

  // 3. The key's party: the hinted one (chosen when hosted here, else created), or recovered, chosen or created.
  const hint = options.partyHint?.trim();
  if (hint !== undefined) {
    await idle(session, controller, signal);
    if (snapshot().parties === null) {
      expectDone(controller, await controller.load());
    }
    const current = snapshot();
    const hosted = current.parties?.find(
      (row) => row.partyHint === hint && row.hostedHere && !row.missing,
    );
    if (current.partyId === null || hosted?.partyId !== current.partyId) {
      expectDone(
        controller,
        hosted ? await controller.choose(hint) : await controller.create(hint),
      );
    }
  } else if (snapshot().partyId === null) {
    await idle(session, controller, signal);
    if (snapshot().partyId === null) {
      expectDone(controller, await controller.load({ recoverPreferred: true }));
    }
    if (snapshot().partyId === null) {
      const hosted = snapshot().parties?.find(
        (row) => row.hostedHere && !row.missing,
      );
      expectDone(
        controller,
        hosted
          ? await controller.choose(hosted.partyHint)
          : await controller.create(snapshot().suggestedHint),
      );
    }
  }

  // 4. The provider.
  return waitFor(
    session,
    controller,
    () => {
      const current = snapshot();
      if (current.provider !== null) return current.provider;
      if (current.buildFailed) throw sessionFailure(current.error);
      if (current.partyId === null) {
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "The party changed while the provider was building.",
          { retryable: true },
        );
      }
      return undefined;
    },
    signal,
  );
}

/** See {@link CantonPrivySession.restore}. */
export function restoreSession<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
): Promise<Cip103Provider | null> {
  if (session.disposed) return Promise.resolve(null);
  session.restoreWanted = true;
  // Asked again: runs again when nothing is loaded (after a logout, a failure or a superseded restore).
  if (!session.restoreInFlight) session.restoreStarted = false;
  sync(session);
  return waitFor(session, controller, () => {
    const current = controller.getSnapshot();
    if (current.provider !== null) return current.provider;
    if (session.hook === null || !session.hook.ready) return undefined;
    if (!authenticated(session)) return null;
    if (current.walletStep === "loading") return undefined;
    if (current.wallet === null) return null;
    if (session.restoreInFlight || current.operation !== null) return undefined;
    if (current.partyId === null)
      return session.restoreStarted ? null : undefined;
    return current.buildFailed ? null : undefined;
  }).catch(() => null);
}
