/**
 * The session's one-call setup (`connect`) and silent recovery (`restore`), built on its steps: they wait on the
 * session's own snapshots, so the page's `update()` calls drive them as they drive the UI.
 */

import { CantonPrivyError, isCantonPrivyError } from "../../core/errors.js";
import type { Cip103Provider } from "../../provider/core.js";
import type { PrivyCantonBrowserWallet } from "../user-wallet.js";
import type { SessionContext } from "./context.js";
import {
  authenticated,
  createHeld,
  embeddedListed,
  excludedWallet,
} from "./derived.js";
import { sync } from "./contexts.js";
import {
  CONNECT_LOGIN_SETTLE_MS,
  CONNECT_LOGIN_WAIT_MS,
  CONNECT_WALLET_WAIT_MS,
} from "./helpers.js";
import { walletCreateBlocker } from "./wallet-create.js";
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

/** A bound on a wait: past `ms`, after one last read, the wait rejects with `error()`. */
interface WaitTimeout {
  readonly ms: number;
  readonly error: () => CantonPrivyError;
}

/**
 * Resolves with `read()`'s first answer other than `undefined`, read now and after every snapshot the session
 * publishes (and every settled restore, and `wake` settling). Rejects when `read` throws, the session is disposed,
 * `signal` aborts or `timeout` passes.
 */
function waitFor<TWallet extends PrivyCantonBrowserWallet, T>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  read: () => T | undefined,
  signal?: AbortSignal,
  timeout?: WaitTimeout,
  wake?: PromiseLike<unknown>,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = () => {
      done = true;
      unsubscribe();
      session.restoreSettled.delete(check);
      signal?.removeEventListener("abort", onAbort);
      if (timer !== undefined) clearTimeout(timer);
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
    wake?.then(check, check);
    check();
    if (!done && timeout !== undefined) {
      timer = setTimeout(() => {
        check();
        if (done) return;
        finish();
        reject(timeout.error());
      }, timeout.ms);
    }
  });
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" || typeof value === "function") &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function loginFailed(caught: unknown): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_IDENTITY_REQUIRED",
    "identity",
    "Privy's login failed.",
    { cause: caught },
  );
}

/** The login wait passed its bound: `settled` when the login's own promise settled first. */
function loginTimedOut(settled: boolean): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_IDENTITY_REQUIRED",
    "identity",
    settled
      ? "Privy's login ended without a session: the user is still logged out."
      : "The user did not log in to Privy in time (the login was closed or never finished).",
    {
      safeContext: {
        waitedMs: settled ? CONNECT_LOGIN_SETTLE_MS : CONNECT_LOGIN_WAIT_MS,
      },
    },
  );
}

function noCantonWallet(): CantonPrivyError {
  return new CantonPrivyError(
    "NO_CANTON_WALLET",
    "wallet",
    "None of the user's listed wallets is a Privy canton embedded wallet that can sign here.",
  );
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
    // Privy's `usePrivy().login` opens its modal and returns at once; an app's own flow may return a promise that
    // settles when it ends. Either way the login is reported by `update()`, within a bound: a closed modal, or a flow
    // that ended without a session (or never ends), reports nothing. A returned promise is raced against that report,
    // the bound, `signal` and `dispose()`: it is never awaited on its own.
    let returned: unknown;
    try {
      returned = login.call(session.hook);
    } catch (caught) {
      throw loginFailed(caught);
    }
    let loginState: "pending" | "settled" | "none" = "none";
    let loginError: { readonly caught: unknown } | undefined;
    let wake: PromiseLike<unknown> | undefined;
    if (isThenable(returned)) {
      loginState = "pending";
      wake = Promise.resolve(returned).then(
        () => {
          loginState = "settled";
        },
        (caught: unknown) => {
          loginError = { caught };
        },
      );
    }
    const outcome = await waitFor(
      session,
      controller,
      () => {
        if (authenticated(session)) return "authenticated" as const;
        if (loginError !== undefined) throw loginFailed(loginError.caught);
        if (loginState === "settled") return "settled" as const;
        return undefined;
      },
      signal,
      { ms: CONNECT_LOGIN_WAIT_MS, error: () => loginTimedOut(false) },
      wake,
    );
    if (outcome === "settled") {
      await waitFor(
        session,
        controller,
        () => (authenticated(session) ? true : undefined),
        signal,
        { ms: CONNECT_LOGIN_SETTLE_MS, error: () => loginTimedOut(true) },
      );
    }
  }

  // 2. The user's canton wallet: selected, or created when the user has none. After a logout or a user switch,
  // Privy's list may still show only the previous user's wallet (excluded, so nothing is selected): the new user's
  // wallet is created when nothing holds the create, else the list is waited for, within a bound.
  await waitFor(
    session,
    controller,
    () => (snapshot().walletStep !== "loading" ? true : undefined),
    signal,
  );
  let createRan = false;
  const canCreate = (): boolean => {
    const current = snapshot();
    if (createRan || current.wallet !== null) return false;
    if (current.walletStep === "create") return true;
    return (
      current.walletStep === "select" &&
      typeof session.hook?.createWallet === "function" &&
      walletCreateBlocker(session) === null
    );
  };
  // Privy's list may still bring a wallet: it lists another login's wallet (it lags a logout or switch), or a wallet
  // this login has (created, being created, or linked) is not listed yet.
  const listMayCatchUp = (): boolean =>
    (session.hook?.wallets.some((wallet) =>
      excludedWallet(session, wallet.address),
    ) ??
      false) ||
    (createHeld(session) && !embeddedListed(session));
  while (snapshot().wallet === null) {
    if (canCreate()) {
      createRan = true;
      await idle(session, controller, signal);
      const created = await controller.createWallet();
      if (created.status === "refused" && created.reason === "not-ready") {
        // The list went back to loading: nothing ran, so a create may still be offered once it is ready.
        createRan = false;
      } else if (!(
        created.status === "refused" && created.reason === "wallet-exists"
      )) {
        expectDone(controller, created);
      }
    }
    const next = await waitFor(
      session,
      controller,
      () => {
        const current = snapshot();
        if (current.wallet !== null) return "wallet" as const;
        if (current.walletStep === "loading") return undefined;
        if (canCreate()) return "create" as const;
        if (current.walletStep === "select" && !listMayCatchUp()) {
          throw noCantonWallet();
        }
        return undefined;
      },
      signal,
      { ms: CONNECT_WALLET_WAIT_MS, error: noCantonWallet },
    );
    if (next === "wallet") break;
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
