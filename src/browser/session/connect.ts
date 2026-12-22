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
import { sync, watchSilentLatch } from "./contexts.js";
import {
  CONNECT_BUSY_RETRY_MS,
  CONNECT_LOGIN_SETTLE_MS,
  CONNECT_LOGIN_WAIT_MS,
  CONNECT_PRIVY_WAIT_MS,
  CONNECT_WALLET_WAIT_MS,
  DONE,
} from "./helpers.js";
import { choose, create, load, type StepCaller } from "./steps.js";
import { createWallet, walletCreateBlocker } from "./wallet-create.js";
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

function aborted(message: string, caller: ConnectCaller): CantonPrivyError {
  return caller.allocationSent
    ? new CantonPrivyError(
        "SIGNING_ABORTED",
        "state",
        `${message} The party may have been created: connect again, which finds it.`,
        { outcome: "unknown" },
      )
    : new CantonPrivyError("SIGNING_ABORTED", "state", message);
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

/** Who one `connect()` runs for: every wait and step of it ends once either no longer asks. */
interface ConnectCaller extends StepCaller {
  /** `session.userEpoch` once the user is logged in: a logout or another user moves it on. */
  readonly userEpoch?: number;
}

/** Throws when the session is disposed, the caller's signal aborted, or its user left (the next user never asked). */
function checkCaller<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  caller: ConnectCaller,
): void {
  if (session.disposed) throw aborted("The session was disposed.", caller);
  if (caller.signal?.aborted) throw aborted("connect was aborted.", caller);
  if (
    caller.userEpoch !== undefined &&
    caller.userEpoch !== session.userEpoch
  ) {
    throw aborted("The user who asked to connect logged out.", caller);
  }
}

/**
 * Resolves with `read()`'s first answer other than `undefined`, read now and after every snapshot the session
 * publishes (and every `update()`, every settled restore, and `wake` settling). Rejects when `read` throws, the session is disposed,
 * the caller no longer asks ({@link checkCaller}) or `timeout` passes.
 */
function waitFor<TWallet extends PrivyCantonBrowserWallet, T>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  read: () => T | undefined,
  caller: ConnectCaller = {},
  timeout?: WaitTimeout,
  wake?: PromiseLike<unknown>,
): Promise<T> {
  const { signal } = caller;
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
        checkCaller(session, caller);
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
    if (!done) watchSilentLatch(session);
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

/** Privy was not ready within its bound: the usual cause is its setup, so the message names what to check. */
function privyNotReady(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_UNAVAILABLE",
    "identity",
    `Privy was not ready within ${String(CONNECT_PRIVY_WAIT_MS / 1_000)} seconds: check that PrivyProvider is mounted above this component, its app id, and that the Privy app allows this origin or app.`,
    {
      retryable: true,
      outcome: "not-submitted",
      category: "timeout",
      safeContext: { waitedMs: CONNECT_PRIVY_WAIT_MS },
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

/** Throws a step's refusal as a `CantonPrivyError`; returns on `done`. {@link runWhenFree} throws the failures. */
function expectDone(
  result: CantonPrivySessionResult,
  caller: ConnectCaller,
): void {
  if (result.status === "done") return;
  const reason = result.status === "refused" ? result.reason : "superseded";
  throw new CantonPrivyError(
    "STATE_CONFLICT",
    "state",
    `The Canton wallet setup was refused (${reason}).`,
    {
      retryable: reason === "busy" || reason === "superseded",
      safeContext: { reason },
      ...(caller.allocationSent ? { outcome: "unknown" as const } : {}),
    },
  );
}

/** Waits until no step, restore or other latch holder runs. */
function idle<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  caller: ConnectCaller,
): Promise<true> {
  return waitFor(
    session,
    controller,
    () =>
      !controller.getSnapshot().busy && !session.restoreInFlight
        ? true
        : undefined,
    caller,
  );
}

/**
 * Runs `step` once the session is free, and again when it was refused `busy`: another `connect()` or the page's other
 * writer started first, and the state this call wants is often there once it ends (`step` reads the snapshot itself).
 * Ends with its caller or `dispose()`, like every wait here. Throws the step's failure; resolves with any other result.
 */
async function runWhenFree<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  step: () => Promise<CantonPrivySessionResult>,
  caller: ConnectCaller,
): Promise<CantonPrivySessionResult> {
  for (;;) {
    await idle(session, controller, caller);
    // The wait resumes a moment after its own check: the user may have left in between.
    checkCaller(session, caller);
    // Kept as the step publishes it: the next call waiting for the session may clear the snapshot's error first.
    let failure: CantonPrivySessionSnapshot["error"] = null;
    const unsubscribe = controller.subscribe(() => {
      failure = controller.getSnapshot().error ?? failure;
    });
    let result: CantonPrivySessionResult;
    try {
      result = await step();
    } finally {
      unsubscribe();
    }
    if (result.status === "failed") throw sessionFailure(failure);
    // Whoever asked may have left, or stopped asking, while the step ran.
    checkCaller(session, caller);
    if (result.status !== "refused" || result.reason !== "busy") return result;
    if (controller.getSnapshot().busy) continue;
    // A shared latch that does not show its holder: ask again after a pause, never in a tight loop.
    let paused = true;
    await waitFor(
      session,
      controller,
      () => (paused ? undefined : true),
      caller,
      undefined,
      new Promise<void>((resolve) => {
        setTimeout(() => {
          paused = false;
          resolve();
        }, CONNECT_BUSY_RETRY_MS);
      }),
    );
  }
}

/**
 * Waits while the wallet list is not ready. Privy's own part (`ready`) is bounded by {@link CONNECT_PRIVY_WAIT_MS}.
 * While Privy is ready and the app itself holds the list (`walletsReady: false`, for example until its backend has
 * answered `excludedWalletAddresses`), the wait is the app's to end, so no bound runs.
 */
async function walletListReady<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  caller: ConnectCaller,
): Promise<void> {
  const loading = () => controller.getSnapshot().walletStep === "loading";
  while (loading()) {
    const held = heldByApp(session);
    await waitFor(
      session,
      controller,
      () => (!loading() || heldByApp(session) !== held ? true : undefined),
      caller,
      held ? undefined : { ms: CONNECT_PRIVY_WAIT_MS, error: privyNotReady },
    );
  }
}

/** Privy is ready, and the app says its wallet list is not. */
function heldByApp<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): boolean {
  return session.hook?.ready === true && !session.hook.walletsReady;
}

/** See {@link CantonPrivySession.connect}. */
export async function connectSession<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  controller: CantonPrivySession<TWallet>,
  options: CantonPrivySessionConnectOptions = {},
): Promise<Cip103Provider> {
  const { signal } = options;
  const snapshot = () => controller.getSnapshot();
  // Whose request it is, when someone is logged in already.
  const asked: ConnectCaller = authenticated(session)
    ? { signal, userEpoch: session.userEpoch }
    : { signal };

  // 1. Privy is ready, and the user is logged in.
  await waitFor(
    session,
    controller,
    () => (session.hook?.ready === true ? true : undefined),
    asked,
    { ms: CONNECT_PRIVY_WAIT_MS, error: privyNotReady },
  );
  checkCaller(session, asked);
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
      { signal },
      { ms: CONNECT_LOGIN_WAIT_MS, error: () => loginTimedOut(false) },
      wake,
    );
    if (outcome === "settled") {
      await waitFor(
        session,
        controller,
        () => (authenticated(session) ? true : undefined),
        { signal },
        { ms: CONNECT_LOGIN_SETTLE_MS, error: () => loginTimedOut(true) },
      );
    }
  }

  // From here on it is this user's request: a wallet or party is never set up for the user who logs in next.
  const caller: ConnectCaller = {
    signal,
    userEpoch: session.userEpoch,
  };

  // 2. The user's canton wallet: selected, or created when the user has none. After a logout or a user switch,
  // Privy's list may still show only the previous user's wallet (excluded, so nothing is selected): the new user's
  // wallet is created when nothing holds the create, else the list is waited for, within a bound.
  await walletListReady(session, controller, caller);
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
    if (session.createInFlight && session.operation === null) {
      // An aborted call's create still runs at Privy, which cannot be cancelled: its wallet, or this call's own try,
      // comes after it. Bounded by the hold on it (`SUPERSEDED_CREATE_HOLD_MS`).
      await waitFor(
        session,
        controller,
        () =>
          !session.createInFlight || snapshot().wallet !== null
            ? true
            : undefined,
        caller,
      );
      continue;
    }
    if (canCreate()) {
      createRan = true;
      const created = await runWhenFree(
        session,
        controller,
        () => createWallet(session, caller),
        caller,
      );
      if (created.status === "refused" && created.reason === "not-ready") {
        // The list went back to loading: nothing ran, so a create may still be offered once it is ready.
        createRan = false;
      } else if (session.createInFlight) {
        // Refused for an aborted call's create, not for a wallet: this call has not tried yet.
        createRan = false;
        continue;
      } else if (!(
        created.status === "refused" && created.reason === "wallet-exists"
      )) {
        expectDone(created, caller);
      }
    }
    const next = await waitFor(
      session,
      controller,
      () => {
        const current = snapshot();
        if (current.wallet !== null) return "wallet" as const;
        if (current.walletStep === "loading") {
          return heldByApp(session) ? ("held" as const) : undefined;
        }
        if (canCreate()) return "create" as const;
        if (current.walletStep === "select" && !listMayCatchUp()) {
          throw noCantonWallet();
        }
        return undefined;
      },
      caller,
      { ms: CONNECT_WALLET_WAIT_MS, error: noCantonWallet },
    );
    if (next === "wallet") break;
    if (next === "held") await walletListReady(session, controller, caller);
  }

  // 3. The key's party: the hinted one (chosen when hosted here, else created), or recovered, chosen or created.
  // A load takes a while: after it, the caller must still be asking before anything is chosen or created.
  const loadParties = async (
    loadOptions?: Parameters<typeof controller.load>[0],
  ): Promise<CantonPrivySessionResult> => {
    const loaded = await load(session, loadOptions, caller);
    if (loaded.status === "done") checkCaller(session, caller);
    return loaded;
  };
  const hint = options.partyHint?.trim();
  if (hint !== undefined) {
    const useHint = async (): Promise<CantonPrivySessionResult> => {
      if (snapshot().parties === null) {
        const loaded = await loadParties();
        if (loaded.status !== "done") return loaded;
      }
      const current = snapshot();
      const hosted = current.parties?.find(
        (row) => row.partyHint === hint && row.hostedHere && !row.missing,
      );
      if (current.partyId !== null && hosted?.partyId === current.partyId) {
        return DONE;
      }
      if (hosted === undefined) return create(session, hint, caller);
      const chosen = await choose(session, hint, caller);
      // Only the app says this party exists, and the participant lacks it: its other hosts may not have accepted it yet.
      return chosen.status === "refused" &&
        chosen.reason === "missing-party" &&
        !hosted.listed
        ? create(session, hint, caller)
        : chosen;
    };
    expectDone(await runWhenFree(session, controller, useHint, caller), caller);
  } else if (snapshot().partyId === null) {
    // Loaded once: two calls that each load again before they create would keep refusing each other `busy` for ever.
    let recovered = false;
    const useAny = async (): Promise<CantonPrivySessionResult> => {
      if (snapshot().partyId !== null) return DONE;
      if (!recovered || snapshot().parties === null) {
        const loaded = await loadParties({ recoverPreferred: true });
        if (loaded.status !== "done") return loaded;
        recovered = true;
        if (snapshot().partyId !== null) return DONE;
      }
      const hostedParty = () =>
        snapshot().parties?.find((row) => row.hostedHere && !row.missing);
      let hosted = hostedParty();
      // The app's stored party is not on the participant, for example because its other hosts have not accepted it yet:
      // created again under its own hint, which gives the same party, never a second one.
      const stored = snapshot().parties?.find(
        (row) => row.stored && row.missing,
      );
      if (hosted === undefined && stored !== undefined) {
        return create(session, stored.partyHint, caller);
      }
      if (hosted === undefined && !snapshot().partiesComplete) {
        // The key may have a party the list left out, and a second one is permanent: scanned once more, then refused
        // (as `onboard` does without a hint). Only a hint the caller passes creates a party over an incomplete list.
        const loaded = await loadParties({ recoverPreferred: true });
        if (loaded.status !== "done") return loaded;
        if (snapshot().partyId !== null) return DONE;
        hosted = hostedParty();
        if (hosted === undefined && !snapshot().partiesComplete) {
          throw new CantonPrivyError(
            "STATE_CONFLICT",
            "state",
            "This participant's party list is incomplete and shows no party of this key: list the parties (listCantonPrivyParties) and pass partyHint.",
            { retryable: true },
          );
        }
      }
      return hosted
        ? choose(session, hosted.partyHint, caller)
        : create(session, snapshot().suggestedHint, caller);
    };
    expectDone(await runWhenFree(session, controller, useAny, caller), caller);
  }

  // 4. The provider, connected: one the page or a wallet connector disconnected is connected again (CIP-0103 `connect`,
  // which does nothing on a connected provider). Only while it is still the session's: a logout in between disconnected
  // it for good.
  for (;;) {
    const provider = await waitFor(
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
      caller,
    );
    if (snapshot().provider !== provider) continue;
    await provider.request({ method: "connect" });
    if (snapshot().provider === provider) return provider;
  }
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
  const restored = waitFor(session, controller, () => {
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
  // After the wait began: a restore that finds the latch busy asks again only while someone waits.
  sync(session);
  return restored;
}
