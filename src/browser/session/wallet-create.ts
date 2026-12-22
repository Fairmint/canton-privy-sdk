/** Creating the Privy `canton` embedded wallet, and telling the identity-token reader about login changes. */

import { notifyListeners } from "../../internal/observable.js";
import type { PrivyCantonBrowserWallet } from "../user-wallet.js";
import type { SessionContext } from "./context.js";
import { autoSelect, selectWallet, sync } from "./contexts.js";
import {
  authenticated,
  createHeld,
  publish,
  recordOwnWallet,
} from "./derived.js";
import {
  isEmbeddedWalletExistsError,
  readWalletAddress,
  refused,
  Superseded,
  SUPERSEDED_CREATE_HOLD_MS,
} from "./helpers.js";
import { runStep, type StepCaller, type StepScope } from "./steps.js";
import type {
  CantonPrivyHookState,
  CantonPrivySessionResult,
} from "./types.js";

/** `userId` is the new user's id, null after a logout, or undefined when `update()` gave none. */
export function notifyUserChanged<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  userId: string | null | undefined,
): void {
  try {
    session.input.identityTokenReader?.userChanged(userId);
  } catch {
    // The reader's failure is not the session's.
  }
}

/**
 * Why `createWallet()` cannot call Privy now: `not-ready` while Privy's wallet list is not ready (it may still list
 * the user's embedded wallet); `wallet-exists` when Privy lists an embedded wallet, one is selected or held, Privy
 * links one, this login created one, or a create is still running in Privy (see `createHeld`); otherwise null.
 */
export function walletCreateBlocker<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): "not-ready" | "wallet-exists" | null {
  if (!session.hook?.walletsReady) return "not-ready";
  return createHeld(session) ? "wallet-exists" : null;
}

export function createWallet<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  caller?: StepCaller,
): Promise<CantonPrivySessionResult> {
  if (session.disposed) return Promise.resolve(refused("disposed"));
  if (session.operation !== null) return Promise.resolve(refused("busy"));
  if (!authenticated(session)) return Promise.resolve(refused("logged-out"));
  const createPrivyWallet = session.hook?.createWallet;
  if (!createPrivyWallet) {
    return Promise.resolve(refused("create-wallet-unavailable"));
  }
  const blocker = walletCreateBlocker(session);
  if (blocker !== null) return Promise.resolve(refused(blocker));
  const ran = runStep(
    session,
    "create-wallet",
    async (scope) => {
      // Checked again once the latch runs the step: a latch that runs it later (an app's shared latch) leaves time for
      // an `update()` that lists an embedded wallet, or a list that went back to loading.
      const late = walletCreateBlocker(session);
      if (late !== null) return late;
      session.createStep = scope.signal;
      try {
        return await runCreate(scope, createPrivyWallet);
      } finally {
        if (session.createStep === scope.signal) session.createStep = null;
      }
    },
    caller,
  );
  // `update()` left the selection alone while the step ran: catch up now (a wallet listed meanwhile, the step's
  // failure, or a supersession that left nothing selected), as the next `update()` would.
  return ran.then((result) => {
    if (!session.disposed && authenticated(session)) {
      autoSelect(session);
      sync(session);
    }
    return result;
  });

  async function runCreate(
    scope: StepScope,
    createPrivyWallet: NonNullable<
      CantonPrivyHookState<TWallet>["createWallet"]
    >,
  ): Promise<"wallet-exists" | void> {
    const epoch = session.userEpoch;
    const token = ++session.createToken;
    const current = () => !session.disposed && epoch === session.userEpoch;
    const release = () => {
      if (token !== session.createToken) return;
      session.createInFlight = false;
      if (!scope.signal.aborted) return;
      publish(session);
      // Another `connect()` waits for the hold itself, which the snapshot does not show.
      notifyListeners(session.restoreSettled);
    };
    // Held from the call on, not from its answer: a wallet change can supersede the step while Privy still creates.
    session.createInFlight = true;
    let creation: Promise<unknown>;
    try {
      creation = Promise.resolve(createPrivyWallet({ chainType: "canton" }));
    } catch (cause) {
      session.createInFlight = false;
      throw cause;
    }
    // Bounded: a superseded create Privy never settles releases the hold after SUPERSEDED_CREATE_HOLD_MS, and
    // "create" is offered again (unless an embedded wallet is selected or held). A late success still records the
    // wallet.
    let timer: ReturnType<typeof setTimeout> | undefined;
    const startTimer = () => {
      timer = setTimeout(() => {
        if (current()) release();
      }, SUPERSEDED_CREATE_HOLD_MS);
    };
    if (scope.signal.aborted) startTimer();
    else scope.signal.addEventListener("abort", startTimer, { once: true });
    const settled = () => {
      scope.signal.removeEventListener("abort", startTimer);
      if (timer !== undefined) clearTimeout(timer);
    };
    // Privy's create takes effect whether or not this step is still current: once it resolves for the same user,
    // hold off a second create, even when a wallet change superseded the step (a logout or another user did not).
    // Registered before the step's own await, so the hold moves from `createInFlight` to `createdWallet` first.
    creation.then(
      (created) => {
        settled();
        if (!current()) return;
        const address = readWalletAddress(created);
        // A wallet the app excluded meanwhile (an organization's) is not this login's own: it holds off no create.
        if (address !== null && !session.hook?.excluded.has(address)) {
          session.createdWallet = address;
          recordOwnWallet(session, address);
        }
        release();
      },
      () => {
        settled();
        if (current()) release();
      },
    );
    let created: unknown;
    try {
      created = await scope.guard(creation);
    } catch (cause) {
      // Privy refuses a second embedded wallet (no `createAdditional`): the user has one it has not listed yet. The
      // hold was released above; the session selects the wallet once Privy lists it.
      if (
        !(cause instanceof Superseded) &&
        isEmbeddedWalletExistsError(cause)
      ) {
        return "wallet-exists";
      }
      throw cause;
    }
    scope.check();
    const address = readWalletAddress(created);
    if (address !== null && !session.hook?.excluded.has(address)) {
      session.pendingCreatedAddress = address;
      session.createdWallet = address;
      recordOwnWallet(session, address);
      selectWallet(session, address, { preservePending: true });
      scope.commit();
    }
  }
}
