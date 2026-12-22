/** The user seam: the app's approval, then Privy's `signRawHash`. */

import { CantonPrivyError } from "../core/errors.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import { normalizePrivySignatureBytes } from "../core/privy-keys.js";
import {
  classifyPrivySignRejection,
  isConfirmQueueError,
  privySignFailureError,
} from "../internal/privy-decline.js";
import type { Cip103SigningSeam } from "../provider/core.js";
import {
  abortPromise,
  bytesToHex,
  linkAbortSignal,
  throwIfAborted,
} from "../provider/seam.js";
import {
  type CantonPrivyAppConfirm,
  type CantonPrivyUserWallet,
  cantonWalletKey,
  type PrivyCantonBrowserWallet,
} from "./user-wallet.js";

const DEFAULT_TIMEOUT_MS = 120_000;

export function createUserSeam<TWallet extends PrivyCantonBrowserWallet>(
  wallet: CantonPrivyUserWallet<TWallet>,
  now: () => number,
): Cip103SigningSeam<true> {
  const publicKeyDer = cantonWalletKey(wallet.privyWallet);
  if (typeof wallet.signRawHash !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.signRawHash must be Privy's signRawHash (@privy-io/react-auth/extended-chains).",
    );
  }
  if (typeof wallet.appConfirm !== "function") {
    // Never a silent default: Privy shows no approval UI for a raw-hash signature, so the app's dialog is the only
    // consent.
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.appConfirm is required: Privy shows no approval UI for a canton wallet's signature.",
    );
  }
  const address = wallet.privyWallet.address;
  const signRawHash = wallet.signRawHash;
  const appConfirm = wallet.appConfirm;
  const timeoutMs = validateTimeout(
    wallet.signingTimeoutMs ?? DEFAULT_TIMEOUT_MS,
  );
  return {
    kind: "user",
    publicKeyDer,
    providerType: "browser",
    authorize: (intent, { signal }) => confirmInApp(appConfirm, intent, signal),
    async sign({ bytes, expiresAtMs, signal }) {
      const raw = await signWithPrivy({
        sign: () =>
          signRawHash({
            address,
            chainType: "canton",
            hash: `0x${bytesToHex(bytes)}`,
          }),
        timeoutMs,
        now,
        signal,
        ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
      });
      // Privy's answer (`{ signature: "0x…" }` or the hex), read by the SDK's one Privy signature reader.
      return normalizePrivySignatureBytes(raw);
    },
  };
}

/**
 * Asks Privy to sign and returns its raw answer. Bounded by the timeout and the request's expiry, and cancellable
 * through `signal`. The core verifies the signature.
 */
async function signWithPrivy(input: {
  readonly sign: () => Promise<unknown>;
  readonly timeoutMs: number;
  readonly now: () => number;
  readonly expiresAtMs?: number;
  readonly signal: AbortSignal;
}): Promise<unknown> {
  throwIfAborted(input.signal);
  const remainingTtlMs =
    input.expiresAtMs === undefined
      ? Number.POSITIVE_INFINITY
      : input.expiresAtMs - input.now();
  const expiresBeforeTimeout = remainingTtlMs <= input.timeoutMs;
  const effectiveTimeoutMs = Math.max(
    0,
    Math.min(input.timeoutMs, remainingTtlMs),
  );
  const controller = new AbortController();
  const cleanup = linkAbortSignal(input.signal, controller);
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timeout = setTimeout(() => {
      reject(
        new CantonPrivyError(
          expiresBeforeTimeout ? "SIGNING_REQUEST_EXPIRED" : "SIGNING_TIMEOUT",
          expiresBeforeTimeout ? "input" : "browser-sign",
          expiresBeforeTimeout
            ? "The Canton signing request expired before it was signed."
            : "Privy signing timed out.",
          { retryable: !expiresBeforeTimeout },
        ),
      );
    }, effectiveTimeoutMs);
  });
  try {
    let signing: Promise<unknown>;
    try {
      signing = Promise.resolve(input.sign());
    } catch (error) {
      signing = Promise.reject(error);
    }
    // If the timeout or the abort wins the race, a later rejection of the signing must not go unhandled. It cannot
    // change the outcome: the race already settled.
    signing.catch(() => undefined);
    return await Promise.race([
      signing,
      timeoutPromise,
      abortPromise(controller.signal),
    ]).catch((error: unknown) => {
      if (error instanceof CantonPrivyError) throw error;
      // Decided by Privy's error codes, never by the message: see classifyPrivySignRejection.
      const rejection = classifyPrivySignRejection(error);
      if (rejection !== "failure") {
        throw new CantonPrivyError(
          "USER_REJECTED",
          "browser-sign",
          rejection.declinedIn === "privy-mfa"
            ? "The user cancelled Privy's verification; nothing was signed."
            : "The user declined the app's signing prompt; nothing was signed.",
          { cause: error, safeContext: { declinedIn: rejection.declinedIn } },
        );
      }
      // MFA, Privy policy and rate-limit failures keep their own codes; anything else is PRIVY_SIGNING_FAILED.
      throw privySignFailureError(error);
    });
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
    cleanup();
  }
}

/** Asks the app's own confirmation; Privy then signs without any UI of its own. */
async function confirmInApp(
  appConfirm: CantonPrivyAppConfirm,
  request: CantonPrivySigningIntent,
  signal: AbortSignal | undefined,
): Promise<true> {
  throwIfAborted(signal);
  const controller = new AbortController();
  const cleanup = linkAbortSignal(signal, controller);
  let confirmed: unknown;
  try {
    const confirmation = Promise.resolve(
      appConfirm(request, { signal: controller.signal }),
    );
    // If the abort wins the race, a later rejection of the confirmation must not go unhandled. It cannot change the
    // outcome: the race already settled.
    confirmation.catch(() => undefined);
    confirmed = await Promise.race([
      confirmation,
      abortPromise(controller.signal),
    ]);
  } catch (error) {
    // The abort, a request the queue cannot show in full, and the queue's own failure say what happened: kept as is.
    if (
      isConfirmQueueError(error) ||
      (error instanceof CantonPrivyError && error.code === "SIGNING_ABORTED")
    ) {
      throw error;
    }
    // An app bug, not the user declining: reported as a failure, never as 4001.
    throw new CantonPrivyError(
      "PRIVY_SIGNING_FAILED",
      "browser-sign",
      "The app's confirmation failed; nothing was signed.",
      { cause: error },
    );
  } finally {
    cleanup();
  }
  // An aborted dialog may answer false: that is not the user declining.
  throwIfAborted(signal);
  if (confirmed === false) {
    // The user declining in the app's own dialog: an explicit false, no message matching.
    throw new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user did not approve the Canton request.",
      { safeContext: { declinedIn: "app-confirm" } },
    );
  }
  if (confirmed !== true) {
    // An app bug (appConfirm must resolve a boolean), not the user declining: a failure, never 4001. Nothing is signed
    // either way.
    throw new CantonPrivyError(
      "PRIVY_SIGNING_FAILED",
      "browser-sign",
      "appConfirm must resolve true or false; nothing was signed.",
    );
  }
  return true;
}

function validateTimeout(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > 5 * 60_000) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Privy signing timeout must be between 1 ms and 5 minutes.",
    );
  }
  return value;
}
