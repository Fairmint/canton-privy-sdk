/**
 * The user's export of their own wallet key: Privy's export modal, after the app's own confirmation. Structural over
 * `useExportWallet().exportWallet` from `@privy-io/react-auth/extended-chains`; no server code, no Privy SDK. The key is
 * shown in Privy's iframe on Privy's domain: neither the app nor the SDK ever sees it.
 */

import { CantonPrivyError } from "../core/errors.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import { isRecord } from "../internal/cip103.js";
import {
  classifyPrivySignFailure,
  classifyPrivySignRejection,
  isConfirmQueueError,
} from "../internal/privy-decline.js";
import {
  type CantonPrivyAppConfirm,
  isCantonEmbeddedWallet,
  type PrivyCantonBrowserWallet,
} from "./user-wallet.js";

/** What {@link exportCantonPrivyKey} takes. */
export interface ExportCantonPrivyKeyOptions {
  /** The user's Privy `canton` embedded wallet. */
  readonly wallet: PrivyCantonBrowserWallet;
  /**
   * `useExportWallet().exportWallet` from `@privy-io/react-auth/extended-chains` (the wallet's address only): opens
   * Privy's modal, which shows the key, and resolves once the user closes it.
   */
  readonly exportWallet: (input: { address: string }) => Promise<unknown>;
  /**
   * The app's own approval, asked with an `export` intent before Privy is called: exactly true opens Privy's modal,
   * false is the user declining (`USER_REJECTED`), anything else a failure.
   */
  readonly confirm: CantonPrivyAppConfirm;
  /**
   * Closes the approval and stops the export (`SIGNING_ABORTED`) before Privy is asked. An export already open at Privy
   * stays open.
   */
  readonly signal?: AbortSignal;
}

/**
 * Shows the user their wallet's private key: asks `confirm` with an `export` intent (the wallet's address), then Privy's
 * `exportWallet`, whose modal shows the key. Nothing reaches Privy unless the user approved, and the key never reaches
 * the app: Privy loads it in an iframe on its own domain.
 *
 * An export is a security event (Privy sends `wallet.private_key_export`): the key is then outside Privy's custody.
 * The server refuses the wallet from then on as a delegated wallet (it reads Privy's `exported_at`), so the app's signer
 * no longer signs with it; the user's own browser signature still works, since Privy's browser wallet carries no export
 * mark. Move the party's assets to a new wallet (docs/recovery.md). A Privy policy that denies `exportPrivateKey` makes
 * Privy refuse the export.
 *
 * Refuses before anything is asked: a wallet that is not a Privy `canton` embedded wallet (`INVALID_SIGNING_REQUEST`).
 * The user declining (in the app's dialog or by cancelling Privy's MFA) is `USER_REJECTED`; Privy's failures are its
 * codes (`PRIVY_MFA_REQUIRED`, `PRIVY_MFA_FAILED`, `PRIVY_POLICY_DENIED`, `PRIVY_RATE_LIMITED`, else
 * `PRIVY_SIGNING_FAILED`), never quoting Privy's message.
 */
export async function exportCantonPrivyKey(
  options: ExportCantonPrivyKeyOptions,
): Promise<void> {
  if (
    !isRecord(options as unknown) ||
    typeof options.exportWallet !== "function" ||
    typeof options.confirm !== "function"
  ) {
    throw invalid(
      "exportCantonPrivyKey takes { wallet, exportWallet, confirm }.",
    );
  }
  const wallet: unknown = options.wallet;
  if (
    !isCantonEmbeddedWallet(wallet as PrivyCantonBrowserWallet) ||
    !/^1220[0-9a-f]{64}$/u.test((wallet as PrivyCantonBrowserWallet).address)
  ) {
    throw invalid("wallet must be the user's Privy canton embedded wallet.");
  }
  const address = (wallet as PrivyCantonBrowserWallet).address;
  const intent: CantonPrivySigningIntent = Object.freeze({
    kind: "export",
    address,
  });
  const { signal } = options;
  aborted(signal);
  let confirmed: unknown;
  try {
    confirmed = await options.confirm(intent, {
      signal: signal ?? new AbortController().signal,
    });
  } catch (cause) {
    aborted(signal);
    if (isConfirmQueueError(cause)) throw cause;
    // An app bug, not the user declining.
    throw new CantonPrivyError(
      "PRIVY_SIGNING_FAILED",
      "browser-sign",
      "The app's confirmation failed; the key was not exported.",
      { cause, outcome: "not-submitted" },
    );
  }
  aborted(signal);
  if (confirmed === false) {
    throw new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user did not export the wallet's key.",
      { safeContext: { declinedIn: "app-confirm" } },
    );
  }
  if (confirmed !== true) {
    throw new CantonPrivyError(
      "PRIVY_SIGNING_FAILED",
      "browser-sign",
      "confirm must resolve true or false; the key was not exported.",
      { outcome: "not-submitted" },
    );
  }
  try {
    await options.exportWallet({ address });
  } catch (error) {
    throw privyExportError(error);
  }
}

function aborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new CantonPrivyError(
      "SIGNING_ABORTED",
      "browser-sign",
      "The key export was cancelled.",
      { outcome: "not-submitted" },
    );
  }
}

/** A Privy `exportWallet` failure by its code, never its message. */
function privyExportError(error: unknown): CantonPrivyError {
  const rejection = classifyPrivySignRejection(error);
  if (rejection !== "failure") {
    return new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user declined; the key was not exported.",
      { safeContext: { declinedIn: rejection.declinedIn } },
    );
  }
  const failure = classifyPrivySignFailure(error);
  return new CantonPrivyError(
    failure.code,
    "browser-sign",
    "Privy could not export the wallet's key.",
    {
      retryable: failure.retryable,
      outcome: "not-submitted",
      ...(failure.retryAfterMs === undefined
        ? {}
        : { retryAfterMs: failure.retryAfterMs }),
    },
  );
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
