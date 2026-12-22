/**
 * Letting the app's server sign with the user's own wallet (a `delegated` wallet): the user adds the app's key quorum
 * as an additional signer of their Privy `canton` wallet, after the app's own confirmation, and may remove it again.
 * Structural over Privy's `useSigners()` (`@privy-io/react-auth` and `@privy-io/expo`); no server code, no Privy SDK.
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

/** One signer as Privy's `useSigners().addSigners` takes it. */
export interface PrivySignerInput {
  /** The app's key quorum ID (Privy's `signer_id`). */
  readonly signerId: string;
  /** The Privy policy that signer is held to instead of the wallet's own; empty or absent for the wallet's own. */
  readonly policyIds?: string[];
}

/** What {@link grantCantonPrivyServerSigner} takes. */
export interface GrantCantonPrivyServerSignerOptions {
  /** The user's Privy `canton` embedded wallet. */
  readonly wallet: PrivyCantonBrowserWallet;
  /** `useSigners().addSigners` (`@privy-io/react-auth` or `@privy-io/expo`). */
  readonly addSigners: (input: {
    address: string;
    signers: PrivySignerInput[];
  }) => Promise<unknown>;
  /** The app's key quorum ID: the `signer.keyQuorumId` of the server's delegated wallet. */
  readonly signerId: string;
  /**
   * The Privy policy the app's signer is held to instead of the wallet's own (`override_policy_ids`; at most one, Privy's
   * limit), or `[]` for the wallet's own. The server's delegated wallet must name the same (`signer.policyIds`).
   */
  readonly policyIds: readonly string[];
  /**
   * The app's own approval, asked with a `delegation` intent before Privy is called: exactly true grants, false is the
   * user declining (`USER_REJECTED`), anything else a failure.
   */
  readonly confirm: CantonPrivyAppConfirm;
  /** Closes the approval and stops the grant (`SIGNING_ABORTED`) before Privy is asked. */
  readonly signal?: AbortSignal;
}

/** What {@link revokeCantonPrivyServerSigner} takes. */
export interface RevokeCantonPrivyServerSignerOptions {
  /** The user's Privy `canton` embedded wallet. */
  readonly wallet: PrivyCantonBrowserWallet;
  /** `useSigners().removeSigners` (`@privy-io/react-auth` or `@privy-io/expo`). */
  readonly removeSigners: (input: { address: string }) => Promise<unknown>;
}

/** The most policies Privy lets one signer carry. */
const MAX_SIGNER_POLICIES = 1;

/**
 * Lets the app's server sign with the user's wallet: asks `confirm` with a `delegation` intent (the wallet, the app's
 * signer and its policy), then Privy's `addSigners`. Nothing reaches Privy unless the user approved. Once granted, the
 * server signs for this wallet without asking the user, under the app's policy (`server.serverWallet({ kind:
 * "delegated", ... })`), until the user revokes it ({@link revokeCantonPrivyServerSigner}).
 *
 * Refuses before anything is asked: a wallet that is not a Privy `canton` embedded wallet, a malformed signer ID or
 * more than one policy (`INVALID_SIGNING_REQUEST`). The user declining is `USER_REJECTED`; Privy's failures are its
 * codes (`PRIVY_MFA_REQUIRED`, `PRIVY_MFA_FAILED`, `PRIVY_POLICY_DENIED`, `PRIVY_RATE_LIMITED`, else
 * `PRIVY_SIGNING_FAILED`), never quoting Privy's message.
 */
export async function grantCantonPrivyServerSigner(
  options: GrantCantonPrivyServerSignerOptions,
): Promise<void> {
  if (
    !isRecord(options as unknown) ||
    typeof options.addSigners !== "function" ||
    typeof options.confirm !== "function"
  ) {
    throw invalid(
      "grantCantonPrivyServerSigner takes { wallet, addSigners, signerId, policyIds, confirm }.",
    );
  }
  const address = readAddress(options.wallet);
  const signerId = options.signerId;
  if (
    typeof signerId !== "string" ||
    !/^[A-Za-z0-9_-]{1,128}$/u.test(signerId)
  ) {
    throw invalid("signerId must be the app's Privy key quorum ID.");
  }
  const policyIds: unknown = options.policyIds;
  if (
    !Array.isArray(policyIds) ||
    policyIds.length > MAX_SIGNER_POLICIES ||
    !policyIds.every(
      (id: unknown) =>
        typeof id === "string" && /^[A-Za-z0-9_-]{1,128}$/u.test(id),
    )
  ) {
    throw invalid(
      "policyIds must hold at most one Privy policy ID (Privy's limit).",
    );
  }
  const intent: CantonPrivySigningIntent = Object.freeze({
    kind: "delegation",
    address,
    signerId,
    policyIds: Object.freeze([...(policyIds as string[])]),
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
      "The app's confirmation failed; no signer was added.",
      { cause, outcome: "not-submitted" },
    );
  }
  aborted(signal);
  if (confirmed === false) {
    throw new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user did not let the app sign for their wallet.",
      { safeContext: { declinedIn: "app-confirm" } },
    );
  }
  if (confirmed !== true) {
    throw new CantonPrivyError(
      "PRIVY_SIGNING_FAILED",
      "browser-sign",
      "confirm must resolve true or false; no signer was added.",
      { outcome: "not-submitted" },
    );
  }
  try {
    await options.addSigners({
      address,
      signers: [
        {
          signerId,
          ...(intent.policyIds.length > 0
            ? { policyIds: [...intent.policyIds] }
            : {}),
        },
      ],
    });
  } catch (error) {
    throw privySignersError(error, "add");
  }
}

/**
 * Stops the app's server signing with the user's wallet: Privy's `removeSigners`, which removes **every** additional
 * signer of the wallet (Privy has no per-signer removal here). The server's delegated wallet is then refused
 * (`SIGNER_NOT_GRANTED`) before anything is signed. Asks no confirmation: revoking only takes authority away.
 */
export async function revokeCantonPrivyServerSigner(
  options: RevokeCantonPrivyServerSignerOptions,
): Promise<void> {
  if (
    !isRecord(options as unknown) ||
    typeof options.removeSigners !== "function"
  ) {
    throw invalid(
      "revokeCantonPrivyServerSigner takes { wallet, removeSigners }.",
    );
  }
  const address = readAddress(options.wallet);
  try {
    await options.removeSigners({ address });
  } catch (error) {
    throw privySignersError(error, "remove");
  }
}

/** The wallet's Canton address, when it is a Privy `canton` embedded wallet. */
function readAddress(wallet: unknown): string {
  if (
    !isCantonEmbeddedWallet(wallet as PrivyCantonBrowserWallet) ||
    !/^1220[0-9a-f]{64}$/u.test((wallet as PrivyCantonBrowserWallet).address)
  ) {
    throw invalid("wallet must be the user's Privy canton embedded wallet.");
  }
  return (wallet as PrivyCantonBrowserWallet).address;
}

function aborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new CantonPrivyError(
      "SIGNING_ABORTED",
      "browser-sign",
      "The signer grant was cancelled.",
      { outcome: "not-submitted" },
    );
  }
}

/** A Privy `addSigners`/`removeSigners` failure by its code, never its message. */
function privySignersError(
  error: unknown,
  action: "add" | "remove",
): CantonPrivyError {
  const rejection = classifyPrivySignRejection(error);
  if (rejection !== "failure") {
    return new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user declined; the app's signer was not changed.",
      { safeContext: { declinedIn: rejection.declinedIn } },
    );
  }
  const failure = classifyPrivySignFailure(error);
  return new CantonPrivyError(
    failure.code,
    "browser-sign",
    `Privy could not ${action} the app's signer.`,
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
