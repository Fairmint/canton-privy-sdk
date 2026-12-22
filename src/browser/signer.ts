/**
 * `createCantonPrivyBrowserSigner`: the user's Privy `canton` embedded wallet as a standalone Canton signer, for any
 * Canton client (DA's wallet SDK, node-sdk, a Wallet Gateway). The same signer type as `/privy-node`'s
 * `createPrivyCantonSigner`, with the user's confirmation as its policy. No server code, no Privy SDK: Privy's
 * `useSignRawHash().signRawHash` and the app's `confirm` are passed in.
 */

import { CantonPrivyError } from "../core/errors.js";
import {
  normalizePrivySignatureBytes,
  privyCantonWalletPublicKeyDer,
} from "../core/privy-keys.js";
import { isRecord } from "../internal/cip103.js";
import {
  cantonPublicKeyOf,
  createExternalSigner,
  type CantonPrivySigner,
} from "../internal/external-signer.js";
import {
  classifyPrivySignRejection,
  isConfirmQueueError,
  privySignFailureError,
} from "../internal/privy-decline.js";
import { isParticipantUid } from "@fairmint/canton-protocol/topology";
import type {
  CantonPrivyAppConfirm,
  PrivyCantonBrowserWallet,
  PrivyCantonSignRawHashInput,
} from "./user-wallet.js";

/** {@link createCantonPrivyBrowserSigner}'s options. */
export interface CreateCantonPrivyBrowserSignerOptions {
  /** The user's Privy `canton` embedded wallet, with its `publicKey` (checked against its address). */
  readonly wallet: PrivyCantonBrowserWallet;
  /** `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains` (or Expo's). */
  readonly signRawHash: (
    input: PrivyCantonSignRawHashInput,
  ) => Promise<unknown>;
  /**
   * The app's own approval, asked with the intent the signer read from the bytes before every signature: exactly true
   * signs, false is the user declining (`USER_REJECTED`), anything else a failure. It is the only consent: Privy shows
   * no prompt for a `canton` wallet's raw-hash signature.
   */
  readonly confirm: CantonPrivyAppConfirm;
  /**
   * The participant that hosts the user's parties (`name::1220…`): a topology given no `expected.participants` must be
   * hosted there alone with `CONFIRMATION`. Absent: such a topology is refused.
   */
  readonly participantId?: string;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}

/**
 * A signer over the user's wallet. Every signature follows the external signer rule: the hash recomputed from the
 * bytes, the transaction bound to `expected` or the fallback (exactly one party, of the wallet's key; the topology on
 * `participantId`), the commands read back (`UNSUPPORTED_TRANSACTION` otherwise, never signed blind), `confirm` asked
 * with that intent, Privy's signature verified against the wallet's key. Messages are signed after `confirm` too.
 */
export function createCantonPrivyBrowserSigner(
  options: CreateCantonPrivyBrowserSignerOptions,
): CantonPrivySigner {
  if (
    !isRecord(options) ||
    typeof options.signRawHash !== "function" ||
    typeof options.confirm !== "function"
  ) {
    throw invalid(
      "createCantonPrivyBrowserSigner takes { wallet, signRawHash, confirm, participantId? }.",
    );
  }
  const { wallet, signRawHash, confirm } = options;
  if (
    !isRecord(wallet) ||
    (wallet.chainType !== undefined && wallet.chainType !== "canton") ||
    (wallet.walletClientType !== undefined &&
      wallet.walletClientType !== "privy")
  ) {
    throw invalid("wallet must be the user's Privy canton embedded wallet.");
  }
  const publicKey = cantonPublicKeyOf(privyCantonWalletPublicKeyDer(wallet));
  const { participantId } = options;
  if (participantId !== undefined && !isParticipantUid(participantId)) {
    throw invalid(
      "participantId must be a participant's unique identifier (name::1220…, without PAR::).",
    );
  }
  const address = wallet.address;
  return createExternalSigner({
    publicKey,
    phase: "browser-sign",
    participantId: async () => participantId,
    allowMessage: () => true,
    now: options.now ?? Date.now,
    async approve(request, signal) {
      let confirmed: unknown;
      try {
        confirmed = await confirm(request.intent, {
          signal: signal ?? new AbortController().signal,
        });
      } catch (cause) {
        aborted(signal);
        if (isConfirmQueueError(cause)) throw cause;
        // A throw is the app failing, never the user declining, whatever it carries (CantonPrivyAppConfirm: a decline
        // resolves false). Privy's decline codes are read around signRawHash only.
        throw new CantonPrivyError(
          "PRIVY_SIGNING_FAILED",
          "browser-sign",
          "The app's confirmation failed; nothing was signed.",
          { cause, outcome: "not-submitted" },
        );
      }
      // An aborted dialog answers false: that is not the user declining.
      aborted(signal);
      if (confirmed === false) {
        throw new CantonPrivyError(
          "USER_REJECTED",
          "browser-sign",
          "The user declined the app's signing prompt; nothing was signed.",
          { safeContext: { declinedIn: "app-confirm" } },
        );
      }
      if (confirmed !== true) {
        throw new CantonPrivyError(
          "PRIVY_SIGNING_FAILED",
          "browser-sign",
          "confirm must resolve true or false; nothing was signed.",
        );
      }
    },
    async sign(request) {
      let answer: unknown;
      try {
        answer = await signRawHash({
          address,
          chainType: "canton",
          hash: `0x${request.payloadHex}`,
        });
      } catch (error) {
        const rejection = classifyPrivySignRejection(error);
        if (rejection !== "failure") {
          throw new CantonPrivyError(
            "USER_REJECTED",
            "browser-sign",
            "The user cancelled Privy's verification; nothing was signed.",
            { cause: error, safeContext: { declinedIn: rejection.declinedIn } },
          );
        }
        throw privySignFailureError(error);
      }
      // The SDK's one Privy signature reader; the signer verifies the bytes against the key before returning them.
      return normalizePrivySignatureBytes(answer);
    },
  });
}

function aborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new CantonPrivyError(
      "SIGNING_ABORTED",
      "browser-sign",
      "Signing was cancelled.",
    );
  }
}
