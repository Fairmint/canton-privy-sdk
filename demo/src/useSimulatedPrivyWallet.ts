import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  bytesToBase64,
  ed25519PublicKeyBase64ToSolanaAddress,
  type CantonPrivyApprovalPrompt,
  type CantonPrivySigningIntent,
} from "@fairmint/canton-privy-sdk";
import type {
  CantonPrivyUserSignedWallet,
  PrivySolanaBrowserWallet,
} from "@fairmint/canton-privy-sdk/browser";

interface SimulatedWalletState {
  readonly keyPair: CryptoKeyPair;
  readonly address: string;
  readonly publicKeyBase64: string;
}

interface PendingApprovalInternal {
  readonly prompt: CantonPrivyApprovalPrompt;
  readonly message: Uint8Array;
  readonly resolve: (value: { readonly signature: Uint8Array }) => void;
  readonly reject: (reason: Error) => void;
}

interface PendingConfirmInternal {
  readonly id: number;
  readonly intent: CantonPrivySigningIntent;
  readonly resolve: (confirmed: boolean) => void;
}

/**
 * One counter for the page: a confirmation's id is never reused, even by a remounted wallet hook, so a dialog keyed or
 * bound by it never answers another request.
 */
let lastConfirmId = 0;

/** The app's confirmation (app-confirm) the dialog shows: answer it by this `id`. */
export interface PendingConfirm {
  readonly id: number;
  readonly intent: CantonPrivySigningIntent;
}

/** The simulated Privy modal (privy-prompt): the prompt Privy would show and the bytes it would sign. */
export interface PendingApproval {
  readonly prompt: CantonPrivyApprovalPrompt;
  readonly payloadPreview: string;
}

export interface SimulatedPrivyWallet {
  /** The `user-signed` wallet the SDK's provider and onboarding take; the approval mode is set per provider. */
  readonly wallet: CantonPrivyUserSignedWallet<PrivySolanaBrowserWallet> | null;
  readonly address: string | null;
  readonly publicKeyBase64: string | null;
  readonly loading: boolean;
  /** privy-prompt: the simulated Privy modal is open. */
  readonly pendingApproval: PendingApproval | null;
  readonly approve: () => Promise<void>;
  readonly reject: () => void;
  /** app-confirm: the app's own confirmation dialog is open. */
  readonly pendingConfirm: PendingConfirm | null;
  /**
   * The dialog's answer for the confirmation it rendered, by that confirmation's `id`. An id that is not the open
   * confirmation's (one already answered, aborted or cancelled) does nothing, so a late click on a closed request never
   * answers the next one.
   */
  readonly answerConfirm: (id: number, confirmed: boolean) => void;
  /** A new key (a new simulated Privy user); closes anything pending. */
  readonly rotate: () => Promise<void>;
  /** Closes any open dialog: the Privy modal rejects, the app dialog answers false. */
  readonly cancelPending: () => void;
}

/**
 * A stand-in for the user's Privy embedded Solana wallet: a WebCrypto Ed25519 key in memory, `signMessage` shaped like
 * `useSignMessage().signMessage` from `@privy-io/react-auth/solana`, and a stand-in for Privy's modal.
 *
 * - `showWalletUIs: true` (privy-prompt) opens the simulated Privy modal; the user approves or rejects there.
 * - `showWalletUIs: false` (app-confirm) signs at once, with no UI and no check of its own, as Privy's embedded wallet
 *   does: the app's dialog, which ran before, was the only consent.
 */
export function useSimulatedPrivyWallet(options: {
  /** Called after each silent signature, so the page can show that nothing but its own dialog asked. */
  readonly onSilentSign?: () => void;
}): SimulatedPrivyWallet {
  const [wallet, setWallet] = useState<SimulatedWalletState | null>(null);
  const [loading, setLoading] = useState(true);
  const [pendingApproval, setPendingApproval] =
    useState<PendingApprovalInternal | null>(null);
  const [pendingConfirm, setPendingConfirm] =
    useState<PendingConfirmInternal | null>(null);
  const pendingRef = useRef<PendingApprovalInternal | null>(null);
  const pendingConfirmRef = useRef<PendingConfirmInternal | null>(null);
  const generationRef = useRef(0);
  const onSilentSignRef = useRef(options.onSilentSign);
  onSilentSignRef.current = options.onSilentSign;

  /**
   * Settle this confirmation (false unless the user confirmed) and close it, only while it is the open one: an answer
   * for a confirmation that already closed never reaches the next. Never throws.
   */
  const settleConfirm = useCallback(
    (pending: PendingConfirmInternal, confirmed: boolean) => {
      if (pendingConfirmRef.current !== pending) return;
      pendingConfirmRef.current = null;
      setPendingConfirm(null);
      pending.resolve(confirmed === true);
    },
    [],
  );

  const answerConfirm = useCallback(
    (id: number, confirmed: boolean) => {
      const pending = pendingConfirmRef.current;
      if (pending === null || pending.id !== id) return;
      settleConfirm(pending, confirmed);
    },
    [settleConfirm],
  );

  const cancelPending = useCallback(() => {
    const open = pendingConfirmRef.current;
    if (open) settleConfirm(open, false);
    const pending = pendingRef.current;
    if (pending) {
      pendingRef.current = null;
      setPendingApproval(null);
      pending.reject(new Error("User rejected the simulated Privy request."));
    }
  }, [settleConfirm]);

  const generateWallet = useCallback(async () => {
    const generation = ++generationRef.current;
    cancelPending();
    setLoading(true);
    const keyPair = (await globalThis.crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const rawPublicKey = new Uint8Array(
      await globalThis.crypto.subtle.exportKey("raw", keyPair.publicKey),
    );
    const publicKeyBase64 = bytesToBase64(rawPublicKey);
    if (generation !== generationRef.current) return;
    setWallet({
      keyPair,
      publicKeyBase64,
      address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
    });
    setLoading(false);
  }, [cancelPending]);

  useEffect(() => {
    void generateWallet();
    return () => {
      generationRef.current += 1;
      cancelPending();
    };
  }, [generateWallet, cancelPending]);

  // A mode change does not touch the wallet: the provider switches with setApproval, and an approval already open keeps
  // the mode it started with.

  /**
   * The app's own confirmation (app-confirm). One at a time: a second request while one is open is declined. Resolves
   * false (4001) on Cancel, abort, mode change, rotate, Reset or unmount; it never throws, which would be reported as
   * a signing failure rather than the user declining.
   */
  const confirm = useCallback(
    (
      intent: CantonPrivySigningIntent,
      { signal }: { readonly signal: AbortSignal },
    ): Promise<boolean> => {
      if (pendingConfirmRef.current || signal.aborted) {
        return Promise.resolve(false);
      }
      return new Promise<boolean>((resolve) => {
        const pending: PendingConfirmInternal = {
          id: ++lastConfirmId,
          intent,
          resolve,
        };
        pendingConfirmRef.current = pending;
        setPendingConfirm(pending);
        signal.addEventListener(
          "abort",
          () => {
            settleConfirm(pending, false);
          },
          { once: true },
        );
      });
    },
    [settleConfirm],
  );

  const userSignedWallet =
    useMemo((): CantonPrivyUserSignedWallet<PrivySolanaBrowserWallet> | null => {
      if (!wallet) return null;
      const signSilently = async (message: Uint8Array) =>
        new Uint8Array(
          await globalThis.crypto.subtle.sign(
            { name: "Ed25519" },
            wallet.keyPair.privateKey,
            toArrayBuffer(message),
          ),
        );
      return {
        kind: "user-signed",
        privyWallet: {
          address: wallet.address,
          // Simulates the Privy embedded wallet: the SDK refuses app-confirm for any other wallet (Privy signs without
          // its UI only for its embedded wallet).
          standardWallet: { name: "Privy", isPrivyWallet: true },
        },
        // The mode is chosen per provider (approval / setApproval); the app's dialog serves "auto".
        appConfirm: confirm,
        async signMessage(input) {
          const uiOptions = input.options.uiOptions;
          if (!uiOptions.showWalletUIs) {
            // As Privy: no UI and no check of its own. The app's dialog, before this, was the only consent.
            const signature = await signSilently(input.message);
            onSilentSignRef.current?.();
            return { signature };
          }
          if (pendingRef.current) {
            throw new Error("Another approval request is already open.");
          }
          return new Promise<{ readonly signature: Uint8Array }>(
            (resolve, reject) => {
              const next: PendingApprovalInternal = {
                prompt: uiOptions,
                message: new Uint8Array(input.message),
                resolve,
                reject,
              };
              pendingRef.current = next;
              setPendingApproval(next);
            },
          );
        },
      };
    }, [wallet, confirm]);

  const approve = useCallback(async () => {
    const pending = pendingRef.current;
    if (!pending || !wallet) return;
    try {
      const signature = new Uint8Array(
        await globalThis.crypto.subtle.sign(
          { name: "Ed25519" },
          wallet.keyPair.privateKey,
          toArrayBuffer(pending.message),
        ),
      );
      pending.resolve({ signature });
    } catch (cause) {
      pending.reject(
        cause instanceof Error ? cause : new Error("Browser signing failed."),
      );
    } finally {
      pendingRef.current = null;
      setPendingApproval(null);
    }
  }, [wallet]);

  const reject = useCallback(() => {
    const pending = pendingRef.current;
    if (!pending) return;
    pendingRef.current = null;
    setPendingApproval(null);
    pending.reject(new Error("User rejected the simulated Privy request."));
  }, []);

  return {
    wallet: userSignedWallet,
    address: wallet?.address ?? null,
    publicKeyBase64: wallet?.publicKeyBase64 ?? null,
    loading,
    pendingApproval: pendingApproval
      ? {
          prompt: pendingApproval.prompt,
          payloadPreview: toHex(pendingApproval.message).slice(0, 96),
        }
      : null,
    approve,
    reject,
    pendingConfirm: pendingConfirm
      ? { id: pendingConfirm.id, intent: pendingConfirm.intent }
      : null,
    answerConfirm,
    rotate: generateWallet,
    cancelPending,
  };
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}
