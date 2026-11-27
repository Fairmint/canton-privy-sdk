import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  bytesToBase64,
  type CantonPrivySigningIntent,
} from "@fairmint/canton-privy-sdk";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import type {
  CantonPrivyUserSignedWallet,
  PrivyCantonBrowserWallet,
} from "@fairmint/canton-privy-sdk/browser";

interface SimulatedWalletState {
  readonly keyPair: CryptoKeyPair;
  /** Privy's `canton` address: the key's Canton fingerprint. */
  readonly address: string;
  /** Privy's `canton` public key: hex, `00` and the 32-byte key. */
  readonly publicKey: string;
  readonly publicKeyBase64: string;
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

/** The app's confirmation the dialog shows: answer it by this `id`. */
export interface PendingConfirm {
  readonly id: number;
  readonly intent: CantonPrivySigningIntent;
}

export interface SimulatedPrivyWallet {
  /** The `user-signed` wallet the SDK's provider and onboarding take. */
  readonly wallet: CantonPrivyUserSignedWallet<PrivyCantonBrowserWallet> | null;
  readonly address: string | null;
  readonly publicKeyBase64: string | null;
  readonly loading: boolean;
  /** The app's own confirmation dialog is open: the only consent, since Privy shows none for a raw-hash signature. */
  readonly pendingConfirm: PendingConfirm | null;
  /**
   * The dialog's answer for the confirmation it rendered, by that confirmation's `id`. An id that is not the open
   * confirmation's (one already answered, aborted or cancelled) does nothing, so a late click on a closed request never
   * answers the next one.
   */
  readonly answerConfirm: (id: number, confirmed: boolean) => void;
  /** A new key (a new simulated Privy user); closes anything pending. */
  readonly rotate: () => Promise<void>;
  /** Closes the open dialog: it answers false. */
  readonly cancelPending: () => void;
}

/**
 * A stand-in for the user's Privy `canton` embedded wallet: a WebCrypto Ed25519 key in memory, listed as Privy lists it
 * in `user.linkedAccounts` (its address is the key's Canton fingerprint, its public key `00` and the raw key in hex),
 * and `signRawHash` shaped like `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains`: it signs at
 * once, with no UI and no check of its own, as Privy does. The app's dialog, which ran before, was the only consent.
 */
export function useSimulatedPrivyWallet(options: {
  /** Called after each silent signature, so the page can show that nothing but its own dialog asked. */
  readonly onSilentSign?: () => void;
}): SimulatedPrivyWallet {
  const [wallet, setWallet] = useState<SimulatedWalletState | null>(null);
  const [loading, setLoading] = useState(true);
  const [pendingConfirm, setPendingConfirm] =
    useState<PendingConfirmInternal | null>(null);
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
      address: fingerprintEd25519PublicKey(publicKeyBase64),
      publicKey: `00${toHex(rawPublicKey)}`,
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

  /**
   * The app's own confirmation. One at a time: a second request while one is open is declined. Resolves
   * false (4001) on Cancel, abort, rotate, Reset or unmount; it never throws, which would be reported as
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
    useMemo((): CantonPrivyUserSignedWallet<PrivyCantonBrowserWallet> | null => {
      if (!wallet) return null;
      return {
        kind: "user-signed",
        // As usePrivy().user.linkedAccounts lists Privy's canton embedded wallet.
        privyWallet: {
          address: wallet.address,
          publicKey: wallet.publicKey,
          chainType: "canton",
          walletClientType: "privy",
        },
        appConfirm: confirm,
        async signRawHash(input) {
          // As Privy: no UI and no check of its own. The app's dialog, before this, was the only consent.
          const signature = new Uint8Array(
            await globalThis.crypto.subtle.sign(
              { name: "Ed25519" },
              wallet.keyPair.privateKey,
              toArrayBuffer(fromHex(input.hash.slice(2))),
            ),
          );
          onSilentSignRef.current?.();
          return { signature: `0x${toHex(signature)}` };
        },
      };
    }, [wallet, confirm]);

  return {
    wallet: userSignedWallet,
    address: wallet?.address ?? null,
    publicKeyBase64: wallet?.publicKeyBase64 ?? null,
    loading,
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

function fromHex(hex: string): Uint8Array {
  return Uint8Array.from({ length: hex.length / 2 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16),
  );
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}
