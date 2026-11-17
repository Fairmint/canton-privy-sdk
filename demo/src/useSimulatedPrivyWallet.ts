import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  bytesToBase64,
  describeCantonPrivySigningIntent,
  ed25519PublicKeyBase64ToSolanaAddress,
  type CantonPrivyApprovalPrompt,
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

export interface PendingApproval {
  readonly prompt: CantonPrivyApprovalPrompt;
  readonly payloadPreview: string;
}

export interface SimulatedPrivyWallet {
  /** The `user-signed` wallet the SDK's provider and onboarding take. */
  readonly wallet: CantonPrivyUserSignedWallet<PrivySolanaBrowserWallet> | null;
  readonly address: string | null;
  readonly publicKeyBase64: string | null;
  readonly loading: boolean;
  readonly pendingApproval: PendingApproval | null;
  readonly approve: () => Promise<void>;
  readonly reject: () => void;
  readonly rotate: () => Promise<void>;
}

export function useSimulatedPrivyWallet(): SimulatedPrivyWallet {
  const [wallet, setWallet] = useState<SimulatedWalletState | null>(null);
  const [loading, setLoading] = useState(true);
  const [pendingApproval, setPendingApproval] =
    useState<PendingApprovalInternal | null>(null);
  const pendingRef = useRef<PendingApprovalInternal | null>(null);
  const generationRef = useRef(0);

  const generateWallet = useCallback(async () => {
    const generation = ++generationRef.current;
    pendingRef.current?.reject(new Error("Signing cancelled during reset."));
    pendingRef.current = null;
    setPendingApproval(null);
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
  }, []);

  useEffect(() => {
    void generateWallet();
    return () => {
      generationRef.current += 1;
      pendingRef.current?.reject(new Error("Signing cancelled."));
      pendingRef.current = null;
    };
  }, [generateWallet]);

  const userSignedWallet =
    useMemo((): CantonPrivyUserSignedWallet<PrivySolanaBrowserWallet> | null => {
      if (!wallet) return null;
      return {
        kind: "user-signed",
        privyWallet: {
          address: wallet.address,
          standardWallet: { name: "In-memory Privy stand-in" },
        },
        // Privy's own modal (here, the simulated one) shows what the backend prepared: a party topology, a note or a
        // message.
        approval: {
          mode: "privy-prompt",
          prompt: describeCantonPrivySigningIntent,
        },
        async signMessage(input) {
          if (pendingRef.current) {
            throw new Error("Another approval request is already open.");
          }
          const uiOptions = input.options.uiOptions;
          if (!uiOptions.showWalletUIs) {
            throw new Error(
              "The simulated wallet always shows its approval UI.",
            );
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
    }, [wallet]);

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
    rotate: generateWallet,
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
