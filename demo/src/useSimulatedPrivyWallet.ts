import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { bytesToBase64 } from "./base64.js";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import type { CantonPrivyUserWallet } from "@fairmint/canton-privy-sdk/browser";

import type { PagePrivyWallet, PrivyWalletOptions } from "./privyWallet";
import { useAppConfirm } from "./useAppConfirm";

interface SimulatedWalletState {
  readonly keyPair: CryptoKeyPair;
  /** Privy's `canton` address: the key's Canton fingerprint. */
  readonly address: string;
  /** Privy's `canton` public key: hex, `00` and the 32-byte key. */
  readonly publicKey: string;
  readonly publicKeyDer: string;
}

/**
 * A stand-in for the user's Privy `canton` embedded wallet: a WebCrypto Ed25519 key in memory, listed as Privy lists it
 * in `user.linkedAccounts` (its address is the key's Canton fingerprint, its public key `00` and the raw key in hex),
 * and `signRawHash` shaped like `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains`: it signs at
 * once, with no UI and no check of its own, as Privy does. The app's dialog, which ran before, was the only consent.
 * `useLivePrivyWallet` is the same with real Privy.
 */
export function useSimulatedPrivyWallet(
  options: PrivyWalletOptions,
): PagePrivyWallet {
  const [wallet, setWallet] = useState<SimulatedWalletState | null>(null);
  const [loading, setLoading] = useState(true);
  const { confirm, cancelPending, ...dialog } = useAppConfirm();
  const generationRef = useRef(0);
  const onSilentSignRef = useRef(options.onSilentSign);
  onSilentSignRef.current = options.onSilentSign;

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
    const publicKeyDer = bytesToBase64(rawPublicKey);
    if (generation !== generationRef.current) return;
    setWallet({
      keyPair,
      publicKeyDer,
      address: fingerprintEd25519PublicKey(publicKeyDer),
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

  const userWallet = useMemo((): CantonPrivyUserWallet | null => {
    if (!wallet) return null;
    return {
      kind: "user",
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
    wallet: userWallet,
    address: wallet?.address ?? null,
    publicKeyDer: wallet?.publicKeyDer ?? null,
    status: loading ? "Generating in-memory key…" : null,
    account: null,
    ...dialog,
    cancelPending,
    rotate: generateWallet,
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
