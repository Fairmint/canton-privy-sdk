import {
  generateKeyPairSync,
  randomUUID,
  sign,
  type KeyObject,
} from "node:crypto";

import {
  deriveCantonPrivyStableId,
  ed25519PublicKeyBase64ToSolanaAddress,
  ed25519PublicKeyBase64ToStellarAddress,
  normalizeEd25519PublicKeyForCanton,
} from "@fairmint/canton-privy-sdk";
import type {
  NonEmptyStrings,
  PrivyManagedAuthorizationKeyRef,
  PrivyManagedWalletRecord,
  PrivyManagedWalletAdapter,
} from "@fairmint/canton-privy-sdk/server";

interface StoredManagedWallet {
  readonly wallet: PrivyManagedWalletRecord;
  readonly privateKey: KeyObject;
  readonly authorizationKeyRef: string;
}

export class InMemoryAuthorizationKeyStore {
  #authorizationKey: PrivyManagedAuthorizationKeyRef | null = null;

  get(): PrivyManagedAuthorizationKeyRef {
    if (this.#authorizationKey) return this.#authorizationKey;
    const { publicKey } = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    this.#authorizationKey = {
      keyRef: `memory://local-demo-stage/${randomUUID()}`,
      publicKeyDerBase64: publicKey
        .export({ type: "spki", format: "der" })
        .toString("base64"),
    };
    return this.#authorizationKey;
  }

  reset(): void {
    this.#authorizationKey = null;
  }
}

export class InMemoryPrivyAdapter implements PrivyManagedWalletAdapter {
  readonly #authorizationKeys: InMemoryAuthorizationKeyStore;
  readonly #walletsByExternalId = new Map<string, StoredManagedWallet>();
  readonly #walletsById = new Map<string, StoredManagedWallet>();
  readonly #walletCreates = new Map<
    string,
    { readonly externalId: string; readonly identity: string }
  >();
  readonly #signatures = new Map<
    string,
    { readonly identity: string; readonly signatureHex: string }
  >();

  constructor(authorizationKeys: InMemoryAuthorizationKeyStore) {
    this.#authorizationKeys = authorizationKeys;
  }

  async findWalletByExternalIds(input: {
    readonly externalIds: NonEmptyStrings;
    readonly chainType: "solana" | "stellar";
  }): Promise<PrivyManagedWalletRecord | null> {
    for (const externalId of input.externalIds) {
      const stored = this.#walletsByExternalId.get(externalId);
      if (stored?.wallet.chainType === input.chainType) return stored.wallet;
    }
    return null;
  }

  async createWallet(input: {
    readonly externalId: string;
    readonly chainType: "solana" | "stellar";
    readonly displayName: string;
    readonly ownerAuthorizationPublicKeyDerBase64: string;
    readonly policyIds: NonEmptyStrings;
    readonly idempotencyKey: string;
  }): Promise<PrivyManagedWalletRecord> {
    const createIdentity = JSON.stringify(input);
    const priorCreate = this.#walletCreates.get(input.idempotencyKey);
    if (priorCreate) {
      const prior = this.#walletsByExternalId.get(priorCreate.externalId);
      if (!prior || priorCreate.identity !== createIdentity) {
        throw new Error("Managed wallet idempotency conflict.");
      }
      return prior.wallet;
    }
    const existing = this.#walletsByExternalId.get(input.externalId);
    if (existing) {
      if (
        existing.wallet.chainType !== input.chainType ||
        existing.wallet.ownerAuthorizationPublicKeyDerBase64 !==
          input.ownerAuthorizationPublicKeyDerBase64 ||
        !sameStrings(existing.wallet.policyIds, input.policyIds)
      ) {
        throw new Error("Managed wallet metadata conflict.");
      }
      this.#walletCreates.set(input.idempotencyKey, {
        externalId: input.externalId,
        identity: createIdentity,
      });
      return existing.wallet;
    }

    const authorizationKey = this.#authorizationKeys.get();
    if (
      authorizationKey.publicKeyDerBase64 !==
      input.ownerAuthorizationPublicKeyDerBase64
    ) {
      throw new Error("The managed wallet owner key is not registered.");
    }
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicKeyBase64 = publicKey
      .export({ type: "spki", format: "der" })
      .toString("base64");
    const wallet: PrivyManagedWalletRecord = {
      walletId: deriveCantonPrivyStableId("memory_wallet", [
        input.externalId,
        publicKeyBase64,
      ]),
      externalId: input.externalId,
      chainType: input.chainType,
      address:
        input.chainType === "solana"
          ? ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64)
          : ed25519PublicKeyBase64ToStellarAddress(publicKeyBase64),
      publicKeyBase64,
      ownerAuthorizationPublicKeyDerBase64:
        input.ownerAuthorizationPublicKeyDerBase64,
      policyIds: [...input.policyIds] as NonEmptyStrings,
    };
    const stored = {
      wallet,
      privateKey,
      authorizationKeyRef: authorizationKey.keyRef,
    };
    this.#walletsByExternalId.set(input.externalId, stored);
    this.#walletsById.set(wallet.walletId, stored);
    this.#walletCreates.set(input.idempotencyKey, {
      externalId: input.externalId,
      identity: createIdentity,
    });
    return wallet;
  }

  async rawSign(input: {
    readonly walletId: string;
    readonly authorizationKeyRef: string;
    readonly payloadHex: string;
    readonly idempotencyKey: string;
    readonly expiresAt: string;
  }): Promise<{ readonly signatureHex: string }> {
    const identity = JSON.stringify(input);
    const existing = this.#signatures.get(input.idempotencyKey);
    if (existing) {
      if (existing.identity !== identity) {
        throw new Error("Managed signing idempotency conflict.");
      }
      return { signatureHex: existing.signatureHex };
    }
    const stored = this.#walletsById.get(input.walletId);
    if (!stored) throw new Error("The in-memory managed wallet was not found.");
    if (stored.authorizationKeyRef !== input.authorizationKeyRef) {
      throw new Error(
        "The authorization key does not own this in-memory managed wallet.",
      );
    }
    const signatureHex = sign(
      null,
      Buffer.from(input.payloadHex, "hex"),
      stored.privateKey,
    ).toString("hex");
    this.#signatures.set(input.idempotencyKey, { identity, signatureHex });
    return { signatureHex };
  }

  /** Whether `publicKeyBase64` (raw or DER) is one of these managed wallets' keys. */
  hasWalletKey(publicKeyBase64: string): boolean {
    const key = normalizeEd25519PublicKeyForCanton(publicKeyBase64);
    for (const { wallet } of this.#walletsById.values()) {
      if (normalizeEd25519PublicKeyForCanton(wallet.publicKeyBase64) === key) {
        return true;
      }
    }
    return false;
  }

  reset(): void {
    this.#walletsByExternalId.clear();
    this.#walletsById.clear();
    this.#walletCreates.clear();
    this.#signatures.clear();
  }
}

function sameStrings(
  left: readonly string[],
  right: readonly string[],
): boolean {
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}
