import {
  generateKeyPairSync,
  randomUUID,
  sign,
  type KeyObject,
} from "node:crypto";

import { deriveCantonPrivyStableId } from "@fairmint/canton-privy-sdk";
import {
  fingerprintEd25519PublicKey,
  normalizeEd25519PublicKeyForCanton,
} from "@fairmint/canton-protocol/party";
import type {
  PrivyAuthorizationKeyRef,
  PrivyServerWalletRecord,
  CantonPrivyServerWalletAdapter,
} from "@fairmint/canton-privy-sdk/server";

/** A non-empty list of strings (Privy policy IDs). */
type NonEmptyStrings = readonly [string, ...string[]];

interface StoredManagedWallet {
  readonly wallet: PrivyServerWalletRecord;
  readonly privateKey: KeyObject;
  readonly authorizationKeyRef: string;
}

export class InMemoryAuthorizationKeyStore {
  #authorizationKey: PrivyAuthorizationKeyRef | null = null;

  get(): PrivyAuthorizationKeyRef {
    if (this.#authorizationKey) return this.#authorizationKey;
    const { publicKey } = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    this.#authorizationKey = {
      keyRef: `memory://local-demo-stage/${randomUUID()}`,
      publicKeyDer: publicKey
        .export({ type: "spki", format: "der" })
        .toString("base64"),
    };
    return this.#authorizationKey;
  }

  reset(): void {
    this.#authorizationKey = null;
  }
}

export class InMemoryPrivyAdapter implements CantonPrivyServerWalletAdapter {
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

  /** The app's authorization key, as `privyServerWallets(client, { authorizationKey })` names it to the server. */
  async appAuthorizationKey(): Promise<PrivyAuthorizationKeyRef> {
    return this.#authorizationKeys.get();
  }

  async findWalletByExternalId(input: {
    readonly externalId: string;
  }): Promise<PrivyServerWalletRecord | null> {
    return this.#walletsByExternalId.get(input.externalId)?.wallet ?? null;
  }

  async createWallet(input: {
    readonly externalId: string;
    readonly displayName: string;
    readonly ownerAuthorizationPublicKeyDer: string;
    readonly policyIds: NonEmptyStrings;
    readonly idempotencyKey: string;
  }): Promise<PrivyServerWalletRecord> {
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
        existing.wallet.ownerAuthorizationPublicKeyDer !==
          input.ownerAuthorizationPublicKeyDer ||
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
      authorizationKey.publicKeyDer !== input.ownerAuthorizationPublicKeyDer
    ) {
      throw new Error("The managed wallet owner key is not registered.");
    }
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicKeyDer = publicKey
      .export({ type: "spki", format: "der" })
      .toString("base64");
    const wallet: PrivyServerWalletRecord = {
      walletId: deriveCantonPrivyStableId("memory_wallet", [
        input.externalId,
        publicKeyDer,
      ]),
      externalId: input.externalId,
      // Privy's canton address: the key's Canton fingerprint.
      address: fingerprintEd25519PublicKey(publicKeyDer),
      publicKeyDer,
      ownerAuthorizationPublicKeyDer: input.ownerAuthorizationPublicKeyDer,
      // Privy's additional_signers: a wallet this adapter creates has none.
      additionalSignerIds: [],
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
    readonly expiresAtMs: number;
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

  /** Whether `publicKeyDer` (raw or DER) is one of these managed wallets' keys. */
  hasWalletKey(publicKeyDer: string): boolean {
    const key = normalizeEd25519PublicKeyForCanton(publicKeyDer);
    for (const { wallet } of this.#walletsById.values()) {
      if (normalizeEd25519PublicKeyForCanton(wallet.publicKeyDer) === key) {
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
