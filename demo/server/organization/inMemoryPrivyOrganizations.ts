/**
 * Privy's organization wallet API, in memory: key quorums of users, `canton` wallets those quorums own, and intents
 * (raw-sign and key-quorum updates) that execute once enough members approved them. It stands in for
 * `@fairmint/canton-privy-sdk/privy-node`'s adapter over `@privy-io/node`, so the organization examples run with no
 * Privy app. Nothing here is Privy's code; it only answers as Privy's API does.
 *
 * Server only (node:crypto).
 */
import {
  generateKeyPairSync,
  randomUUID,
  sign,
  type KeyObject,
} from "node:crypto";

import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import type {
  PrivyAuthorizationKeyRef,
  PrivyIntentApproval,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyKeyQuorumOwner,
  PrivyListedIntentType,
  CantonPrivyServerWalletAdapter,
  PrivyServerWalletRecord,
} from "@fairmint/canton-privy-sdk/server";

import { InMemoryAuthorizationKeyStore } from "../inMemoryPrivy.js";

/** A non-empty list of strings (Privy policy IDs). */
type NonEmptyStrings = readonly [string, ...string[]];

interface StoredQuorum {
  threshold: number;
  userIds: readonly string[];
}

interface StoredWallet {
  readonly record: Omit<PrivyServerWalletRecord, "ownerKeyQuorum">;
  readonly ownerKeyQuorumId: string;
  readonly privateKey: KeyObject;
}

interface StoredIntent {
  readonly intentId: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  status: PrivyIntentStatus;
  /** The quorum whose members approve it: the wallet's owner, or the quorum being updated. */
  readonly keyQuorumId: string;
  readonly signers: Set<string>;
  readonly action:
    | {
        readonly type: "RAW_SIGN";
        readonly walletId: string;
        readonly hashHex: string;
        signatureHex?: string;
      }
    | {
        readonly type: "KEY_QUORUM";
        readonly update: StoredQuorum;
        executedAtMs?: number;
      };
}

/**
 * One in-memory Privy app. `signIn` stands in for a member signing in with Privy: it returns the access token the
 * member's approval carries. `createKeyQuorum` stands in for `createPrivyNodeOrganizationQuorum`.
 */
export class InMemoryPrivyOrganizations implements CantonPrivyServerWalletAdapter {
  readonly #now: () => number;
  readonly #quorums = new Map<string, StoredQuorum>();
  readonly #wallets = new Map<string, StoredWallet>();
  readonly #intents = new Map<string, StoredIntent>();
  /** Access token to Privy user ID. */
  readonly #sessions = new Map<string, string>();
  /** The app's authorization key, as `privyServerWallets(client, { authorizationKey })` holds it. */
  readonly #appKey = new InMemoryAuthorizationKeyStore().get();

  constructor(options: { readonly now?: () => number } = {}) {
    this.#now = options.now ?? Date.now;
  }

  /** The app's authorization key, as `privyServerWallets` names it to the server. */
  async appAuthorizationKey(): Promise<PrivyAuthorizationKeyRef> {
    return this.#appKey;
  }

  /** A member signs in: their Privy access token, which only they hold. */
  signIn(userId: string): string {
    const token = `demo-access-token.${randomUUID()}`;
    this.#sessions.set(token, userId);
    return token;
  }

  /**
   * Creates a key quorum of users and the `canton` policy it owns. A real app calls
   * `createPrivyNodeOrganizationQuorum` from `@fairmint/canton-privy-sdk/privy-node`, which answers the same shape.
   */
  createKeyQuorum(input: {
    readonly userIds: readonly string[];
    readonly threshold: number;
  }): { readonly keyQuorum: PrivyKeyQuorumOwner; readonly policyId: string } {
    const keyQuorumId = `kq-${randomUUID()}`;
    this.#quorums.set(keyQuorumId, {
      threshold: input.threshold,
      userIds: [...input.userIds],
    });
    return {
      keyQuorum: this.#owner(keyQuorumId),
      policyId: `policy-${keyQuorumId}`,
    };
  }

  async findWalletByExternalId(input: {
    readonly externalId: string;
  }): Promise<PrivyServerWalletRecord | null> {
    for (const wallet of this.#wallets.values()) {
      if (wallet.record.externalId === input.externalId) {
        return this.#record(wallet);
      }
    }
    return null;
  }

  async createWallet(): Promise<PrivyServerWalletRecord> {
    throw new Error("This in-memory Privy serves organization wallets only.");
  }

  async createKeyQuorumWallet(input: {
    readonly externalId: string;
    readonly displayName: string;
    readonly ownerKeyQuorumId: string;
    readonly additionalSignerIds: readonly string[];
    readonly policyIds: NonEmptyStrings;
    readonly idempotencyKey: string;
  }): Promise<PrivyServerWalletRecord> {
    const existing = await this.findWalletByExternalId(input);
    if (existing) return existing;
    if (!this.#quorums.has(input.ownerKeyQuorumId)) {
      throw new Error("404 key quorum not found");
    }
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicKeyDer = publicKey
      .export({ type: "spki", format: "der" })
      .toString("base64");
    const stored: StoredWallet = {
      record: {
        walletId: `wallet-${randomUUID()}`,
        externalId: input.externalId,
        // Privy's canton address: the key's Canton fingerprint.
        address: fingerprintEd25519PublicKey(publicKeyDer),
        publicKeyDer,
        additionalSignerIds: [...input.additionalSignerIds],
        policyIds: [...input.policyIds] as NonEmptyStrings,
      },
      ownerKeyQuorumId: input.ownerKeyQuorumId,
      privateKey,
    };
    this.#wallets.set(stored.record.walletId, stored);
    return this.#record(stored);
  }

  /** Synchronous quorum signing: the access tokens must meet the owner quorum's threshold now. */
  async rawSign(input: {
    readonly walletId: string;
    readonly payloadHex: string;
    readonly quorum?: {
      readonly authorizationKeyRefs: readonly string[];
      readonly userJwts: readonly string[];
    };
  }): Promise<{ readonly signatureHex: string }> {
    const wallet = this.#wallet(input.walletId);
    const quorum = this.#quorum(wallet.ownerKeyQuorumId);
    const approvers = new Set(
      (input.quorum?.userJwts ?? [])
        .map((jwt) => this.#sessions.get(jwt))
        .filter(
          (userId): userId is string =>
            userId !== undefined && quorum.userIds.includes(userId),
        ),
    );
    if (approvers.size < quorum.threshold) {
      throw new Error("401 insufficient authorization signatures");
    }
    return { signatureHex: this.#sign(wallet, input.payloadHex) };
  }

  async createRawSignIntent(input: {
    readonly walletId: string;
    readonly payloadHex: string;
    readonly expiresAtMs: number;
  }): Promise<PrivyIntentRecord> {
    const wallet = this.#wallet(input.walletId);
    return this.#view(
      this.#open(wallet.ownerKeyQuorumId, input.expiresAtMs, {
        type: "RAW_SIGN",
        walletId: input.walletId,
        hashHex: `0x${input.payloadHex}`,
      }),
    );
  }

  async createKeyQuorumUpdateIntent(input: {
    readonly keyQuorumId: string;
    readonly threshold: number;
    readonly userIds: readonly string[];
    readonly authorizationPublicKeysDer: readonly string[];
    readonly expiresAtMs: number;
  }): Promise<PrivyIntentRecord> {
    this.#quorum(input.keyQuorumId);
    if (input.authorizationPublicKeysDer.length > 0) {
      throw new Error("The demo's quorums have users only.");
    }
    return this.#view(
      this.#open(input.keyQuorumId, input.expiresAtMs, {
        type: "KEY_QUORUM",
        update: { threshold: input.threshold, userIds: [...input.userIds] },
      }),
    );
  }

  async getIntent(input: {
    readonly intentId: string;
  }): Promise<PrivyIntentRecord> {
    return this.#view(this.#intent(input.intentId));
  }

  /** One member's approval: Privy checks the token is a member's of the quorum the intent needs. */
  async authorizeIntent(input: {
    readonly intentId: string;
    readonly authorizationKeyRef?: string;
    readonly userJwt?: string;
  }): Promise<PrivyIntentRecord> {
    const intent = this.#intent(input.intentId);
    this.#expire(intent);
    if (intent.status !== "pending") throw new Error("409 intent not pending");
    const userId =
      input.userJwt !== undefined
        ? this.#sessions.get(input.userJwt)
        : undefined;
    const quorum = this.#quorum(intent.keyQuorumId);
    if (userId === undefined || !quorum.userIds.includes(userId)) {
      throw new Error("401 not a member of the key quorum");
    }
    intent.signers.add(userId);
    if (intent.signers.size >= quorum.threshold) this.#execute(intent);
    return this.#view(intent);
  }

  async rejectIntent(input: {
    readonly intentId: string;
  }): Promise<PrivyIntentRecord> {
    const intent = this.#intent(input.intentId);
    this.#expire(intent);
    if (intent.status === "pending") intent.status = "rejected";
    return this.#view(intent);
  }

  async listIntents(input: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: PrivyListedIntentType;
  }): Promise<readonly PrivyIntentRecord[]> {
    return [...this.#intents.values()]
      .map((intent) => this.#view(intent))
      .filter(
        (record) =>
          (record.intentType === "RAW_SIGN"
            ? record.walletId
            : record.intentType === "KEY_QUORUM"
              ? record.keyQuorumId
              : record.resourceId) === input.resourceId &&
          (input.status === undefined || record.status === input.status) &&
          (input.intentType === undefined ||
            record.intentType === input.intentType),
      );
  }

  #open(
    keyQuorumId: string,
    expiresAtMs: number,
    action: StoredIntent["action"],
  ): StoredIntent {
    const intent: StoredIntent = {
      intentId: `intent-${randomUUID()}`,
      createdAtMs: this.#now(),
      expiresAtMs,
      status: "pending",
      keyQuorumId,
      signers: new Set(),
      action,
    };
    this.#intents.set(intent.intentId, intent);
    return intent;
  }

  /** The threshold was met: Privy signs the hash, or applies the quorum update. */
  #execute(intent: StoredIntent): void {
    intent.status = "executed";
    const { action } = intent;
    if (action.type === "RAW_SIGN") {
      action.signatureHex = this.#sign(
        this.#wallet(action.walletId),
        action.hashHex.slice(2),
      );
    } else {
      this.#quorums.set(intent.keyQuorumId, { ...action.update });
      action.executedAtMs = this.#now();
    }
  }

  #view(intent: StoredIntent): PrivyIntentRecord {
    this.#expire(intent);
    const quorum = this.#quorum(intent.keyQuorumId);
    const approvals: readonly PrivyIntentApproval[] = [
      // As the /privy-node adapter reads Privy on DevNet: one entry for the owner quorum, no quorum ID, and the
      // members' user IDs without did:privy: (the quorum's own user IDs carry it; the SDK compares both as one).
      {
        threshold: quorum.threshold,
        approved: intent.signers.size,
        signedUserIds: [...intent.signers].map((userId) =>
          userId.replace(/^did:privy:/u, ""),
        ),
        signedAuthorizationPublicKeysDer: [],
      },
    ];
    const common = {
      intentId: intent.intentId,
      status: intent.status,
      expiresAtMs: intent.expiresAtMs,
      createdAtMs: intent.createdAtMs,
      approvals,
    };
    const { action } = intent;
    if (action.type === "RAW_SIGN") {
      return {
        ...common,
        intentType: "RAW_SIGN",
        walletId: action.walletId,
        hashHex: action.hashHex,
        ...(action.signatureHex !== undefined
          ? { signatureHex: action.signatureHex }
          : {}),
      };
    }
    return {
      ...common,
      intentType: "KEY_QUORUM",
      keyQuorumId: intent.keyQuorumId,
      update: {
        threshold: action.update.threshold,
        userIds: [...action.update.userIds],
        authorizationPublicKeysDer: [],
        nestedKeyQuorumIds: [],
      },
      ...(action.executedAtMs !== undefined
        ? { actionStatusCode: 200, executedAtMs: action.executedAtMs }
        : {}),
    };
  }

  #expire(intent: StoredIntent): void {
    if (intent.status === "pending" && this.#now() >= intent.expiresAtMs) {
      intent.status = "expired";
    }
  }

  #sign(wallet: StoredWallet, payloadHex: string): string {
    const signature = sign(
      null,
      Buffer.from(payloadHex, "hex"),
      wallet.privateKey,
    );
    return `0x${signature.toString("hex")}`;
  }

  #record(wallet: StoredWallet): PrivyServerWalletRecord {
    return {
      ...wallet.record,
      ownerKeyQuorum: {
        ...this.#owner(wallet.ownerKeyQuorumId),
        nestedKeyQuorumIds: [],
      },
    };
  }

  #owner(keyQuorumId: string): PrivyKeyQuorumOwner {
    const quorum = this.#quorum(keyQuorumId);
    return {
      keyQuorumId,
      threshold: quorum.threshold,
      userIds: [...quorum.userIds],
      authorizationPublicKeysDer: [],
    };
  }

  #quorum(keyQuorumId: string): StoredQuorum {
    const quorum = this.#quorums.get(keyQuorumId);
    if (!quorum) throw new Error("404 key quorum not found");
    return quorum;
  }

  #wallet(walletId: string): StoredWallet {
    const wallet = this.#wallets.get(walletId);
    if (!wallet) throw new Error("404 wallet not found");
    return wallet;
  }

  #intent(intentId: string): StoredIntent {
    const intent = this.#intents.get(intentId);
    if (!intent) throw new Error("404 intent not found");
    return intent;
  }
}
