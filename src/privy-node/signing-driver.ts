/**
 * `privySigningDriverMethods`: the nine methods a Canton Wallet Gateway signing driver implements
 * (`@canton-network/core-signing-lib`'s `Methods`), structurally, over Privy `canton` wallets. No Digital Asset package
 * is imported: a driver package wraps these in its `SigningDriverInterface` (`partyMode: EXTERNAL`,
 * `controller: ({ sub }) => privySigningDriverMethods({ ..., userId: <an ID derived from the whole sub> })`).
 *
 * `userId` is read as a Privy user ID: `did:privy:alice` and `alice` are one user, with one set of keys. A gateway whose
 * subjects are not all Privy user IDs passes an ID derived from the exact subject (the Wallet Gateway driver uses a
 * fixed prefix and the subject's SHA-256), never the raw subject.
 *
 * Every signature follows the external signer rule (`createPrivyCantonSigner`): the gateway hands only `tx` and
 * `txHash`, so the driver recomputes the hash from `tx` (a topology's multi-hash when `extraParams.txPurpose` is
 * `"topology"`, `tx` then being `base64(JSON.stringify(topologyTransactions))`), binds a transaction to exactly the
 * key's party and a topology to the configured participant, reads the commands from the bytes, asks the policy, signs
 * and verifies. A hash it cannot recompute is refused, never signed blind.
 */

import { decodePartyToParticipantTransaction } from "@fairmint/canton-protocol/topology";
import { CantonPrivyError } from "../core/errors.js";
import { base64ToBytes } from "../core/encoding.js";
import {
  canonicalPrivyUserId,
  deriveCantonPrivyStableId,
  privyCantonPublicKeyToDer,
} from "../core/privy-keys.js";
import { isRecord } from "../internal/cip103.js";
import {
  cantonPublicKeyOf,
  isHashingScheme,
  type CantonPrivyPendingSignature,
  type CantonPrivyQuorumSigner,
  type CantonPrivySigner,
} from "../internal/external-signer.js";
import {
  createPrivyQuorumWalletSigner,
  createPrivyWalletSigner,
  readSignerPolicy,
  signerWalletKind,
  type CantonPrivySignerPolicy,
} from "../server/managed/signer.js";
import type {
  CantonPrivyServerWalletAdapter,
  PrivyPolicyIds,
  PrivyAuthorizationKeyRef,
  PrivyServerWalletRecord,
} from "../server/managed/types.js";
import type { CantonPrivyAuthorizationKey } from "./authorization-key.js";
import type { PrivyNodeClient } from "./client.js";
import { p256PublicKeyDer } from "./key-quorum.js";
import { privyFailure } from "./records.js";
import { appKeyOf, readParticipantId } from "./signer.js";
import { privyServerWallets } from "./wallet-adapter.js";

/** A driver's policy: a signer policy whose `privyPolicyIds` every key it creates gets (and every key must carry). */
export interface PrivySigningDriverPolicy extends CantonPrivySignerPolicy {
  /** The Privy policy IDs, exactly: at least one. */
  readonly privyPolicyIds: PrivyPolicyIds;
}

/** {@link privySigningDriverMethods}'s options. */
export interface PrivySigningDriverOptions {
  /** The gateway's `PrivyClient`. */
  readonly client: PrivyNodeClient;
  /** The gateway's authorization key: it owns every key the driver creates. */
  readonly authorizationKey: CantonPrivyAuthorizationKey;
  /** Asked before every signature the gateway requests. */
  readonly policy: PrivySigningDriverPolicy;
  /** The participant the gateway's parties are hosted on (`name::1220…`): every topology must be hosted there alone. */
  readonly participantId: string;
  /**
   * The gateway user: the driver reaches only this user's keys. Read as a Privy user ID (`did:privy:` is dropped), so
   * pass an ID derived from the exact subject when the gateway's subjects are not all Privy user IDs.
   */
  readonly userId: string;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/** core-signing-lib's `KeyIdentifier`: a public key (raw or DER base64), a key ID (Privy's wallet ID), or both. */
export interface PrivyDriverKeyIdentifier {
  readonly publicKey?: string;
  readonly id?: string;
}

/** core-signing-lib's `Error`: Canton Privy error codes, with their safe message. */
export interface PrivyDriverError {
  error: string;
  error_description: string;
}

/** Where a signature stands; `pending` waits for a key quorum's members. */
export type PrivyDriverSigningStatus =
  "pending" | "signed" | "rejected" | "failed";

/** core-signing-lib's `Transaction`. `txId` is Privy's intent ID for a quorum key. */
export interface PrivyDriverTransaction {
  txId: string;
  status: PrivyDriverSigningStatus;
  /** Standard base64, verified against the key. */
  signature?: string;
  /** The key, raw 32 bytes, base64. */
  publicKey?: string;
  metadata?: Record<string, string>;
  failureReason?: string;
}

/** core-signing-lib's `Key`: `id` is Privy's wallet ID, `publicKey` the raw key in base64. */
export interface PrivyDriverKey {
  id: string;
  name: string;
  publicKey: string;
}

/** core-signing-lib's `Methods`, structurally. */
export interface PrivySigningDriverMethods {
  signTransaction(params: {
    readonly tx: string;
    readonly txHash: string;
    readonly keyIdentifier: PrivyDriverKeyIdentifier;
    readonly internalTxId?: string;
    readonly extraParams?: Readonly<Record<string, unknown>>;
  }): Promise<PrivyDriverError | PrivyDriverTransaction>;
  signMessage(params: {
    readonly message: string;
    readonly keyIdentifier: PrivyDriverKeyIdentifier;
    readonly internalTxId?: string;
    readonly extraParams?: Readonly<Record<string, unknown>>;
  }): Promise<
    | PrivyDriverError
    | {
        status: PrivyDriverSigningStatus;
        signature?: string;
        txId?: string;
        failureReason?: string;
      }
  >;
  getTransaction(params: {
    readonly txId: string;
  }): Promise<PrivyDriverError | PrivyDriverTransaction>;
  getTransactions(params: {
    readonly txIds?: readonly string[];
    readonly publicKeys?: readonly string[];
  }): Promise<PrivyDriverError | { transactions?: PrivyDriverTransaction[] }>;
  getKeys(): Promise<PrivyDriverError | { keys: PrivyDriverKey[] }>;
  createKey(params: {
    readonly name: string;
  }): Promise<PrivyDriverError | PrivyDriverKey>;
  getConfiguration(): Promise<Record<string, string>>;
  setConfiguration(
    params: Readonly<Record<string, unknown>>,
  ): Promise<Record<string, string>>;
  subscribeTransactions(params: {
    readonly txIds: readonly string[];
  }): Promise<{
    txId: string;
    status: PrivyDriverSigningStatus;
    signature?: string;
    publicKey?: string;
    metadata?: Record<string, string>;
    failureReason?: string;
  }>;
}

/** The Privy external ID of a gateway user's key: derived from the user and the key's name, never by the app. */
export function driverWalletExternalId(userId: string, name: string): string {
  return deriveCantonPrivyStableId("canton_privy_driver", [
    canonicalPrivyUserId(userId),
    name,
  ]);
}

const KEY_NAME = /^[A-Za-z0-9 _.:-]{1,64}$/u;
const WALLET_ID = /^[A-Za-z0-9_-]{1,128}$/u;
/** The most signed transactions the driver remembers for `getTransaction`. */
const MAX_REMEMBERED = 1000;
/** How long `subscribeTransactions` waits for a transaction to leave `pending`, and how often it looks. */
const SUBSCRIBE_TIMEOUT_MS = 30_000;
const SUBSCRIBE_POLL_MS = 1_000;
/** The longest gateway topology payload: up to 64 transactions of 4096 base64 characters, as JSON, base64. */
const MAX_TOPOLOGY_TX_LENGTH = 400_000;

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}

/** A failure as the driver's result: the code and its safe message, never a value. */
function asDriverError(error: unknown): PrivyDriverError {
  return error instanceof CantonPrivyError
    ? { error: error.code, error_description: error.message }
    : {
        error: "PRIVY_UNAVAILABLE",
        error_description: "The Privy signing driver failed.",
      };
}

/** One user key, listed. */
interface ListedKey {
  readonly walletId: string;
  readonly name: string;
  /** Raw 32 bytes, base64. */
  readonly raw: string;
  readonly der: string;
}

/**
 * The nine Wallet Gateway driver methods over Privy for one gateway user (see the module notes). Keys are Privy
 * `canton` wallets owned by the gateway's authorization key, found by an external ID derived from (`userId`, name);
 * another user's key, or a wallet the driver did not derive, is never reached (`NO_CANTON_WALLET`). A single-key
 * wallet signs at once (`signed`); a key-quorum wallet opens a Privy intent (`pending`, `txId` the intent ID), whose
 * state `getTransaction(s)` and `subscribeTransactions` read (executed: `signed`, rejected: `rejected`, expired or
 * failed: `failed`). Messages are signed only when the policy names `allowMessage` and allows the message. Every
 * method answers a refusal as core-signing-lib's `Error` (`error` a Canton Privy error code); none throws but on
 * malformed options.
 */
export function privySigningDriverMethods(
  options: PrivySigningDriverOptions,
): PrivySigningDriverMethods {
  if (!isRecord(options)) {
    throw invalid(
      "privySigningDriverMethods takes { client, authorizationKey, policy, participantId, userId }.",
    );
  }
  const policy = readSignerPolicy(options.policy);
  const privyPolicyIds = policy.privyPolicyIds;
  if (privyPolicyIds === undefined) {
    throw invalid(
      "The driver's policy needs privyPolicyIds: the Privy policies its keys get.",
    );
  }
  const participantId = readParticipantId(options.participantId);
  if (participantId === undefined) {
    throw invalid(
      "participantId is required: the participant the gateway's parties are hosted on.",
    );
  }
  const { userId } = options;
  if (typeof userId !== "string" || !userId.trim() || userId.length > 256) {
    throw invalid("userId must be the gateway user's ID.");
  }
  const client = options.client;
  const now = options.now ?? Date.now;
  const privy: CantonPrivyServerWalletAdapter = privyServerWallets(client, {
    authorizationKey: options.authorizationKey,
  });
  const remembered = new Map<string, PrivyDriverTransaction>();
  /** This user's keys seen by this driver (DER base64 -> wallet ID), so naming a known key lists nothing. */
  const knownKeys = new Map<string, string>();

  const appKey = (): Promise<PrivyAuthorizationKeyRef> =>
    appKeyOf(privy, undefined);

  /**
   * This user's keys: wallets the gateway's key owns whose external ID is the user's and the name's. Privy lists by
   * owner key, not by user, so listing every key (no `address`) reads every page of every user's wallets; with
   * `address` (a key's fingerprint, a `canton` wallet's address) Privy filters to that one key, and the address is
   * checked here too. Every page is read: never a partial list. A cursor Privy already returned is refused
   * (`PRIVY_INVALID_RESPONSE`) rather than followed in a loop.
   */
  async function listKeys(address?: string): Promise<readonly ListedKey[]> {
    const { publicKeyDer } = await appKey();
    const keys: ListedKey[] = [];
    const cursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      let answer: Awaited<
        ReturnType<ReturnType<PrivyNodeClient["wallets"]>["list"]>
      >;
      try {
        answer = await client.wallets().list({
          authorization_key: p256PublicKeyDer(publicKeyDer),
          chain_type: "canton",
          ...(address !== undefined ? { address } : {}),
          ...(cursor !== undefined ? { cursor } : {}),
        });
      } catch (error) {
        throw privyFailure(error, "wallet", "wallet listing");
      }
      if (!isRecord(answer) || !Array.isArray(answer.data)) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "wallet",
          "Privy's wallet listing is not a page of wallets.",
        );
      }
      for (const wallet of answer.data) {
        const name = wallet.display_name;
        if (
          !isRecord(wallet) ||
          typeof name !== "string" ||
          !KEY_NAME.test(name) ||
          wallet.external_id !== driverWalletExternalId(userId, name) ||
          wallet.archived_at != null ||
          (address !== undefined && wallet.address !== address)
        ) {
          continue;
        }
        const privyKey: unknown = (wallet as Record<string, unknown>)[
          "public_key"
        ];
        let key;
        try {
          key = cantonPublicKeyOf(
            privyCantonPublicKeyToDer(
              typeof privyKey === "string" ? privyKey : "",
            ),
          );
        } catch {
          continue;
        }
        if (
          key.fingerprint !== wallet.address ||
          typeof wallet.id !== "string"
        ) {
          continue;
        }
        keys.push({ walletId: wallet.id, name, raw: key.raw, der: key.der });
        knownKeys.set(key.der, wallet.id);
      }
      const next = answer.next_cursor;
      if (typeof next !== "string" || next === "") return keys;
      if (cursors.has(next)) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "wallet",
          "Privy's wallet listing repeated a page cursor.",
        );
      }
      cursors.add(next);
      cursor = next;
    }
  }

  /** The user's wallet `walletId`, read in full, or `NO_CANTON_WALLET` for any wallet that is not this user's. */
  async function userWallet(
    walletId: string,
  ): Promise<PrivyServerWalletRecord> {
    const notFound = new CantonPrivyError(
      "NO_CANTON_WALLET",
      "wallet",
      "This user has no such key.",
    );
    if (!WALLET_ID.test(walletId) || typeof privy.getWallet !== "function") {
      throw notFound;
    }
    const wallet = await privy.getWallet({ walletId });
    const name = wallet?.displayName;
    if (
      wallet === null ||
      name === undefined ||
      wallet.externalId !== driverWalletExternalId(userId, name)
    ) {
      throw notFound;
    }
    return wallet;
  }

  async function resolve(
    identifier: unknown,
  ): Promise<PrivyServerWalletRecord> {
    if (!isRecord(identifier)) {
      throw invalid("keyIdentifier must name a publicKey or an id.");
    }
    const { id, publicKey } = identifier;
    let wanted: string | undefined;
    let fingerprint: string | undefined;
    if (publicKey !== undefined) {
      if (typeof publicKey !== "string") {
        throw invalid("keyIdentifier.publicKey must be a base64 Ed25519 key.");
      }
      ({ der: wanted, fingerprint } = cantonPublicKeyOf(publicKey));
    }
    let walletId: string;
    if (typeof id === "string") {
      walletId = id;
    } else if (wanted !== undefined) {
      const known =
        knownKeys.get(wanted) ??
        (await listKeys(fingerprint)).find((key) => key.der === wanted)
          ?.walletId;
      if (known === undefined) {
        throw new CantonPrivyError(
          "NO_CANTON_WALLET",
          "wallet",
          "This user has no such key.",
        );
      }
      walletId = known;
    } else {
      throw invalid("keyIdentifier must name a publicKey or an id.");
    }
    const wallet = await userWallet(walletId);
    if (
      wanted !== undefined &&
      cantonPublicKeyOf(wallet.publicKeyDer).der !== wanted
    ) {
      throw new CantonPrivyError(
        "WALLET_PUBLIC_KEY_MISMATCH",
        "wallet",
        "The key's ID and public key name different keys.",
      );
    }
    return wallet;
  }

  async function signerFor(
    wallet: PrivyServerWalletRecord,
  ): Promise<CantonPrivySigner | CantonPrivyQuorumSigner> {
    const key = await appKey();
    const { kind, publicKey } = signerWalletKind(
      wallet,
      key.publicKeyDer,
      privyPolicyIds,
    );
    const input = {
      privy,
      walletId: wallet.walletId,
      publicKey,
      policy,
      participantId: async () => participantId,
      now,
    };
    return kind === "key"
      ? createPrivyWalletSigner({ ...input, authorizationKeyRef: key.keyRef })
      : createPrivyQuorumWalletSigner(input);
  }

  function remember(transaction: PrivyDriverTransaction): void {
    if (remembered.size >= MAX_REMEMBERED) {
      const [oldest] = remembered.keys();
      if (oldest !== undefined) remembered.delete(oldest);
    }
    remembered.set(transaction.txId, transaction);
  }

  /**
   * Every raw-sign intent of one of this user's keys, newest first: every page of Privy's listing, never a partial
   * one. A raw sign of `bytes` is no transaction of this driver (`OTHER`) and is left out. A cursor Privy already
   * returned is refused (`PRIVY_INVALID_RESPONSE`) rather than followed in a loop.
   */
  async function rawSignIntentIds(walletId: string): Promise<string[]> {
    const page = privy.listIntentPage;
    if (typeof page !== "function") return [];
    const ids: string[] = [];
    const cursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const { intents, next } = await page.call(privy, {
        resourceId: walletId,
        intentType: "RAW_SIGN",
        ...(cursor !== undefined ? { cursor } : {}),
      });
      for (const intent of intents) {
        if (intent.intentType === "RAW_SIGN") ids.push(intent.intentId);
      }
      if (next === undefined) return ids;
      if (cursors.has(next)) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "raw-sign",
          "Privy's intent listing repeated a page cursor.",
        );
      }
      cursors.add(next);
      cursor = next;
    }
  }

  /** A transaction's state: one this driver signed, else Privy's intent of one of this user's quorum keys. */
  async function transaction(txId: unknown): Promise<PrivyDriverTransaction> {
    if (typeof txId !== "string" || !txId || txId.length > 256) {
      throw invalid("txId must be a transaction ID.");
    }
    const known = remembered.get(txId);
    if (known !== undefined) return known;
    const get = privy.getIntent;
    if (typeof get !== "function") {
      throw new CantonPrivyError(
        "NO_CANTON_WALLET",
        "wallet",
        "No such transaction.",
      );
    }
    const intent = await get.call(privy, { intentId: txId });
    if (intent.intentType !== "RAW_SIGN") {
      throw new CantonPrivyError(
        "NO_CANTON_WALLET",
        "wallet",
        "No such transaction.",
      );
    }
    const wallet = await userWallet(intent.walletId);
    const signer = await signerFor(wallet);
    const publicKey = signer.publicKey.raw;
    if (signer.kind !== "quorum") {
      throw new CantonPrivyError(
        "NO_CANTON_WALLET",
        "wallet",
        "No such transaction.",
      );
    }
    return intentState(signer, txId);
  }

  /** The state of a quorum key's intent `txId`; the signer checks the intent is on that key's wallet. */
  async function intentState(
    signer: CantonPrivyQuorumSigner,
    txId: string,
  ): Promise<PrivyDriverTransaction> {
    const publicKey = signer.publicKey.raw;
    const state = await signer.signature({ intentId: txId });
    switch (state.status) {
      case "pending":
        return { txId, status: "pending", publicKey };
      case "signed":
        return {
          txId,
          status: "signed",
          signature: state.signature,
          publicKey,
          metadata: { hashHex: state.hashHex },
        };
      case "rejected":
        return {
          txId,
          status: "rejected",
          publicKey,
          failureReason: state.code,
        };
      default:
        return { txId, status: "failed", publicKey, failureReason: state.code };
    }
  }

  async function signTransaction(
    params: unknown,
  ): Promise<PrivyDriverTransaction> {
    if (
      !isRecord(params) ||
      typeof params["tx"] !== "string" ||
      typeof params["txHash"] !== "string"
    ) {
      throw invalid("signTransaction takes { tx, txHash, keyIdentifier }.");
    }
    const { tx, txHash } = params;
    const internalTxId = params["internalTxId"];
    const extra = isRecord(params["extraParams"]) ? params["extraParams"] : {};
    const wallet = await resolve(params["keyIdentifier"]);
    const signer = await signerFor(wallet);
    let result: string | CantonPrivyPendingSignature;
    if (extra["txPurpose"] === "topology") {
      const topologyTransactions = decodeGatewayTopology(tx);
      const partyId = topologyPartyId(topologyTransactions[0] ?? "");
      if (extra["partyId"] !== undefined && extra["partyId"] !== partyId) {
        throw invalid(
          "extraParams.partyId is not the party the topology transaction onboards.",
        );
      }
      result = await signer.signTopology({
        partyId,
        topologyTransactions,
        multiHash: txHash,
      });
    } else {
      // The gateway names no scheme: the hash must be the transaction's under V3 or V2. Newest first: each scheme's hash
      // commits to its version, so a transaction hashes to the gateway's hash only under the scheme it used, and a V3
      // one (with a max record time) does not hash under V2 at all. V4 is tried only when
      // `extraParams.hashingSchemeVersion` names it: it stays opt-in (external calls currently need a dev-protocol
      // synchronizer), and a V4 transaction's external calls are then shown to the approver like any other effect.
      // Accepted exposure: with no scheme named, the gateway (which prepared the transaction) chooses it, so a V2
      // transaction, with no ledger-enforced expiry, is signed. Pass `extraParams.hashingSchemeVersion` to pin one.
      // A named scheme the SDK does not know is refused: a misspelt pin never falls back to V2.
      const given = extra["hashingSchemeVersion"];
      if (given !== undefined && !isHashingScheme(given)) {
        throw invalid(
          "extraParams.hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2, HASHING_SCHEME_VERSION_V3 or HASHING_SCHEME_VERSION_V4.",
        );
      }
      const schemes =
        given === undefined
          ? ([
              "HASHING_SCHEME_VERSION_V3",
              "HASHING_SCHEME_VERSION_V2",
            ] as const)
          : [given];
      let signed: string | CantonPrivyPendingSignature | undefined;
      let last: unknown;
      for (const scheme of schemes) {
        try {
          signed = await signer.signPreparedTransaction({
            preparedTransaction: tx,
            preparedTransactionHash: txHash,
            hashingSchemeVersion: scheme,
          });
          break;
        } catch (error) {
          last = error;
          if (
            !(error instanceof CantonPrivyError) ||
            error.code !== "HASH_MISMATCH"
          ) {
            throw error;
          }
        }
      }
      if (signed === undefined) throw last;
      result = signed;
    }
    const publicKey = signer.publicKey.raw;
    if (typeof result !== "string") {
      return {
        txId: result.intentId,
        status: "pending",
        publicKey,
        metadata: { hashHex: result.hashHex, expiresAt: result.expiresAt },
      };
    }
    const signed: PrivyDriverTransaction = {
      txId:
        typeof internalTxId === "string" && internalTxId
          ? internalTxId
          : deriveCantonPrivyStableId("privy_driver_tx", [
              wallet.walletId,
              txHash,
            ]),
      status: "signed",
      signature: result,
      publicKey,
    };
    remember(signed);
    return signed;
  }

  async function settle<T>(
    run: () => Promise<T>,
  ): Promise<T | PrivyDriverError> {
    try {
      return await run();
    } catch (error) {
      return asDriverError(error);
    }
  }

  function configuration(): Record<string, string> {
    return {
      signingProvider: "privy",
      partyMode: "external",
      participantId: participantId as string,
      policyId: policy.id,
    };
  }

  const methods: PrivySigningDriverMethods = {
    signTransaction: (params) => settle(() => signTransaction(params)),
    signMessage: (params) =>
      settle(async () => {
        if (!isRecord(params) || typeof params.message !== "string") {
          throw invalid("signMessage takes { message, keyIdentifier }.");
        }
        const signer = await signerFor(await resolve(params.keyIdentifier));
        if (signer.kind !== "key") {
          throw new CantonPrivyError(
            "WALLET_KIND_UNSUPPORTED",
            "input",
            "A key-quorum key signs no messages.",
          );
        }
        const signature = await signer.signMessage(params.message);
        return { status: "signed" as const, signature };
      }),
    getTransaction: (params) =>
      settle(() => transaction(isRecord(params) ? params.txId : undefined)),
    getTransactions: (params) =>
      settle(async () => {
        if (!isRecord(params))
          throw invalid("getTransactions takes { txIds?, publicKeys? }.");
        const found = new Map<string, PrivyDriverTransaction>();
        const txIds: unknown = params.txIds ?? [];
        const publicKeys: unknown = params.publicKeys ?? [];
        if (!Array.isArray(txIds) || !Array.isArray(publicKeys)) {
          throw invalid("txIds and publicKeys must be lists.");
        }
        for (const txId of txIds) {
          found.set(String(txId), await transaction(txId));
        }
        if (publicKeys.length > 0) {
          const raws = new Set(
            publicKeys.map((key: unknown) =>
              typeof key === "string" ? cantonPublicKeyOf(key).raw : "",
            ),
          );
          for (const known of remembered.values()) {
            if (known.publicKey !== undefined && raws.has(known.publicKey)) {
              found.set(known.txId, known);
            }
          }
          for (const key of await listKeys()) {
            if (!raws.has(key.raw)) continue;
            const intentIds = await rawSignIntentIds(key.walletId);
            if (intentIds.length === 0) continue;
            // The key's wallet and signer once, not per intent: a long history costs one Privy read per intent.
            const signer = await signerFor(await userWallet(key.walletId));
            if (signer.kind !== "quorum") continue;
            for (const intentId of intentIds) {
              if (!found.has(intentId)) {
                found.set(
                  intentId,
                  remembered.get(intentId) ??
                    (await intentState(signer, intentId)),
                );
              }
            }
          }
        }
        return { transactions: [...found.values()] };
      }),
    getKeys: () =>
      settle(async () => ({
        keys: (await listKeys()).map((key) => ({
          id: key.walletId,
          name: key.name,
          publicKey: key.raw,
        })),
      })),
    createKey: (params) =>
      settle(async () => {
        const name = isRecord(params) ? params.name : undefined;
        if (typeof name !== "string" || !KEY_NAME.test(name)) {
          throw invalid(
            "name must be 1 to 64 letters, digits, spaces or _ . : - characters.",
          );
        }
        const externalId = driverWalletExternalId(userId, name);
        const key = await appKey();
        const wallet =
          (await privy.findWalletByExternalId({ externalId })) ??
          (await privy.createWallet({
            externalId,
            displayName: name,
            ownerAuthorizationPublicKeyDer: key.publicKeyDer,
            policyIds: privyPolicyIds,
            idempotencyKey: deriveCantonPrivyStableId("privy_driver_wallet", [
              canonicalPrivyUserId(userId),
              name,
            ]),
          }));
        const { publicKey } = signerWalletKind(
          wallet,
          key.publicKeyDer,
          privyPolicyIds,
        );
        knownKeys.set(publicKey.der, wallet.walletId);
        return { id: wallet.walletId, name, publicKey: publicKey.raw };
      }),
    getConfiguration: async () => configuration(),
    // The configuration is fixed when the driver is built: nothing (least of all a secret) is accepted at run time.
    setConfiguration: async () => configuration(),
    subscribeTransactions: async (params) => {
      const txIds: unknown = isRecord(params) ? params.txIds : undefined;
      const [first] = Array.isArray(txIds) ? (txIds as unknown[]) : [];
      if (typeof first !== "string") {
        return {
          txId: "",
          status: "failed",
          failureReason: "INVALID_SIGNING_REQUEST",
        };
      }
      const deadline = now() + SUBSCRIBE_TIMEOUT_MS;
      for (;;) {
        let latest: PrivyDriverTransaction | undefined;
        for (const txId of txIds as unknown[]) {
          let state: PrivyDriverTransaction;
          try {
            state = await transaction(txId);
          } catch (error) {
            state = {
              txId: String(txId),
              status: "failed",
              failureReason: asDriverError(error).error,
            };
          }
          if (state.status !== "pending") return state;
          latest ??= state;
        }
        if (now() >= deadline) {
          return latest ?? { txId: first, status: "pending" };
        }
        await new Promise((resolve) => setTimeout(resolve, SUBSCRIBE_POLL_MS));
      }
    },
  };
  return Object.freeze(methods);
}

/** The gateway's topology payload, `base64(JSON.stringify(topologyTransactions))`, as the transactions. */
function decodeGatewayTopology(tx: string): string[] {
  if (tx.length > MAX_TOPOLOGY_TX_LENGTH) {
    throw invalid("The topology payload is too long.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(base64ToBytes(tx)),
    );
  } catch {
    throw invalid(
      "A topology's tx must be base64(JSON.stringify(topologyTransactions)).",
    );
  }
  if (
    !Array.isArray(parsed) ||
    parsed.length === 0 ||
    !parsed.every((entry: unknown) => typeof entry === "string")
  ) {
    throw invalid(
      "A topology's tx must hold the base64 topology transactions.",
    );
  }
  return parsed as string[];
}

/**
 * The party a `PartyToParticipant` topology transaction onboards, as `decodePartyToParticipantTransaction` reads it
 * (encoding only): the strict `verifyPartyOnboardingTopology` check that follows refuses anything but exactly this
 * party of the key on the configured participant, so a wrong read refuses, never signs more.
 */
function topologyPartyId(transaction: string): string {
  try {
    return decodePartyToParticipantTransaction(transaction).party;
  } catch {
    throw invalid("The topology transaction names no party to onboard.");
  }
}
