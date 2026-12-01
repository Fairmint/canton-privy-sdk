/** Archiving a Privy `canton` wallet: `wallets().archive`, idempotent, refusing any other chain. */

import { CantonPrivyError } from "../core/errors.js";
import {
  appAuthorizationKeyRef,
  type CantonPrivyAuthorizationKey,
} from "./authorization-key.js";
import type { PrivyNodeClient } from "./client.js";
import {
  isRecord,
  privyErrorStatus,
  privyFailure,
  readKeyQuorum,
} from "./records.js";
import { canonicalP256Spki } from "../server/managed/wallet.js";

/** The options of {@link archivePrivyCantonWallet}. */
export interface ArchivePrivyCantonWalletOptions {
  /** The app's `PrivyClient`: `wallets()`, and `keyQuorums()` when `authorizationKey` is given. */
  readonly client: Pick<PrivyNodeClient, "wallets" | "keyQuorums">;
  /**
   * The app's authorization key (as `privyServerWallets` takes it). Given, the wallet is archived only when this key
   * alone owns it (its owner quorum is exactly this key, threshold 1, no users and no nested quorums: a server wallet
   * of this app); anything else is `WALLET_OWNERSHIP_MISMATCH` before Privy is asked to archive. It does not sign the
   * archive request: `@privy-io/node` 0.42's `wallets().archive` sends none, so Privy authorizes the archive with the
   * app secret alone.
   */
  readonly authorizationKey?: CantonPrivyAuthorizationKey;
  /** Privy's wallet ID. */
  readonly walletId: string;
  readonly signal?: AbortSignal;
}

/** What {@link archivePrivyCantonWallet} archived. */
export interface PrivyArchivedCantonWallet {
  readonly walletId: string;
  /** Privy's `address`: the key's Canton fingerprint. */
  readonly address: string;
  /** When Privy archived it, Unix milliseconds. */
  readonly archivedAtMs: number;
  /** True when the wallet was already archived: nothing was asked of Privy. */
  readonly alreadyArchived: boolean;
}

/**
 * Archives a Privy `canton` wallet (`POST /v1/wallets/:id/archive`): Privy then refuses every signature and write with
 * it and hides it from listings. The party on the ledger is unaffected; the wallet's key can no longer sign for it
 * through Privy (see docs/recovery.md). Server only.
 *
 * The wallet is read first (archived ones included): one Privy does not have is `NO_CANTON_WALLET`, one of another
 * chain is `WALLET_KIND_UNSUPPORTED`, both before anything changes. Idempotent: an already archived wallet answers
 * `alreadyArchived: true` without a request, and Privy's 404 for a wallet archived concurrently is read back as the
 * same. Privy's failures map as everywhere in this entry, never quoting Privy's error or the key.
 */
export async function archivePrivyCantonWallet(
  options: ArchivePrivyCantonWalletOptions,
): Promise<PrivyArchivedCantonWallet> {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.wallets !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const { walletId, signal } = options;
  if (
    typeof walletId !== "string" ||
    !/^[A-Za-z0-9_-]{1,128}$/u.test(walletId)
  ) {
    throw invalid("walletId must be a Privy wallet ID.");
  }
  const requestOptions = signal ? { signal } : undefined;
  const read = async (): Promise<Record<string, unknown> | null> => {
    let wallet: unknown;
    try {
      wallet = await options.client
        .wallets()
        .get(walletId, { include_archived: true }, requestOptions);
    } catch (error) {
      if (privyErrorStatus(error) === 404) return null;
      throw privyFailure(error, "wallet", "wallet lookup");
    }
    if (!isRecord(wallet) || wallet.id !== walletId) throw invalidWallet();
    return wallet;
  };

  const wallet = await read();
  if (wallet === null) {
    throw new CantonPrivyError(
      "NO_CANTON_WALLET",
      "wallet",
      "Privy has no wallet with this ID.",
    );
  }
  if (wallet.chain_type !== "canton") {
    throw new CantonPrivyError(
      "WALLET_KIND_UNSUPPORTED",
      "wallet",
      "The Privy wallet is not a canton wallet; it is never archived here.",
    );
  }
  const address = wallet.address;
  if (typeof address !== "string" || !address) throw invalidWallet();
  const archivedAt = archivedAtOf(wallet);
  if (archivedAt !== undefined) {
    return result(walletId, address, archivedAt, true);
  }
  if (options.authorizationKey !== undefined) {
    await assertOwnedByKey(options, wallet, signal);
  }

  let archived: unknown;
  try {
    archived = await options.client.wallets().archive(walletId, requestOptions);
  } catch (error) {
    // Privy answers 404 for a wallet already archived: archived meanwhile by another call, read back as such.
    if (privyErrorStatus(error) !== 404) {
      throw privyFailure(error, "wallet", "wallet archive");
    }
    const again = await read();
    const at = again === null ? undefined : archivedAtOf(again);
    if (at === undefined) {
      throw new CantonPrivyError(
        "NO_CANTON_WALLET",
        "wallet",
        "Privy has no wallet with this ID.",
      );
    }
    return result(walletId, address, at, true);
  }
  if (!isRecord(archived) || archived.id !== walletId) throw invalidWallet();
  const at = archivedAtOf(archived);
  if (at === undefined) throw invalidWallet();
  return result(walletId, address, at, false);
}

/** The wallet's owner quorum must be exactly the app's key, alone. */
async function assertOwnedByKey(
  options: ArchivePrivyCantonWalletOptions,
  wallet: Record<string, unknown>,
  signal: AbortSignal | undefined,
): Promise<void> {
  const { publicKeyDer } = await appAuthorizationKeyRef(
    options.authorizationKey!,
  );
  const mismatch = () =>
    new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The Privy wallet is not owned by this authorization key alone; it was not archived.",
    );
  const ownerId = wallet.owner_id;
  if (typeof ownerId !== "string" || !ownerId) throw mismatch();
  if (typeof options.client.keyQuorums !== "function") {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  let raw: unknown;
  try {
    raw = await options.client
      .keyQuorums()
      .get(ownerId, signal ? { signal } : undefined);
  } catch (error) {
    throw privyFailure(error, "wallet", "key quorum lookup");
  }
  const quorum = readKeyQuorum(raw, ownerId);
  const [only] = quorum.authorizationPublicKeysDer;
  if (
    quorum.threshold !== 1 ||
    quorum.userIds.length > 0 ||
    (quorum.nestedKeyQuorumIds ?? []).length > 0 ||
    quorum.authorizationPublicKeysDer.length !== 1 ||
    only === undefined ||
    canonicalP256Spki(only) !== canonicalP256Spki(publicKeyDer) ||
    canonicalP256Spki(only) === null
  ) {
    throw mismatch();
  }
}

function archivedAtOf(wallet: Record<string, unknown>): number | undefined {
  const at = wallet.archived_at;
  if (at == null) return undefined;
  if (typeof at !== "number" || !Number.isSafeInteger(at) || at <= 0) {
    throw invalidWallet();
  }
  return at;
}

function result(
  walletId: string,
  address: string,
  archivedAtMs: number,
  alreadyArchived: boolean,
): PrivyArchivedCantonWallet {
  return Object.freeze({ walletId, address, archivedAtMs, alreadyArchived });
}

function invalidWallet(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned an invalid wallet.",
  );
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
