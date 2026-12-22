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

/**
 * Whose wallet {@link archivePrivyCantonWallet} may archive; there is no default.
 *
 * - `{ authorizationKey }`: only a wallet this key alone owns (its owner quorum is exactly this key, threshold 1, no
 *   users and no nested quorums: a server wallet of this app); anything else is `WALLET_OWNERSHIP_MISMATCH` before
 *   Privy is asked to archive. The key does not sign the archive request: `@privy-io/node` 0.42's `wallets().archive`
 *   sends none, so Privy authorizes the archive with the app secret alone.
 * - `{ anyOwner: true }`: any canton wallet of the app, whoever owns it (a user's embedded wallet or an organization's
 *   key-quorum wallet included, with no member's approval). Only for an operator's deliberate recovery step.
 */
export type ArchivePrivyCantonWalletOwner =
  | {
      /** The app's own key: only a wallet it alone owns is archived. */
      readonly authorizationKey: CantonPrivyAuthorizationKey;
    }
  | {
      /** True archives any `canton` wallet of the app, whoever owns it. */
      readonly anyOwner: true;
    };

/** The options of {@link archivePrivyCantonWallet}. */
export interface ArchivePrivyCantonWalletOptions {
  /** The app's `PrivyClient`: `wallets()`, and `keyQuorums()` for an `owner` key. */
  readonly client: Pick<PrivyNodeClient, "wallets" | "keyQuorums">;
  /** Whose wallet may be archived: required, so archiving a user's or a quorum's wallet is never the default. */
  readonly owner: ArchivePrivyCantonWalletOwner;
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Aborts the call. What already reached Privy is not undone. */
  readonly signal?: AbortSignal;
}

/** What {@link archivePrivyCantonWallet} archived. */
export interface PrivyArchivedCantonWallet {
  /** Privy's wallet ID. */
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
 * same. `owner` is required (see {@link ArchivePrivyCantonWalletOwner}). Privy's failures map as everywhere in this entry, never quoting Privy's error or the key.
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
  const { walletId, signal, owner } = options;
  // Exactly one of the two, checked on the untrusted value: no owner, or both, is refused.
  const ownerInput: unknown = owner;
  const anyOwner = isRecord(ownerInput) ? ownerInput["anyOwner"] : undefined;
  const ownerKey = isRecord(ownerInput)
    ? ownerInput["authorizationKey"]
    : undefined;
  if (
    !isRecord(ownerInput) ||
    (anyOwner === true) === (ownerKey !== undefined) ||
    (anyOwner !== undefined && anyOwner !== true)
  ) {
    throw invalid(
      "owner must be { authorizationKey } (a wallet that key alone owns) or { anyOwner: true }.",
    );
  }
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
  if (anyOwner !== true && "authorizationKey" in owner) {
    await assertOwnedByKey(
      options.client,
      owner.authorizationKey,
      wallet,
      signal,
    );
  }

  let archived: unknown;
  try {
    // Privy answers 415 to an archive without a JSON body (seen live on DevNet), which `@privy-io/node` 0.42 sends.
    archived = await options.client
      .wallets()
      .archive(walletId, { body: {}, ...(signal ? { signal } : {}) });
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
  client: ArchivePrivyCantonWalletOptions["client"],
  authorizationKey: CantonPrivyAuthorizationKey,
  wallet: Record<string, unknown>,
  signal: AbortSignal | undefined,
): Promise<void> {
  const { publicKeyDer } = await appAuthorizationKeyRef(authorizationKey);
  const mismatch = () =>
    new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The Privy wallet is not owned by this authorization key alone; it was not archived.",
    );
  const ownerId = wallet.owner_id;
  if (typeof ownerId !== "string" || !ownerId) throw mismatch();
  if (typeof client.keyQuorums !== "function") {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  let raw: unknown;
  try {
    raw = await client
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
