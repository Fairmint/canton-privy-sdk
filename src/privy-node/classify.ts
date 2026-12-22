/**
 * `classifyPrivyCantonWallet`: whether a `canton` wallet linked to a Privy user is that user's own, or an
 * organization's (a key-quorum wallet the user is a member of), as Privy reports it.
 */

import type { KeyQuorum, Wallet } from "@privy-io/node";
import { CantonPrivyError } from "../core/errors.js";
import { canonicalPrivyUserId } from "../core/privy-keys.js";
import type {
  PrivyNodeKeyQuorums,
  PrivyNodeRequestOptions,
  PrivyNodeWallets,
} from "./client.js";
import { isRecord, privyErrorStatus, privyFailure } from "./records.js";

/** Why a linked `canton` wallet is not the user's own. */
export type PrivyCantonWalletNotPersonalReason =
  /** Privy has no such wallet (404), the address lookup found none or several, or the address or chain differs. */
  | "privy-not-found"
  /** The wallet is archived. */
  | "privy-archived"
  /** The wallet has a policy (every organization, company and live-check wallet carries one). */
  | "privy-policy"
  /** The wallet has an external ID (set when an app creates the wallet, never by a user's own create). */
  | "privy-external-id"
  /**
   * No owner (app-controlled), or the owner key quorum is not exactly the user: other members, any authorization key,
   * a nested key quorum, or a threshold above 1.
   */
  | "privy-owner";

/** {@link classifyPrivyCantonWallet}'s answer. */
export type PrivyCantonWalletClassification =
  | { readonly personal: true; readonly walletId: string }
  | {
      readonly personal: false;
      readonly reason: PrivyCantonWalletNotPersonalReason;
    };

/** {@link classifyPrivyCantonWallet}'s options. */
export interface ClassifyPrivyCantonWalletOptions {
  /** The app's `PrivyClient` (`wallets().get`, `wallets().list` and `keyQuorums().get` are called; app secret only). */
  readonly client: {
    wallets(): Pick<PrivyNodeWallets, "get" | "list">;
    keyQuorums(): Pick<PrivyNodeKeyQuorums, "get">;
  };
  /** The Privy user the wallet is linked to (`did:privy:` or not: compared canonically). */
  readonly userId: string;
  /**
   * The linked wallet: its `canton` address (the key's Canton fingerprint) and, when the identity named it, Privy's
   * wallet ID. Without the ID the wallet is looked up by address (archived ones included), and exactly one must match.
   */
  readonly wallet: {
    /** Privy's `address`: the key's Canton fingerprint. */
    readonly address: string; /** Privy's wallet ID, when the identity named it. */
    readonly walletId?: string;
  };
  /** Aborts Privy's lookups. */
  readonly signal?: AbortSignal;
}

/**
 * Whether a `canton` wallet linked to a Privy user is the user's own. Privy lists every `canton` wallet owned by a key
 * quorum the user is a member of among the user's linked accounts, with the same fields as the user's own embedded
 * wallet, so "linked" never means "the user's own".
 *
 * The wallet is the user's own only when Privy reports, for the same address and chain: not archived, no policy, no
 * external ID, and an owner key quorum whose members are exactly the user, with no authorization key, no nested key
 * quorum and a threshold of 1 (or none). Its display name, additional signers and parent wallet are not read (a
 * user's later wallet may be derived under an organization's wallet).
 *
 * Privy answering 404 is `privy-not-found`. Any other Privy failure throws the mapped `CantonPrivyError`
 * (`PRIVY_UNAVAILABLE`, `PRIVY_RATE_LIMITED` with `retryAfterMs`, ...), never "not the user's own": an unknown answer
 * must not hide the user's own wallet. Privy's error is never its cause.
 */
export async function classifyPrivyCantonWallet(
  options: ClassifyPrivyCantonWalletOptions,
): Promise<PrivyCantonWalletClassification> {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.wallets !== "function" ||
    typeof options.client.keyQuorums !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "client must be a PrivyClient from @privy-io/node.",
    );
  }
  const user = canonicalPrivyUserId(
    typeof options.userId === "string" ? options.userId : "",
  );
  const address = isRecord(options.wallet) ? options.wallet.address : undefined;
  const walletId = isRecord(options.wallet)
    ? options.wallet.walletId
    : undefined;
  if (
    !user ||
    typeof address !== "string" ||
    address === "" ||
    (walletId !== undefined && (typeof walletId !== "string" || !walletId))
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "classifyPrivyCantonWallet takes { client, userId, wallet: { address, walletId? } }.",
    );
  }
  const requestOptions: PrivyNodeRequestOptions = options.signal
    ? { signal: options.signal }
    : {};
  const wallet = await readWallet(
    options.client,
    address,
    walletId,
    requestOptions,
  );
  if (wallet === null) return notPersonal("privy-not-found");
  return classifyPrivyCantonWalletRecord(
    options.client,
    user,
    address,
    wallet,
    requestOptions,
  );
}

/**
 * The rule over a wallet Privy already returned (a listing's entry carries every field read): only the owner key
 * quorum is fetched. Internal: {@link classifyPrivyCantonWallet} and `verifyPrivyRequest`'s `personalWalletsOnly`.
 */
export async function classifyPrivyCantonWalletRecord(
  client: ClassifyPrivyCantonWalletOptions["client"],
  canonicalUserId: string,
  address: string,
  wallet: Wallet,
  requestOptions: PrivyNodeRequestOptions,
): Promise<PrivyCantonWalletClassification> {
  if (
    !isRecord(wallet) ||
    typeof wallet.id !== "string" ||
    !wallet.id ||
    !Array.isArray(wallet.policy_ids)
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "identity",
      "Privy returned an invalid wallet.",
    );
  }
  if (wallet.address !== address || wallet.chain_type !== "canton")
    return notPersonal("privy-not-found");
  if (wallet.archived_at != null) return notPersonal("privy-archived");
  if (wallet.policy_ids.length > 0) return notPersonal("privy-policy");
  if (typeof wallet.external_id === "string" && wallet.external_id !== "")
    return notPersonal("privy-external-id");
  const ownerId: unknown = wallet.owner_id;
  if (typeof ownerId !== "string" || ownerId === "")
    return notPersonal("privy-owner");
  let quorum: KeyQuorum;
  try {
    quorum = await client.keyQuorums().get(ownerId, requestOptions);
  } catch (error) {
    if (privyErrorStatus(error) === 404) return notPersonal("privy-owner");
    throw privyFailure(error, "identity", "key quorum lookup");
  }
  if (!isRecord(quorum)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "identity",
      "Privy returned an invalid key quorum.",
    );
  }
  return ownedByUserAlone(quorum, canonicalUserId)
    ? Object.freeze({ personal: true as const, walletId: wallet.id })
    : notPersonal("privy-owner");
}

/** Whether the owner key quorum is exactly the user: one member, no key, no nested quorum, threshold 1 or none. */
function ownedByUserAlone(quorum: KeyQuorum, canonicalUserId: string): boolean {
  const userIds: unknown = quorum.user_ids;
  const keys: unknown = quorum.authorization_keys;
  const nested: unknown = quorum.key_quorum_ids;
  const threshold: unknown = quorum.authorization_threshold;
  return (
    Array.isArray(userIds) &&
    userIds.length === 1 &&
    typeof userIds[0] === "string" &&
    canonicalPrivyUserId(userIds[0]) === canonicalUserId &&
    (keys == null || (Array.isArray(keys) && keys.length === 0)) &&
    (nested == null || (Array.isArray(nested) && nested.length === 0)) &&
    (threshold == null || threshold === 1)
  );
}

/** The wallet by ID (null on 404), or by address (null unless exactly one, archived ones included). */
async function readWallet(
  client: ClassifyPrivyCantonWalletOptions["client"],
  address: string,
  walletId: string | undefined,
  requestOptions: PrivyNodeRequestOptions,
): Promise<Wallet | null> {
  if (walletId !== undefined) {
    try {
      return await client.wallets().get(walletId, null, requestOptions);
    } catch (error) {
      if (privyErrorStatus(error) === 404) return null;
      throw privyFailure(error, "identity", "wallet lookup");
    }
  }
  const query = {
    address,
    chain_type: "canton" as const,
    include_archived: true as const,
  };
  // Every page is read until the cursor runs out or a second match turns up (several wallets: none is the one). A
  // page may be empty and still name a further one, so an empty page never ends the lookup early. Bounded: a listing
  // still paging after MAX_ADDRESS_PAGES pages fails the classification (never taken as one wallet).
  let found: Wallet | null = null;
  let cursor: string | undefined;
  for (let pages = 0; pages < MAX_ADDRESS_PAGES; pages += 1) {
    const page = await readAddressPage(
      client,
      cursor === undefined ? query : { ...query, cursor },
      requestOptions,
    );
    for (const wallet of page.data) {
      if (found !== null) return null;
      found = wallet;
    }
    if (page.cursor === undefined) return found;
    cursor = page.cursor;
  }
  throw new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "identity",
    `Privy's wallet listing by address still had more pages after ${MAX_ADDRESS_PAGES}.`,
  );
}

/**
 * How many pages the lookup by address reads at most. An address names one wallet: a listing with one match that
 * keeps paging past this is not trusted as one.
 */
const MAX_ADDRESS_PAGES = 10;

/** One page of the lookup by address: its wallets and the next page's cursor (undefined when none). */
async function readAddressPage(
  client: ClassifyPrivyCantonWalletOptions["client"],
  query: {
    readonly address: string;
    readonly chain_type: "canton";
    readonly include_archived: true;
    readonly cursor?: string;
  },
  requestOptions: PrivyNodeRequestOptions,
): Promise<{ readonly data: readonly Wallet[]; readonly cursor?: string }> {
  let page: unknown;
  try {
    page = await client.wallets().list(query, requestOptions);
  } catch (error) {
    throw privyFailure(error, "identity", "wallet lookup");
  }
  if (!isRecord(page) || !Array.isArray(page["data"])) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "identity",
      "Privy returned an invalid wallet listing.",
    );
  }
  const data = page["data"] as readonly Wallet[];
  const more: unknown = page["next_cursor"];
  return typeof more === "string" && more !== ""
    ? { data, cursor: more }
    : { data };
}

function notPersonal(
  reason: PrivyCantonWalletNotPersonalReason,
): PrivyCantonWalletClassification {
  return Object.freeze({ personal: false as const, reason });
}
