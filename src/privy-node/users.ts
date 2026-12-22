/**
 * Privy users and their `canton` wallets made ahead of sign-in: {@link pregenerateCantonPrivyUserWallet},
 * {@link resolvePrivyUserIds} and {@link listPrivyCantonWallets}.
 */

import type { User, Wallet } from "@privy-io/node";
import { CantonPrivyError } from "../core/errors.js";
import {
  canonicalPrivyUserId,
  deriveCantonPrivyStableId,
  privyCantonWalletPublicKeyDer,
} from "../core/privy-keys.js";
import type { PrivyNodeClient } from "./client.js";
import { p256PublicKeyDer } from "./key-quorum.js";
import { isRecord, privyErrorStatus, privyFailure } from "./records.js";

/** The most canton wallets one user may hold before the SDK stops reading Privy's listing. */
const MAX_USER_WALLETS = 100;

/** The most pages of one wallet listing read. */
const MAX_LISTED_PAGES = 10;

/** The most emails {@link resolvePrivyUserIds} resolves in one call. */
const MAX_RESOLVED_EMAILS = 100;

/** The longest email address accepted (RFC 5321's path limit). */
const MAX_EMAIL_LENGTH = 320;

/** A Privy user: by user ID (with or without `did:privy:`) or by email address. */
export type PrivyUserReference =
  { readonly userId: string } | { readonly email: string };

/** The app's key quorum as a user wallet's additional signer: a delegated wallet's server signer. */
export interface PrivyDelegatedSignerRequest {
  /** The key quorum ID the app signs as (Privy's `signer_id`). */
  readonly signerId: string;
  /** The policy Privy applies to this signer's requests instead of the wallet's own (`override_policy_ids`; at most one). */
  readonly policyIds?: readonly string[];
}

/** The options of {@link pregenerateCantonPrivyUserWallet}. */
export interface PregenerateCantonPrivyUserWalletOptions {
  /** The app's `PrivyClient`: `users()` and `wallets()`. */
  readonly client: Pick<PrivyNodeClient, "users" | "wallets">;
  /** The user: an existing one by ID, or by email (created, with that email linked, when Privy has none). */
  readonly user: PrivyUserReference;
  /** Adds the app's key quorum as the new wallet's additional signer (a delegated wallet). */
  readonly delegatedSigner?: PrivyDelegatedSignerRequest;
}

/** The user's one `canton` wallet. */
export interface PrivyUserCantonWallet {
  /** The canonical Privy user ID (without `did:privy:`). */
  readonly userId: string;
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Privy's `canton` address: the key's Canton fingerprint (checked). */
  readonly address: string;
  /** The wallet's Ed25519 public key, canonical DER base64 (checked against `address`). */
  readonly publicKeyDer: string;
}

/**
 * The user's Privy `canton` embedded wallet, created before the user ever signs in when it does not exist yet:
 * `users().getByEmailAddress` or `users()._get` finds the user, `users().create({ linked_accounts: [email] })` creates
 * one for an unknown email (without wallets, which Privy refuses there), and `wallets().create({ chain_type: "canton",
 * owner: { user_id } })` adds the wallet to a user without one (Privy refuses `users().pregenerateWallets` too).
 *
 * Idempotent: a user who already has a `canton` wallet (in their linked accounts or in `wallets().list({ user_id,
 * chain_type: "canton", include_archived: true })`) gets that wallet back, never a second; two are `STATE_CONFLICT`.
 * A user whose only `canton` wallets are archived is `WALLET_OWNERSHIP_MISMATCH`: an archived wallet is restored in
 * Privy, never replaced (a new key is a new party, and Privy may keep the archived wallet among the user's linked
 * accounts, where the browser would still find it). The wallet creation carries an idempotency key derived from the
 * user and the requested signer and override (see docs/wire-spec.md), so a retry after a lost answer is the same
 * request at Privy. Calls for one user must not run concurrently (Privy may refuse a key still in flight, and the
 * user's creation by email carries no key): serialize them per user.
 *
 * With `delegatedSigner`, a new wallet gets the app's key quorum as its additional signer (`additional_signers`, with
 * `override_policy_ids` when `policyIds` is given); an existing wallet must already have exactly that signer and
 * override policy set, or the call is `SIGNER_NOT_GRANTED` (no signer: the user grants it in the browser) or
 * `WALLET_POLICY_MISMATCH` (another override). The wallet's key is checked against its address.
 */
export async function pregenerateCantonPrivyUserWallet(
  options: PregenerateCantonPrivyUserWalletOptions,
): Promise<PrivyUserCantonWallet> {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.users !== "function" ||
    typeof options.client.wallets !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const { client } = options;
  const reference = readUserReference(options.user);
  const signer = readDelegatedSigner(options.delegatedSigner);
  const additionalSigners =
    signer === undefined
      ? undefined
      : [
          {
            signer_id: signer.signerId,
            ...(signer.policyIds.length > 0
              ? { override_policy_ids: [...signer.policyIds] }
              : {}),
          },
        ];

  let user: User;
  if ("userId" in reference) {
    try {
      user = await client.users()._get(privyDid(reference.userId));
    } catch (error) {
      throw privyFailure(error, "identity", "user lookup");
    }
  } else {
    const found = await userByEmail(client, reference.email);
    if (found !== undefined) {
      user = found;
    } else {
      try {
        // Without `wallets`: Privy refuses them on user creation (400 invalid_data, seen live on DevNet; its TEE
        // migration guide). The wallet is pregenerated below, as for any user without one.
        user = await client.users().create({
          linked_accounts: [{ type: "email", address: reference.email }],
        });
      } catch (error) {
        // Another call created the user first: read it.
        const raced =
          privyErrorStatus(error) === 409
            ? await userByEmail(client, reference.email)
            : undefined;
        if (raced === undefined) {
          throw privyFailure(error, "identity", "user creation");
        }
        user = raced;
      }
    }
  }
  const userId = readUserId(user);

  const listing = await userCantonWallets(client, user, userId);
  const { archivedWalletIds } = listing;
  let { wallets } = listing;
  const [archivedWalletId] = [...archivedWalletIds].sort();
  if (wallets.length === 0 && archivedWalletId !== undefined) {
    // Never a replacement: a new key is a new party, and the archived wallet may stay among the linked accounts.
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The Privy user's canton wallet is archived; restore it in Privy (it is never replaced).",
      { safeContext: { walletId: archivedWalletId } },
    );
  }
  if (wallets.length === 0) {
    // `wallets().create` owned by the user: Privy refuses `wallets` on `users().create` and on
    // `users().pregenerateWallets` (400 invalid_data, seen live on DevNet; its TEE wallet migration guide).
    let created: Wallet;
    try {
      created = await client.wallets().create({
        chain_type: "canton",
        owner: { user_id: privyDid(userId) },
        ...(additionalSigners === undefined
          ? {}
          : { additional_signers: additionalSigners }),
        idempotency_key: userWalletIdempotencyKey(userId, signer),
      });
    } catch (error) {
      throw privyFailure(error, "wallet", "wallet creation");
    }
    if (
      !isRecord(created) ||
      created.chain_type !== "canton" ||
      created.archived_at != null ||
      typeof created.id !== "string" ||
      !created.id ||
      typeof created.address !== "string" ||
      !created.address
    ) {
      throw new CantonPrivyError(
        "PRIVY_INVALID_RESPONSE",
        "wallet",
        "Privy returned an invalid canton wallet.",
      );
    }
    ({ wallets } = await userCantonWallets(client, user, userId));
    // The created wallet is the user's whether or not Privy's listing names it yet; another wallet next to it is two
    // (STATE_CONFLICT below), never one returned in its place.
    if (
      !wallets.some(
        (wallet) =>
          wallet.walletId === created.id || wallet.address === created.address,
      )
    ) {
      wallets = [
        ...wallets,
        { address: created.address, walletId: created.id },
      ];
    }
  }
  if (wallets.length !== 1) {
    throw new CantonPrivyError(
      wallets.length === 0 ? "PRIVY_INVALID_RESPONSE" : "STATE_CONFLICT",
      "wallet",
      wallets.length === 0
        ? "Privy answered without the user's canton wallet."
        : "The Privy user has more than one canton wallet.",
    );
  }
  const [{ address, walletId }] = wallets as [UserWalletRef];

  let wallet: Wallet;
  try {
    wallet = await client.wallets().get(walletId);
  } catch (error) {
    throw privyFailure(error, "wallet", "wallet lookup", { walletId });
  }
  if (
    !isRecord(wallet) ||
    wallet.id !== walletId ||
    wallet.chain_type !== "canton" ||
    wallet.address !== address ||
    wallet.archived_at != null
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned another wallet than the user's canton wallet.",
      { safeContext: { walletId } },
    );
  }
  const publicKeyDer = privyCantonWalletPublicKeyDer({
    address,
    publicKey: wallet.public_key,
  });
  if (signer !== undefined) checkSigner(wallet, signer, walletId);
  return Object.freeze({ userId, walletId, address, publicKeyDer });
}

/** The options of {@link resolvePrivyUserIds}. */
export interface ResolvePrivyUserIdsOptions {
  /** The app's `PrivyClient` (only `users()` is called). */
  readonly client: Pick<PrivyNodeClient, "users">;
  /** Email addresses, distinct, at most 100. */
  readonly emails: readonly string[];
  /** Creates a Privy user (with that email linked, no wallet) for an email Privy has none for. */
  readonly createMissing?: boolean;
}

/**
 * Privy's user for each email (`users().getByEmailAddress`), as canonical user IDs (without `did:privy:`), keyed by the
 * email as given. An email without a user is absent from the map, unless `createMissing` creates one. Use the IDs in a
 * key quorum's `userIds`.
 */
export async function resolvePrivyUserIds(
  options: ResolvePrivyUserIdsOptions,
): Promise<ReadonlyMap<string, string>> {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.users !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const emails: unknown = options.emails;
  if (
    !Array.isArray(emails) ||
    emails.length > MAX_RESOLVED_EMAILS ||
    new Set(emails).size !== emails.length
  ) {
    throw invalid(
      `emails must be a list of at most ${String(MAX_RESOLVED_EMAILS)} distinct addresses.`,
    );
  }
  const addresses = emails.map(readEmail);
  if (
    options.createMissing !== undefined &&
    typeof options.createMissing !== "boolean"
  ) {
    throw invalid("createMissing must be a boolean.");
  }
  const { client } = options;
  const resolved = new Map<string, string>();
  for (const email of addresses) {
    let user = await userByEmail(client, email);
    if (user === undefined && options.createMissing === true) {
      try {
        user = await client.users().create({
          linked_accounts: [{ type: "email", address: email }],
        });
      } catch (error) {
        const raced =
          privyErrorStatus(error) === 409
            ? await userByEmail(client, email)
            : undefined;
        if (raced === undefined) {
          throw privyFailure(error, "identity", "user creation");
        }
        user = raced;
      }
    }
    if (user !== undefined) resolved.set(email, readUserId(user));
  }
  return resolved;
}

/** The options of {@link listPrivyCantonWallets}. */
export interface ListPrivyCantonWalletsOptions {
  /** The app's `PrivyClient` (only `wallets()` is called). */
  readonly client: Pick<PrivyNodeClient, "wallets">;
  /** Whose wallets: a user's (by ID), or those an authorization key owns (its P-256 public key, base64 DER SPKI). */
  readonly owner:
    { readonly userId: string } | { readonly publicKeyDer: string };
  /** Archived wallets too (Privy hides them by default). */
  readonly includeArchived?: boolean;
  /** The `next` cursor of the previous page. */
  readonly cursor?: string;
}

/** One `canton` wallet of {@link listPrivyCantonWallets}. */
export interface PrivyCantonWalletSummary {
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Privy's `address`: the key's Canton fingerprint. */
  readonly address: string;
  /** The wallet's Ed25519 public key, canonical DER base64 (checked against `address`). */
  readonly publicKeyDer: string;
  /** Whether Privy archived it: an archived wallet signs nothing. */
  readonly archived: boolean;
  /** The app's external ID, when the wallet has one (server wallets). */
  readonly externalId?: string;
}

/**
 * One page of Privy's `canton` wallets for a user or an authorization key (`wallets().list({ user_id |
 * authorization_key, chain_type: "canton", include_archived, cursor })`). Each wallet's key is checked against its
 * address. `next` is the cursor of the following page, absent on the last.
 */
export async function listPrivyCantonWallets(
  options: ListPrivyCantonWalletsOptions,
): Promise<{
  readonly wallets: readonly PrivyCantonWalletSummary[];
  readonly next?: string;
}> {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.wallets !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const owner: unknown = options.owner;
  let filter: { user_id: string } | { authorization_key: string };
  if (isRecord(owner) && "userId" in owner && !("publicKeyDer" in owner)) {
    const user = readUserReference({ userId: owner.userId });
    if (!("userId" in user))
      throw invalid("owner.userId must be a Privy user ID.");
    filter = { user_id: privyDid(user.userId) };
  } else if (
    isRecord(owner) &&
    "publicKeyDer" in owner &&
    !("userId" in owner)
  ) {
    filter = { authorization_key: p256PublicKeyDer(owner.publicKeyDer) };
  } else {
    throw invalid("owner must be { userId } or { publicKeyDer }.");
  }
  if (
    options.includeArchived !== undefined &&
    typeof options.includeArchived !== "boolean"
  ) {
    throw invalid("includeArchived must be a boolean.");
  }
  if (
    options.cursor !== undefined &&
    (typeof options.cursor !== "string" || !options.cursor)
  ) {
    throw invalid("cursor must be the previous page's next cursor.");
  }
  let page: {
    readonly data: readonly Wallet[];
    readonly next_cursor?: string | null;
  };
  try {
    page = await options.client.wallets().list({
      ...filter,
      chain_type: "canton",
      ...(options.includeArchived === true ? { include_archived: true } : {}),
      ...(options.cursor !== undefined ? { cursor: options.cursor } : {}),
    });
  } catch (error) {
    throw privyFailure(error, "wallet", "wallet listing");
  }
  if (!isRecord(page) || !Array.isArray(page.data)) throw invalidListing();
  const wallets = (page.data as readonly unknown[]).map((wallet) => {
    if (
      !isRecord(wallet) ||
      wallet.chain_type !== "canton" ||
      typeof wallet.id !== "string" ||
      !wallet.id ||
      typeof wallet.address !== "string" ||
      !wallet.address
    ) {
      throw invalidListing();
    }
    const publicKeyDer = privyCantonWalletPublicKeyDer({
      address: wallet.address,
      publicKey:
        typeof wallet.public_key === "string" ? wallet.public_key : undefined,
    });
    return Object.freeze({
      walletId: wallet.id,
      address: wallet.address,
      publicKeyDer,
      archived: wallet.archived_at != null,
      ...(typeof wallet.external_id === "string" && wallet.external_id
        ? { externalId: wallet.external_id }
        : {}),
    });
  });
  const next: unknown = page.next_cursor;
  return Object.freeze({
    wallets: Object.freeze(wallets),
    ...(typeof next === "string" && next ? { next } : {}),
  });
}

interface UserWalletRef {
  readonly address: string;
  readonly walletId: string;
}

/**
 * The user's unarchived `canton` wallets: the linked accounts' (which may be incomplete, or lack an ID) merged by
 * address with Privy's wallet listing (archived ones included, then set aside). A linked wallet the listing does not
 * name is refused (no ID to sign with); one it names archived is not the user's wallet. `archivedWalletIds` are the
 * user's archived canton wallets: with no unarchived one, the user's wallet is archived (never replaced).
 */
async function userCantonWallets(
  client: Pick<PrivyNodeClient, "wallets">,
  user: User,
  userId: string,
): Promise<{
  readonly wallets: UserWalletRef[];
  readonly archivedWalletIds: string[];
}> {
  const linked = new Map<string, string | undefined>();
  const accounts: unknown = isRecord(user) ? user.linked_accounts : undefined;
  if (Array.isArray(accounts)) {
    for (const account of accounts as unknown[]) {
      if (
        isRecord(account) &&
        account.type === "wallet" &&
        account.chain_type === "canton" &&
        account.wallet_client_type === "privy" &&
        typeof account.address === "string" &&
        account.address
      ) {
        linked.set(
          account.address,
          typeof account.id === "string" && account.id ? account.id : undefined,
        );
      }
    }
  }
  const listed = new Map<string, string>();
  const archived = new Map<string, string>();
  let cursor: string | undefined;
  let pages = 0;
  do {
    pages += 1;
    if (pages > MAX_LISTED_PAGES) throw invalidListing();
    let page: {
      readonly data: readonly Wallet[];
      readonly next_cursor?: string | null;
    };
    try {
      page = await client.wallets().list({
        user_id: privyDid(userId),
        chain_type: "canton",
        include_archived: true,
        ...(cursor !== undefined ? { cursor } : {}),
      });
    } catch (error) {
      throw privyFailure(error, "wallet", "wallet listing");
    }
    if (!isRecord(page) || !Array.isArray(page.data)) throw invalidListing();
    for (const wallet of page.data as readonly unknown[]) {
      if (
        !isRecord(wallet) ||
        wallet.chain_type !== "canton" ||
        typeof wallet.id !== "string" ||
        !wallet.id ||
        typeof wallet.address !== "string" ||
        !wallet.address
      ) {
        continue;
      }
      if (wallet.archived_at != null) {
        archived.set(wallet.address, wallet.id);
        if (archived.size > MAX_USER_WALLETS) throw invalidListing();
        continue;
      }
      listed.set(wallet.address, wallet.id);
      if (listed.size > MAX_USER_WALLETS) throw invalidListing();
    }
    const next: unknown = page.next_cursor;
    cursor = typeof next === "string" && next ? next : undefined;
  } while (cursor !== undefined);

  const wallets: UserWalletRef[] = [];
  for (const address of new Set([...linked.keys(), ...listed.keys()])) {
    // Privy may keep an archived wallet among the linked accounts: the listing says it is archived.
    if (!listed.has(address) && archived.has(address)) continue;
    const linkedId = linked.get(address);
    const listedId = listed.get(address);
    if (
      linkedId !== undefined &&
      listedId !== undefined &&
      linkedId !== listedId
    ) {
      throw invalidUser();
    }
    const walletId = listedId ?? linkedId;
    if (walletId === undefined) {
      throw new CantonPrivyError(
        "PRIVY_INVALID_RESPONSE",
        "wallet",
        "Privy named the user's canton wallet without its wallet ID.",
      );
    }
    wallets.push({ address, walletId });
  }
  return { wallets, archivedWalletIds: [...archived.values()] };
}

/** The existing wallet's additional signers must be exactly the requested signer with exactly its override policies. */
function checkSigner(
  wallet: Wallet,
  signer: { readonly signerId: string; readonly policyIds: readonly string[] },
  walletId: string,
): void {
  const signers: unknown = wallet.additional_signers;
  const entries = Array.isArray(signers) ? (signers as unknown[]) : [];
  const entry = entries.find(
    (candidate) =>
      isRecord(candidate) && candidate.signer_id === signer.signerId,
  );
  if (!isRecord(entry)) {
    throw new CantonPrivyError(
      "SIGNER_NOT_GRANTED",
      "wallet",
      "The user's canton wallet does not have the app's key quorum as a signer: the user grants it in the browser.",
      { safeContext: { walletId, keyQuorumId: signer.signerId } },
    );
  }
  const overrides: unknown = entry.override_policy_ids ?? [];
  if (
    !Array.isArray(overrides) ||
    overrides.length !== signer.policyIds.length ||
    !signer.policyIds.every((id) => overrides.includes(id))
  ) {
    throw new CantonPrivyError(
      "WALLET_POLICY_MISMATCH",
      "wallet",
      "The app's signer on the user's canton wallet has another override policy.",
      { safeContext: { walletId, keyQuorumId: signer.signerId } },
    );
  }
}

/** Privy's user for an email, or undefined when Privy has none (404). */
async function userByEmail(
  client: Pick<PrivyNodeClient, "users">,
  email: string,
): Promise<User | undefined> {
  try {
    return await client.users().getByEmailAddress({ address: email });
  } catch (error) {
    if (privyErrorStatus(error) === 404) return undefined;
    throw privyFailure(error, "identity", "user lookup");
  }
}

function readUserReference(
  value: unknown,
): { userId: string } | { email: string } {
  if (isRecord(value) && "userId" in value && !("email" in value)) {
    const id = value.userId;
    if (
      typeof id !== "string" ||
      id.trim() !== id ||
      !canonicalPrivyUserId(id) ||
      /[\s/?#]/u.test(id)
    ) {
      throw invalid("user.userId must be a Privy user ID.");
    }
    return { userId: canonicalPrivyUserId(id) };
  }
  if (isRecord(value) && "email" in value && !("userId" in value)) {
    return { email: readEmail(value.email) };
  }
  throw invalid("user must be { userId } or { email }.");
}

function readEmail(value: unknown): string {
  if (
    typeof value !== "string" ||
    value.length > MAX_EMAIL_LENGTH ||
    !/^[^\s@]+@[^\s@]+$/u.test(value)
  ) {
    throw invalid("Each email must be one address without spaces.");
  }
  return value;
}

function readDelegatedSigner(
  value: unknown,
):
  | { readonly signerId: string; readonly policyIds: readonly string[] }
  | undefined {
  if (value === undefined) return undefined;
  if (
    !isRecord(value) ||
    typeof value.signerId !== "string" ||
    !value.signerId ||
    value.signerId.trim() !== value.signerId
  ) {
    throw invalid("delegatedSigner.signerId must be a Privy key quorum ID.");
  }
  const policyIds: unknown = value.policyIds ?? [];
  if (
    !Array.isArray(policyIds) ||
    policyIds.length > 1 ||
    !policyIds.every(
      (id: unknown) => typeof id === "string" && id !== "" && id.trim() === id,
    )
  ) {
    throw invalid(
      "delegatedSigner.policyIds must hold at most one Privy policy ID (Privy's limit).",
    );
  }
  return { signerId: value.signerId, policyIds: policyIds as string[] };
}

/** Privy's user ID, canonical; `PRIVY_INVALID_RESPONSE` when the answer has none. */
function readUserId(user: unknown): string {
  const id: unknown = isRecord(user) ? user.id : undefined;
  if (typeof id !== "string" || !canonicalPrivyUserId(id)) throw invalidUser();
  return canonicalPrivyUserId(id);
}

/**
 * The idempotency key of a user's canton wallet creation: `stableId("privy_user_wallet", [userId, signerId,
 * ...overridePolicyIds])`, the policy IDs sorted. A retry of the same creation is the same request at Privy; another
 * signer or override is another request. A user with an archived wallet never reaches a creation.
 */
function userWalletIdempotencyKey(
  userId: string,
  signer: PrivyDelegatedSignerRequest | undefined,
): string {
  return deriveCantonPrivyStableId("privy_user_wallet", [
    canonicalPrivyUserId(userId),
    signer?.signerId ?? "",
    ...[...(signer?.policyIds ?? [])].sort(),
  ]);
}

/** The `did:privy:` form Privy's user routes and quorums carry. */
function privyDid(userId: string): string {
  return `did:privy:${canonicalPrivyUserId(userId)}`;
}

function invalidUser(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "identity",
    "Privy returned an invalid user.",
  );
}

function invalidListing(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned an invalid wallet listing.",
  );
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
