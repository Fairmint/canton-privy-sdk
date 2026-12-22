/**
 * The `user` wallet kind: Privy's `canton` embedded wallet in the browser (taken structurally; the SDK does not
 * import Privy), its CIP-0103 provider and party onboarding.
 */

import { CantonPrivyError } from "../core/errors.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import type {
  CantonPrivyPartyDiscovery,
  CantonPrivyPartyResult,
} from "../core/party.js";
import { privyCantonWalletPublicKeyDer } from "../core/privy-keys.js";
import type { CantonPrivyTransport } from "../core/wire.js";
import { isRecord } from "../internal/cip103.js";
import {
  type Cip103Provider,
  createCip103ProviderCore,
} from "../provider/core.js";
import { listPartiesCore, runOnboardingCore } from "../provider/onboarding.js";
import { requireWalletKind } from "../provider/seam.js";
import { createUserSeam } from "./user-seam.js";

/**
 * The app's own approval of a signature: resolve true only after the user agreed in the app's UI, false when the user
 * declined (4001, `USER_REJECTED` in onboarding). Any other value, or a throw, is the app failing, not the user
 * declining: reported as a failure, never 4001, and nothing is signed. Privy shows no approval UI for a `canton` wallet's raw-hash signature (`useSignRawHash` takes no UI
 * options), so this is the only consent. Every request is approved after the backend prepared it, so approval spends
 * the prepared operation's lifetime (5 minutes by default). `async () => true` is an explicit opt-in to unattended
 * signing by any script running in the page. `signal` aborts when the provider disconnects or the prepared operation
 * expires: close the dialog then. An expired request ends as `SIGNING_REQUEST_EXPIRED`, not submitted, and a later answer
 * signs nothing. A message has no expiry. The provider and onboarding keep a thrown `CantonPrivyError`
 * `INVALID_SIGNING_REQUEST` (a request too large to show in full) as it is.
 */
export type CantonPrivyAppConfirm = (
  intent: CantonPrivySigningIntent,
  options: { readonly signal: AbortSignal },
) => Promise<boolean>;

/** The user's Privy `canton` wallet: a linked account of `usePrivy().user` (Privy's `WalletWithMetadata`). */
export interface PrivyCantonBrowserWallet {
  /**
   * Privy's wallet ID (`WalletWithMetadata.id`), when Privy gives one: the `walletId` Privy's server APIs (signers,
   * policies, intents) take for this wallet. Kept as given; the SDK never derives it.
   */
  readonly id?: string | null;
  /** Privy's `canton` address: the Canton fingerprint of the wallet's key (`1220` and 64 lowercase hex characters). */
  readonly address: string;
  /**
   * Privy's public key for the wallet, hex (`00` and the 32-byte Ed25519 key). Required to sign or list parties: the
   * address is only the key's fingerprint, and it must be exactly the fingerprint of this key.
   */
  readonly publicKey?: string | null;
  /** `canton` when given; any other chain type is refused. */
  readonly chainType?: string;
  /** `privy` (Privy's embedded wallet) when given; any other wallet client is refused. */
  readonly walletClientType?: string;
}

/** What the SDK passes to Privy's `signRawHash`: the wallet's address, `chainType: "canton"`, and the hash as `0x` hex. */
export interface PrivyCantonSignRawHashInput {
  /** The wallet's address: its key's Canton fingerprint. */
  readonly address: string;
  /**
   * Always `"canton"`. Typed as a string so Privy's own `signRawHash` is assignable while its published types predate
   * `canton` in `CurveSigningChainType`.
   */
  readonly chainType: string;
  /** The prepared hash (or message bytes) to sign, unchanged: no rehash and no prefix. */
  readonly hash: `0x${string}`;
}

/**
 * Whether `wallet` is a Privy `canton` embedded wallet: an address, and no other chain type or wallet client. Internal:
 * {@link userWallet} finds the wallet for the app.
 */
export function isCantonEmbeddedWallet(
  wallet: PrivyCantonBrowserWallet | null | undefined,
): boolean {
  if (!isRecord(wallet) || typeof wallet["address"] !== "string") return false;
  const chainType: unknown = wallet["chainType"];
  const walletClientType: unknown = wallet["walletClientType"];
  return (
    (chainType === undefined || chainType === "canton") &&
    (walletClientType === undefined || walletClientType === "privy")
  );
}

/** The user's Privy `canton` wallet, and the app's own approval of each signature. Build it with {@link userWallet}. */
export interface CantonPrivyUserWallet<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  readonly kind: "user";
  /** The Privy wallet it signs with. */
  readonly privyWallet: TWallet;
  /**
   * Privy's wallet ID (`WalletWithMetadata.id`), as Privy gave it, or null. Privy's server APIs (signers, policies,
   * intents) take it. The SDK never derives it.
   */
  readonly walletId?: string | null;
  /**
   * `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains` (or `@privy-io/expo/extended-chains`).
   * Called with the wallet's address, `chainType: "canton"` and the hash; Privy shows no approval UI. With MFA on the
   * wallet it may show its MFA verification, and the user cancelling it is a decline (4001); any other rejection is a
   * failure. Its signature is verified against the wallet's key before anything is submitted.
   */
  signRawHash(input: PrivyCantonSignRawHashInput): Promise<unknown>;
  /** Required: the app's approval of every signature (see {@link CantonPrivyAppConfirm}). */
  readonly appConfirm: CantonPrivyAppConfirm;
  /** How long Privy may take to sign once approved. Defaults to 120 seconds; at most 5 minutes. */
  readonly signingTimeoutMs?: number;
}

/**
 * One Privy linked account, structurally. `@privy-io/react-auth` names the fields in camelCase (`linkedAccounts`,
 * `chainType`, `walletClientType`, `publicKey`); `@privy-io/expo` in snake_case (`linked_accounts`, `chain_type`,
 * `wallet_client_type`, `public_key`). Both are read.
 */
export interface PrivyLinkedAccountLike {
  readonly type?: string;
  /** The wallet's Privy ID (Privy's `WalletWithMetadata.id`). */
  readonly id?: string | null;
  /** The wallet's address (Privy's `WalletWithMetadata.address`). */
  readonly address?: string;
  /** The wallet's public key (Privy's `WalletWithMetadata.publicKey`). */
  readonly publicKey?: string | null;
  readonly walletClientType?: string;
  readonly chainType?: string;
  /** `@privy-io/expo`'s spelling of `publicKey`. */
  readonly public_key?: string | null;
  /** `@privy-io/expo`'s spelling of `walletClientType`. */
  readonly wallet_client_type?: string;
  /** `@privy-io/expo`'s spelling of `chainType`. */
  readonly chain_type?: string;
}

/**
 * Privy's `user` (`usePrivy().user` from `@privy-io/react-auth` or `@privy-io/expo`), structurally: its linked
 * accounts, and its `id` where given (`createCantonPrivySession` treats a change of `id` as another user).
 */
export interface PrivyUserLike {
  /** The Privy user ID. */
  readonly id?: string | null;
  /** The user's linked accounts, wallets included. */
  readonly linkedAccounts?: readonly PrivyLinkedAccountLike[] | null;
  /** `@privy-io/expo`'s spelling of `linkedAccounts`. */
  readonly linked_accounts?: readonly PrivyLinkedAccountLike[] | null;
}

/** Each snake_case account's camelCase view, kept so the same account always gives the same object. */
const CAMEL_VIEWS = new WeakMap<object, PrivyCantonBrowserWallet>();

/** The user's linked accounts, whichever SDK spelled them, or an empty list. */
function linkedAccountsOf(user: PrivyUserLike | null | undefined): unknown[] {
  if (!isRecord(user)) return [];
  const camel: unknown = user["linkedAccounts"];
  if (Array.isArray(camel)) return camel;
  const snake: unknown = user["linked_accounts"];
  return Array.isArray(snake) ? snake : [];
}

/** A linked account's field under either spelling. */
function field(account: Record<string, unknown>, camel: string, snake: string) {
  return account[camel] !== undefined ? account[camel] : account[snake];
}

/** Whether a linked account is a Privy `canton` embedded wallet (its address may not be filled in yet). */
function isLinkedCantonAccount(
  account: unknown,
): account is Record<string, unknown> {
  return (
    isRecord(account) &&
    account["type"] === "wallet" &&
    field(account, "walletClientType", "wallet_client_type") === "privy" &&
    field(account, "chainType", "chain_type") === "canton"
  );
}

/** A linked `canton` embedded wallet as the SDK reads it: the account itself when camelCase, else its camelCase view. */
function cantonWalletOf(account: unknown): PrivyCantonBrowserWallet | null {
  if (!isLinkedCantonAccount(account) || typeof account["address"] !== "string")
    return null;
  if (account["chainType"] === "canton")
    return account as unknown as PrivyCantonBrowserWallet;
  const known = CAMEL_VIEWS.get(account);
  if (known) return known;
  const publicKey = account["public_key"];
  const id = account["id"];
  const view: PrivyCantonBrowserWallet = Object.freeze({
    address: account["address"],
    chainType: "canton",
    walletClientType: "privy",
    ...(typeof publicKey === "string" ? { publicKey } : {}),
    ...(typeof id === "string" ? { id } : {}),
  });
  CAMEL_VIEWS.set(account, view);
  return view;
}

/**
 * The user's linked Privy `canton` embedded wallets, in Privy's order (Privy has no wallet-list hook for extended
 * chains, so its linked accounts are the list). Internal: the session's default wallet list.
 */
export function linkedCantonWallets(
  user: PrivyUserLike | null | undefined,
): readonly PrivyCantonBrowserWallet[] {
  const wallets: PrivyCantonBrowserWallet[] = [];
  for (const account of linkedAccountsOf(user)) {
    const wallet = cantonWalletOf(account);
    if (wallet) wallets.push(wallet);
  }
  return wallets;
}

/**
 * Whether the user links a Privy `canton` embedded wallet: any at all (even one whose address Privy has not filled in
 * yet), or the one at `address`. Internal: the session's create guard.
 */
export function linksCantonWallet(
  user: PrivyUserLike | null | undefined,
  address?: string,
): boolean {
  return linkedAccountsOf(user).some(
    (account) =>
      isLinkedCantonAccount(account) &&
      (address === undefined || account["address"] === address),
  );
}

/**
 * The addresses of `excludedWalletAddresses` as a set. Refuses anything but an array of strings: a deny list that
 * cannot be read must not let an organization's wallet through as the user's own. Internal.
 */
export function excludedAddressSet(
  value: readonly string[] | undefined,
  name = "excludedWalletAddresses",
): ReadonlySet<string> {
  if (value === undefined) return EMPTY_ADDRESSES;
  if (
    !Array.isArray(value) ||
    !(value as readonly unknown[]).every((entry) => typeof entry === "string")
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${name} must be an array of canton addresses.`,
    );
  }
  return value.length === 0 ? EMPTY_ADDRESSES : new Set(value);
}

const EMPTY_ADDRESSES: ReadonlySet<string> = new Set<string>();

/** Whether a linked account is a `canton` wallet (any wallet client) at one of `excluded`. */
function isExcludedCantonAccount(
  account: unknown,
  excluded: ReadonlySet<string>,
): boolean {
  return (
    isRecord(account) &&
    account["type"] === "wallet" &&
    field(account, "chainType", "chain_type") === "canton" &&
    typeof account["address"] === "string" &&
    excluded.has(account["address"])
  );
}

/**
 * The user as their own: a copy of `user` without the linked `canton` wallets at `excludedWalletAddresses` (Canton
 * fingerprints, compared exactly), in both spellings (`linkedAccounts` and `linked_accounts`). Its `id` and every other
 * field and linked account are kept as they are (the same account objects). `user` itself is returned when it links
 * none of them (and `null` or `undefined` as given).
 *
 * Privy lists every `canton` wallet owned by a key quorum the user is a member of (an organization's wallet) among the
 * user's linked accounts, with the same fields as the user's own embedded wallet. Pass the addresses your backend
 * classified as not the user's own, so nothing reads an organization's wallet as the user's: the session takes the
 * same list as `excludedWalletAddresses` in `update()`.
 */
export function personalPrivyUser<
  TUser extends PrivyUserLike | null | undefined,
>(user: TUser, excludedWalletAddresses: readonly string[]): TUser {
  const excluded = excludedAddressSet(excludedWalletAddresses);
  return personalUserOf(user, excluded);
}

/** {@link personalPrivyUser} over a checked set. Internal. */
export function personalUserOf<TUser extends PrivyUserLike | null | undefined>(
  user: TUser,
  excluded: ReadonlySet<string>,
): TUser {
  if (excluded.size === 0 || !isRecord(user)) return user;
  let copy: Record<string, unknown> | null = null;
  for (const key of ["linkedAccounts", "linked_accounts"] as const) {
    const accounts: unknown = user[key];
    if (!Array.isArray(accounts)) continue;
    const kept = (accounts as readonly unknown[]).filter(
      (account) => !isExcludedCantonAccount(account, excluded),
    );
    if (kept.length === accounts.length) continue;
    copy ??= { ...user };
    copy[key] = Object.freeze(kept);
  }
  return copy === null ? user : (copy as TUser);
}

/** The options of {@link userWallet}. */
export interface CantonPrivyUserWalletOptions {
  /** `usePrivy().user` (from `@privy-io/react-auth` or `@privy-io/expo`). */
  readonly user: PrivyUserLike | null | undefined;
  /** `useSignRawHash().signRawHash` from Privy's `extended-chains` entry. */
  readonly signRawHash: CantonPrivyUserWallet["signRawHash"];
  /**
   * The app's approval dialog: the only consent to every signature (see {@link CantonPrivyAppConfirm}).
   * `useConfirmQueue()` from `/react` or `createCantonPrivyConfirmQueue().confirm` give one.
   */
  readonly confirm: CantonPrivyAppConfirm;
  /** Picks this wallet when the user has more than one `canton` wallet. Defaults to the first one Privy lists. */
  readonly address?: string;
  /**
   * Linked `canton` wallets that are not the user's own (an organization's key-quorum wallet the user is a member of,
   * as the app's backend lists them): never picked, by default or by `address`. See {@link personalPrivyUser}.
   */
  readonly excludedWalletAddresses?: readonly string[];
  /** How long Privy may take to sign once approved. Defaults to 120 seconds; at most 5 minutes. */
  readonly signingTimeoutMs?: number;
}

/**
 * The user's Privy `canton` embedded wallet, ready for {@link connectCantonPrivy}'s `listParties`, `onboard` and
 * `connect`. It reads the wallet from `user`'s linked accounts (the first one, or the one at `address`, never one of
 * `excludedWalletAddresses`) and keeps
 * Privy's wallet ID as `walletId`. It throws `CantonPrivyError` `NO_CANTON_WALLET` when the user has none: create one
 * with Privy's `useCreateWallet()` (`{ chainType: "canton" }`) first. `confirm` resolving false, or the user cancelling
 * Privy's MFA step, is the user declining: the provider rejects with a `CantonProviderError` 4001 and onboarding with
 * a `CantonPrivyError` `USER_REJECTED` (`isCantonPrivyUserRejection` recognizes both).
 */
export function userWallet(
  options: CantonPrivyUserWalletOptions,
): CantonPrivyUserWallet {
  if (!isRecord(options)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "userWallet takes { user, signRawHash, confirm }.",
    );
  }
  const excluded = excludedAddressSet(options.excludedWalletAddresses);
  const wallets = linkedCantonWallets(personalUserOf(options.user, excluded));
  const wanted = options.address;
  const privyWallet =
    wanted === undefined
      ? wallets[0]
      : wallets.find((wallet) => wallet.address === wanted);
  if (!privyWallet) {
    throw new CantonPrivyError(
      "NO_CANTON_WALLET",
      "wallet",
      wanted === undefined
        ? 'The Privy user has no canton embedded wallet: create one with useCreateWallet({ chainType: "canton" }).'
        : excluded.has(wanted)
          ? "The Privy user has no canton embedded wallet of the user's own at this address."
          : "The Privy user has no canton embedded wallet at this address.",
    );
  }
  const walletId = typeof privyWallet.id === "string" ? privyWallet.id : null;
  return Object.freeze({
    kind: "user" as const,
    privyWallet,
    walletId,
    signRawHash: options.signRawHash,
    appConfirm: options.confirm,
    ...(options.signingTimeoutMs !== undefined
      ? { signingTimeoutMs: options.signingTimeoutMs }
      : {}),
  });
}

/** The options of {@link createCantonPrivyProvider}. */
export interface CantonPrivyProviderOptions<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  /** The user's wallet, from `userWallet`. */
  readonly wallet: CantonPrivyUserWallet<TWallet>;
  /** The backend's binding audience. */
  readonly audience: string;
  /** The party whose namespace is the wallet key's fingerprint. Pass it only after onboarding completed. */
  readonly partyId: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  /** The transport to the app's server, from `createCantonPrivyFetchTransport` or `connection.transport`. */
  readonly transport: CantonPrivyTransport;
  /** An extra `signMessage` policy; every message the built-in checks accept is allowed by default. */
  readonly allowMessage?: (message: string) => boolean;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours
   * (`MAX_PREPARED_TTL_MS`). Must be at least the backend's `ttlMs`.
   */
  readonly maxPreparedTtlMs?: number;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/**
 * A CIP-0103 provider whose party's key is the user's Privy `canton` wallet (`wallet.kind: "user"`). It reaches the
 * app's server, the Canton node hosting the party, through `transport` (usually {@link createCantonPrivyFetchTransport}).
 * {@link connectCantonPrivy}'s `connect` calls it with the server's `audience` and `networkId`.
 *
 * A write is: backend `prepare`, the user's approval of the prepared operation (`appConfirm`), Privy's raw-hash
 * Ed25519 signature over the prepared hash (verified here against the party's key), backend `execute`. See the README
 * for the error codes.
 */
export async function createCantonPrivyProvider<
  TWallet extends PrivyCantonBrowserWallet,
>(options: CantonPrivyProviderOptions<TWallet>): Promise<Cip103Provider> {
  requireWalletKind(options.wallet, "user");
  const now = options.now ?? Date.now;
  return createCip103ProviderCore({
    seam: createUserSeam(options.wallet, now),
    audience: options.audience,
    partyId: options.partyId,
    networkId: options.networkId,
    client: options.transport,
    ...(options.allowMessage !== undefined
      ? { allowMessage: options.allowMessage }
      : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
  });
}

/** The options of {@link listCantonPrivyParties}. */
export interface ListCantonPrivyPartiesOptions<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  /** The user's wallet, from `userWallet`. */
  readonly wallet: CantonPrivyUserWallet<TWallet>;
  /** The transport to the app's server. */
  readonly transport: CantonPrivyTransport;
  /**
   * The base of the suggested hint for a new party. Defaults to `wallet`. Public and permanent: never personal data.
   */
  readonly hintBase?: string;
  /** Aborts the read. */
  readonly signal?: AbortSignal;
}

/**
 * Every party of the user's Privy wallet key that this participant knows (`partyId`, `partyHint`, `hostedHere`), and a
 * short `suggestedHint` the backend confirmed free, before any onboarding: show the parties as "found" and offer
 * "create another". Parties of the same key on other participants are not visible here. Read-only (backend
 * `listParties`): no approval, no signature, nothing submitted or recorded.
 *
 * `hintBase` is the suggestion's base (defaults to `wallet`). The hint is part of the party ID, which is public and
 * permanent on the Canton ledger: use an app label or a nickname the user picks, never a name, email or other personal
 * data. `complete: false` means this participant's list could not be read to the end; the suggested hints were then
 * looked up exactly. A listing failure (-32601, 4100 and 4200 included) rejects, not submitted. Choose a party, then
 * pass its `partyHint` (or a new one) to {@link onboardCantonPrivyParty}.
 */
export async function listCantonPrivyParties<
  TWallet extends PrivyCantonBrowserWallet,
>(
  options: ListCantonPrivyPartiesOptions<TWallet>,
): Promise<CantonPrivyPartyDiscovery> {
  requireWalletKind(options.wallet, "user");
  return listPartiesCore({
    client: options.transport,
    publicKeyDer: cantonWalletKey(options.wallet.privyWallet),
    ...(options.hintBase !== undefined ? { hintBase: options.hintBase } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/** The options of {@link onboardCantonPrivyParty}. */
export interface OnboardCantonPrivyPartyOptions<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  /** The user's wallet, from `userWallet`. */
  readonly wallet: CantonPrivyUserWallet<TWallet>;
  /** The server's `audience`: a prepared operation for another one is refused. */
  readonly audience: string;
  /** The transport to the app's server. */
  readonly transport: CantonPrivyTransport;
  /** The client's idempotency key for this onboarding. Defaults to a stable ID of the audience and party. */
  readonly requestId?: string;
  /**
   * The party ID's hint: the part before `::`. Defaults to an existing hosted party, else a short new hint when the
   * participant's list is complete (see above).
   */
  readonly partyHint?: string;
  /**
   * The base of the new hint when `partyHint` is left out. Defaults to `wallet`. The hint is public and permanent on
   * the ledger: an app label or a user-picked nickname, never personal data.
   */
  readonly hintBase?: string;
  /** The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours. */
  readonly maxPreparedTtlMs?: number;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
  /**
   * Aborts the call. Once the signed topology was sent the outcome is unknown: a new call recovers the party if it
   * exists.
   */
  readonly signal?: AbortSignal;
}

/**
 * Creates or recovers the external party whose key is the user's Privy `canton` wallet (`wallet.kind: "user"`).
 *
 * Without `partyHint`, it reads the key's parties first (`listParties`): a hosted one is recovered (the first by hint:
 * with several, the pick is silent), else, when the list is complete, a new party is created under a short hint the
 * backend confirmed free (`hintBase`, else `wallet`, made unique). When the list is incomplete and shows no hosted
 * party (another may exist beyond it), it reads the list once more; still incomplete with none hosted, it rejects with
 * `STATE_CONFLICT` (retryable) before anything is prepared, approved or signed: list the parties and pass `partyHint`. Apps that let the user choose call
 * {@link listCantonPrivyParties} first and pass the chosen `partyHint`. The party ID is not derivable from the
 * key alone: store the returned `partyId`, or list it again.
 *
 * It then asks the backend for the exact party `partyHint::fingerprint` (`findParty`). When the participant has it,
 * the party is returned as `recovered` with no approval, no signature and no Privy UI. Otherwise: backend
 * `prepareParty`, the user's approval of the topology (`appConfirm`), Privy's raw-hash signature over its
 * multi-hash (verified here), backend `allocateParty`. A failed lookup rejects and never leads to a creation.
 *
 * Idempotent: the same key and hint always target the same party, and the default `requestId` is stable, so a retry
 * after a lost answer recovers the party (or the allocation reports `already-existed`). Topology signing is outside
 * CIP-0103, so this is the one call that is not a provider method; once it resolves, pass `partyId` to
 * {@link createCantonPrivyProvider}.
 */
export async function onboardCantonPrivyParty<
  TWallet extends PrivyCantonBrowserWallet,
>(
  options: OnboardCantonPrivyPartyOptions<TWallet>,
): Promise<CantonPrivyPartyResult> {
  requireWalletKind(options.wallet, "user");
  const now = options.now ?? Date.now;
  return runOnboardingCore({
    seam: createUserSeam(options.wallet, now),
    audience: options.audience,
    client: options.transport,
    ...(options.requestId !== undefined
      ? { requestId: options.requestId }
      : {}),
    ...(options.partyHint !== undefined
      ? { partyHint: options.partyHint }
      : {}),
    ...(options.hintBase !== undefined ? { hintBase: options.hintBase } : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/**
 * The wallet's Ed25519 key, after checking it is a Privy `canton` embedded wallet whose address is exactly its key's
 * Canton fingerprint.
 */
export function cantonWalletKey(privyWallet: PrivyCantonBrowserWallet): string {
  if (!isRecord(privyWallet) || typeof privyWallet.address !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privyWallet must be the user's Privy canton wallet.",
    );
  }
  if (!isCantonEmbeddedWallet(privyWallet)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privyWallet must be a Privy canton embedded wallet (chainType canton, walletClientType privy).",
    );
  }
  return privyCantonWalletPublicKeyDer(privyWallet);
}
