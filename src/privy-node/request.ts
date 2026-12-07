/** `verifyPrivyRequest`: a server's `authenticate` over Privy's access and identity tokens. */

import type { Wallet } from "@privy-io/node";
import { CantonPrivyError } from "../core/errors.js";
import { canonicalPrivyUserId } from "../core/privy-keys.js";
import {
  classifyPrivyCantonWallet,
  classifyPrivyCantonWalletRecord,
  type PrivyCantonWalletClassification,
} from "./classify.js";
import type {
  PrivyNodeKeyQuorums,
  PrivyNodeUtils,
  PrivyNodeWallets,
} from "./client.js";
import { isRecord, privyFailure } from "./records.js";

/** A Privy `canton` embedded wallet of the verified user. */
export interface PrivyVerifiedCantonWallet {
  /** Privy's `canton` address: the wallet key's Canton fingerprint. */
  readonly address: string;
  /** Privy's wallet ID, when Privy named it. */
  readonly walletId?: string;
}

/**
 * Who a request is, as Privy verified it: the user (canonical, without `did:privy:`) and their Canton wallets. Pass it
 * as `verifiedIdentity` to `assertPrivyIdentityLinkedCantonKey` (`/server`) in `policy.account`.
 */
export interface PrivyVerifiedIdentity {
  readonly userId: string;
  /** The user's `canton` embedded wallets: from the identity token, else from `wallets().list`. May be empty. */
  readonly cantonWallets: readonly PrivyVerifiedCantonWallet[];
}

/** What {@link verifyPrivyRequest}'s function returns for a verified request: the server's caller. */
export interface PrivyVerifiedCaller {
  /** The canonical Privy user ID: the server's rate-limit key and `onError` subject. */
  readonly subject: string;
  readonly identity: PrivyVerifiedIdentity;
}

/** {@link verifyPrivyRequest}'s options. */
export interface VerifyPrivyRequestOptions {
  /**
   * The app's `PrivyClient` (`utils().auth()` and `wallets().list` are called; with `personalWalletsOnly`, also
   * `wallets().get` and `keyQuorums().get`).
   */
  readonly client: {
    utils(): PrivyNodeUtils;
    wallets(): Pick<PrivyNodeWallets, "list"> &
      Partial<Pick<PrivyNodeWallets, "get">>;
    keyQuorums?(): Pick<PrivyNodeKeyQuorums, "get">;
  };
  /**
   * Keep only the user's own `canton` wallets in `cantonWallets`: each wallet (from the identity token or the listing)
   * is classified with `classifyPrivyCantonWallet`, and an organization's wallet (a key-quorum wallet the user is a
   * member of, which Privy lists among the user's linked accounts) is dropped. Needs `keyQuorums()` and
   * `wallets().get` on `client` (both checked at construction).
   *
   * Cost: each wallet not classified in the last minute costs a `wallets().get` (or a lookup by address) and, for a
   * wallet with an owner, a `keyQuorums().get`, at most 4 at a time. A verdict is kept for one minute per user and
   * wallet (up to 1,000 per `verifyPrivyRequest`, in memory), so a wallet moved to an organization's key quorum is
   * dropped within a minute. When the
   * identity token names `canton` wallets and none of them is the user's own, the listing is read too (a personal wallet
   * created since the token was issued). A Privy failure while classifying throws `PRIVY_UNAVAILABLE` or
   * `PRIVY_RATE_LIMITED` (never "not the user's own"), which `createCantonPrivyServer` answers 503. Defaults to false:
   * every linked `canton` embedded wallet is kept.
   */
  readonly personalWalletsOnly?: boolean;
  /** The request's access token. Default: `Authorization: Bearer <token>`. */
  readonly accessToken?: (request: Request) => string | null;
  /** The request's identity token. Default: the `privy-id-token` header. */
  readonly identityToken?: (request: Request) => string | null;
}

/** The most wallets the fallback listing reads (its pages included): a user has a handful. */
const MAX_LISTED_WALLETS = 100;
/** The most pages the fallback listing reads. */
const MAX_LISTED_PAGES = 10;
/** The longest token this reads: Privy's are far shorter. */
const MAX_TOKEN_LENGTH = 16_384;
/** `personalWalletsOnly`: the most wallets classified at once, per request. */
const PERSONAL_CLASSIFY_CONCURRENCY = 4;
/** `personalWalletsOnly`: how long a wallet's verdict is kept. */
const PERSONAL_CACHE_TTL_MS = 60_000;
/** `personalWalletsOnly`: the most verdicts kept per `verifyPrivyRequest`. */
const PERSONAL_CACHE_MAX_ENTRIES = 1_000;

/**
 * A server's `authenticate` over Privy: `createCantonPrivyServer({ authenticate: verifyPrivyRequest({ client }) })`.
 *
 * For each request it verifies the access token (`utils().auth().verifyAccessToken`) and the identity token
 * (`verifyIdentityToken`), and requires both to name the same user (compared canonically). The identity token's linked
 * `canton` embedded wallets are the user's Canton wallets; when it lists none (Privy warns the token's linked accounts
 * may be incomplete), they come from `wallets().list({ user_id, chain_type: "canton" })`, archived wallets excluded.
 *
 * Returns `{ subject, identity }`, or null (the server answers 401) when a token is missing, malformed, expired or
 * invalid, or the two name different users. A failure to list the wallets throws the mapped Privy failure
 * (`PRIVY_UNAVAILABLE`, `PRIVY_RATE_LIMITED` with `retryAfterMs`, ...), without Privy's error as its cause;
 * `createCantonPrivyServer` answers those two 503, anything else 401. Tokens are never logged, kept or put in an
 * error.
 */
export function verifyPrivyRequest(
  options: VerifyPrivyRequestOptions,
): (request: Request) => Promise<PrivyVerifiedCaller | null> {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.utils !== "function" ||
    typeof options.client.wallets !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "client must be a PrivyClient from @privy-io/node.",
    );
  }
  if (
    options.personalWalletsOnly !== undefined &&
    typeof options.personalWalletsOnly !== "boolean"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "personalWalletsOnly must be a boolean.",
    );
  }
  if (
    options.personalWalletsOnly === true &&
    (typeof options.client.keyQuorums !== "function" ||
      !hasWalletGet(options.client))
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "personalWalletsOnly needs a client with keyQuorums() and wallets().get: a PrivyClient from @privy-io/node.",
    );
  }
  const personalOnly = options.personalWalletsOnly === true;
  const verdicts = createVerdictCache();
  const readers = [options.accessToken, options.identityToken];
  if (
    readers.some(
      (reader) => reader !== undefined && typeof reader !== "function",
    )
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "accessToken and identityToken must be functions of the request.",
    );
  }
  const { client } = options;
  const readAccess = options.accessToken ?? bearerToken;
  const readIdentity =
    options.identityToken ??
    ((request: Request) => request.headers.get("privy-id-token"));

  return async (request) => {
    const accessToken = token(() => readAccess(request));
    const identityToken = token(() => readIdentity(request));
    if (accessToken === null || identityToken === null) return null;
    const auth = client.utils().auth();
    let accessUserId: string;
    let user: unknown;
    try {
      const [claims, identity] = await Promise.all([
        auth.verifyAccessToken(accessToken),
        auth.verifyIdentityToken(identityToken),
      ]);
      // Never the tokens or Privy's error (it may quote a claim): an invalid or expired token is a refusal.
      if (!isRecord(claims) || typeof claims.user_id !== "string") return null;
      accessUserId = claims.user_id;
      user = identity;
    } catch {
      return null;
    }
    if (!isRecord(user) || typeof user.id !== "string") return null;
    const subject = canonicalPrivyUserId(accessUserId);
    if (!subject || subject !== canonicalPrivyUserId(user.id)) return null;
    const tokenWallets = linkedCantonWallets(user.linked_accounts);
    let cantonWallets = tokenWallets;
    if (personalOnly && tokenWallets.length > 0) {
      cantonWallets = await personalTokenWallets(
        client,
        verdicts,
        subject,
        tokenWallets,
        request,
      );
    }
    // The listing when the token names no wallet, or (personalWalletsOnly) none of the user's own: a personal wallet
    // created since the token was issued is not in it yet.
    if (cantonWallets.length === 0) {
      const listed = await listedCantonWallets(client, accessUserId, request);
      cantonWallets = personalOnly
        ? await personalListedWallets(
            client,
            verdicts,
            subject,
            listed,
            request,
          )
        : listed.map((entry) => entry.wallet);
    }
    return Object.freeze({
      subject,
      identity: Object.freeze({
        userId: subject,
        cantonWallets: Object.freeze(cantonWallets),
      }),
    });
  };
}

/** `Authorization: Bearer <token>`, or null. */
function bearerToken(request: Request): string | null {
  const header = request.headers.get("authorization");
  const match = header ? /^Bearer +(\S+)$/iu.exec(header.trim()) : null;
  return match?.[1] ?? null;
}

/** A reader's token, or null when it gave none, a malformed one, or threw. */
function token(read: () => string | null): string | null {
  let value: unknown;
  try {
    value = read();
  } catch {
    return null;
  }
  return typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_TOKEN_LENGTH &&
    !/\s/u.test(value)
    ? value
    : null;
}

/** The identity token's linked Privy `canton` embedded wallets (snake case, as `@privy-io/node` returns them). */
function linkedCantonWallets(accounts: unknown): PrivyVerifiedCantonWallet[] {
  if (!Array.isArray(accounts)) return [];
  const wallets: PrivyVerifiedCantonWallet[] = [];
  for (const account of accounts) {
    if (
      !isRecord(account) ||
      account.type !== "wallet" ||
      account.chain_type !== "canton" ||
      account.wallet_client_type !== "privy" ||
      typeof account.address !== "string" ||
      !account.address
    ) {
      continue;
    }
    wallets.push(
      Object.freeze({
        address: account.address,
        ...(typeof account.id === "string" && account.id
          ? { walletId: account.id }
          : {}),
      }),
    );
  }
  return wallets;
}

/** Whether `client.wallets()` has `get` (a `PrivyClient`'s `wallets()` is a cheap accessor). */
function hasWalletGet(client: VerifyPrivyRequestOptions["client"]): boolean {
  try {
    const wallets: unknown = client.wallets();
    return isRecord(wallets) && typeof wallets["get"] === "function";
  } catch {
    return false;
  }
}

/** The client `personalWalletsOnly` classifies with (`wallets().get` and `keyQuorums()` checked at construction). */
function classifyingClient(client: VerifyPrivyRequestOptions["client"]) {
  return {
    wallets: () => {
      const wallets = client.wallets();
      return {
        get: wallets.get!.bind(wallets),
        list: wallets.list.bind(wallets),
      };
    },
    keyQuorums: () => client.keyQuorums!(),
  };
}

/** A wallet's verdict for one user: whether it is the user's own. */
interface VerdictCache {
  get(key: string): boolean | undefined;
  set(key: string, personal: boolean): void;
}

/** Verdicts kept {@link PERSONAL_CACHE_TTL_MS}, at most {@link PERSONAL_CACHE_MAX_ENTRIES} (the oldest dropped first). */
function createVerdictCache(): VerdictCache {
  const entries = new Map<string, { personal: boolean; until: number }>();
  return {
    get(key) {
      const entry = entries.get(key);
      if (entry === undefined) return undefined;
      if (entry.until <= Date.now()) {
        entries.delete(key);
        return undefined;
      }
      return entry.personal;
    },
    set(key, personal) {
      entries.delete(key);
      while (entries.size >= PERSONAL_CACHE_MAX_ENTRIES) {
        const oldest = entries.keys().next();
        if (oldest.done === true) break;
        entries.delete(oldest.value);
      }
      entries.set(key, { personal, until: Date.now() + PERSONAL_CACHE_TTL_MS });
    },
  };
}

/** The cache key of a user's wallet: the user, Privy's wallet ID (when known) and the address. */
function verdictKey(
  subject: string,
  wallet: PrivyVerifiedCantonWallet,
): string {
  return `${subject}\n${wallet.walletId ?? ""}\n${wallet.address}`;
}

/**
 * `classify` over `items`, at most {@link PERSONAL_CLASSIFY_CONCURRENCY} at a time, cached verdicts reused. The first
 * failure stops the remaining items from starting and is thrown once the running ones settle. A verdict is cached only
 * when it is evidence about a Privy record: "not found" is the record's absence at that moment (the lookup 404s while
 * the listing may still return it), so it is never cached and a later read decides again. It still counts as not
 * personal for this request (fail closed).
 */
async function personalVerdicts<T>(
  items: readonly T[],
  cache: VerdictCache,
  keyOf: (item: T) => string,
  classify: (item: T) => Promise<PrivyCantonWalletClassification>,
): Promise<boolean[]> {
  const verdicts: boolean[] = items.map(() => false);
  const pending: number[] = [];
  items.forEach((item, index) => {
    const cached = cache.get(keyOf(item));
    if (cached === undefined) pending.push(index);
    else verdicts[index] = cached;
  });
  let next = 0;
  let failure: { readonly error: unknown } | undefined;
  const worker = async () => {
    while (failure === undefined && next < pending.length) {
      const index = pending[next++] as number;
      const item = items[index] as T;
      try {
        const verdict = await classify(item);
        verdicts[index] = verdict.personal;
        if (verdict.personal || verdict.reason !== "privy-not-found")
          cache.set(keyOf(item), verdict.personal);
      } catch (error) {
        failure ??= { error };
      }
    }
  };
  await Promise.all(
    Array.from(
      { length: Math.min(PERSONAL_CLASSIFY_CONCURRENCY, pending.length) },
      worker,
    ),
  );
  if (failure !== undefined) throw failure.error;
  return verdicts;
}

/** The identity token's wallets that Privy reports as the user's own (`personalWalletsOnly`). */
async function personalTokenWallets(
  client: VerifyPrivyRequestOptions["client"],
  cache: VerdictCache,
  subject: string,
  wallets: readonly PrivyVerifiedCantonWallet[],
  request: Request,
): Promise<PrivyVerifiedCantonWallet[]> {
  const classifier = classifyingClient(client);
  const verdicts = await personalVerdicts(
    wallets,
    cache,
    (wallet) => verdictKey(subject, wallet),
    (wallet) =>
      classifyPrivyCantonWallet({
        client: classifier,
        userId: subject,
        wallet,
        signal: request.signal,
      }),
  );
  return wallets.filter((_, index) => verdicts[index] === true);
}

/** The listed wallets that Privy reports as the user's own (`personalWalletsOnly`): only owners are fetched. */
async function personalListedWallets(
  client: VerifyPrivyRequestOptions["client"],
  cache: VerdictCache,
  subject: string,
  listed: readonly ListedCantonWallet[],
  request: Request,
): Promise<PrivyVerifiedCantonWallet[]> {
  const classifier = classifyingClient(client);
  const verdicts = await personalVerdicts(
    listed,
    cache,
    (entry) => verdictKey(subject, entry.wallet),
    (entry) =>
      classifyPrivyCantonWalletRecord(
        classifier,
        subject,
        entry.wallet.address,
        entry.record,
        { signal: request.signal },
      ),
  );
  return listed
    .filter((_, index) => verdicts[index] === true)
    .map((entry) => entry.wallet);
}

/** A listed wallet: what the identity carries, and Privy's record of it. */
interface ListedCantonWallet {
  readonly wallet: PrivyVerifiedCantonWallet;
  readonly record: Wallet;
}

/** The user's unarchived `canton` wallets from Privy's listing, every page up to {@link MAX_LISTED_WALLETS}. */
async function listedCantonWallets(
  client: VerifyPrivyRequestOptions["client"],
  userId: string,
  request: Request,
): Promise<ListedCantonWallet[]> {
  const wallets: ListedCantonWallet[] = [];
  let cursor: string | undefined;
  let read = 0;
  let pages = 0;
  do {
    pages += 1;
    if (pages > MAX_LISTED_PAGES) {
      throw new CantonPrivyError(
        "PRIVY_INVALID_RESPONSE",
        "identity",
        `Privy's wallet listing ran past ${String(MAX_LISTED_PAGES)} pages.`,
      );
    }
    let page: {
      readonly data: readonly Wallet[];
      readonly next_cursor?: string | null;
    };
    try {
      page = await client.wallets().list(
        {
          user_id: userId,
          chain_type: "canton",
          ...(cursor !== undefined ? { cursor } : {}),
        },
        { signal: request.signal },
      );
    } catch (error) {
      throw privyFailure(error, "identity", "wallet listing");
    }
    if (!isRecord(page) || !Array.isArray(page.data)) {
      throw new CantonPrivyError(
        "PRIVY_INVALID_RESPONSE",
        "identity",
        "Privy returned an invalid wallet listing.",
      );
    }
    for (const wallet of page.data as readonly unknown[]) {
      read += 1;
      if (read > MAX_LISTED_WALLETS) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "identity",
          `Privy listed more than ${String(MAX_LISTED_WALLETS)} wallets for one user.`,
        );
      }
      if (
        !isRecord(wallet) ||
        wallet.chain_type !== "canton" ||
        wallet.archived_at != null ||
        typeof wallet.address !== "string" ||
        !wallet.address ||
        typeof wallet.id !== "string" ||
        !wallet.id
      ) {
        continue;
      }
      wallets.push({
        wallet: Object.freeze({ address: wallet.address, walletId: wallet.id }),
        record: wallet as unknown as Wallet,
      });
    }
    const next: unknown = page.next_cursor;
    cursor = typeof next === "string" && next ? next : undefined;
  } while (cursor !== undefined);
  return wallets;
}
