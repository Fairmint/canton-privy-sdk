/** `verifyPrivyRequest`: a server's `authenticate` over Privy's access and identity tokens. */

import type { Wallet } from "@privy-io/node";
import { CantonPrivyError } from "../core/errors.js";
import { canonicalPrivyUserId } from "../core/privy-keys.js";
import type { PrivyNodeUtils, PrivyNodeWallets } from "./client.js";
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
  /** The app's `PrivyClient` (`utils().auth()` and `wallets().list` are called). */
  readonly client: {
    utils(): PrivyNodeUtils;
    wallets(): Pick<PrivyNodeWallets, "list">;
  };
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
 * (`PRIVY_UNAVAILABLE`, `PRIVY_RATE_LIMITED` with `retryAfterMs`, ...), without Privy's error as its cause; the server
 * answers it as 401. Tokens are never logged, kept or put in an error.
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
    let cantonWallets = linkedCantonWallets(user.linked_accounts);
    if (cantonWallets.length === 0) {
      cantonWallets = await listedCantonWallets(client, accessUserId, request);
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

/** The user's unarchived `canton` wallets from Privy's listing, every page up to {@link MAX_LISTED_WALLETS}. */
async function listedCantonWallets(
  client: VerifyPrivyRequestOptions["client"],
  userId: string,
  request: Request,
): Promise<PrivyVerifiedCantonWallet[]> {
  const wallets: PrivyVerifiedCantonWallet[] = [];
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
      wallets.push(
        Object.freeze({ address: wallet.address, walletId: wallet.id }),
      );
    }
    const next: unknown = page.next_cursor;
    cursor = typeof next === "string" && next ? next : undefined;
  } while (cursor !== undefined);
  return wallets;
}
