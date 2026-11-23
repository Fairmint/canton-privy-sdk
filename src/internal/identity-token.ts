/** Privy's identity token for an app's backend headers, read without hammering Privy. Browser-safe. */

/**
 * Reads Privy's identity token the cheap way: the hook's cached token first (`current`, `useIdentityToken()`'s
 * `identityToken` through a ref). With none, one `fetch()` (`getIdentityToken`, which refetches the user) at a time per
 * user is shared by that user's concurrent callers, and a user for whom a fetch found none (the app may not issue
 * identity tokens) is not asked again. A fetch whose user changed before it resolved is discarded: it answers no
 * caller of another user and marks no one as missing. This avoids Privy's 429 on `/users/me`. The reader resolves null
 * when there is no token and never rejects: a failed fetch counts as none.
 */
export function createPrivyIdentityTokenReader(input: {
  /** `useIdentityToken().identityToken`, through a ref. */
  readonly current: () => string | null;
  /** `getIdentityToken` from `@privy-io/react-auth`. */
  readonly fetch: () => Promise<string | null>;
  /** `usePrivy().user?.id`, through a ref. */
  readonly userId: () => string | null;
}): () => Promise<string | null> {
  // One fetch at a time per user: a fetch started for one user is never shared with, or answered to, another.
  let pending: {
    readonly userId: string | null;
    readonly token: Promise<string | null>;
  } | null = null;
  let missingFor: { readonly userId: string | null } | null = null;
  return async () => {
    const cached = readToken(input.current);
    if (cached) return cached;
    const userId = readUserId(input.userId);
    if (missingFor !== null && missingFor.userId === userId) return null;
    if (pending === null || pending.userId !== userId) {
      const entry = {
        userId,
        token: (async () => {
          try {
            const fetched = await input.fetch();
            return typeof fetched === "string" && fetched !== ""
              ? fetched
              : null;
          } catch {
            return null;
          }
        })(),
      };
      pending = entry;
      void entry.token.then(() => {
        if (pending === entry) pending = null;
      });
    }
    const token = await pending.token;
    // The user changed while the fetch ran: its answer belongs to the earlier user, so it is discarded.
    if (readUserId(input.userId) !== userId) return null;
    if (!token) missingFor = { userId };
    return token;
  };
}

function readToken(current: () => string | null): string | null {
  try {
    const token = current();
    return typeof token === "string" && token !== "" ? token : null;
  } catch {
    return null;
  }
}

function readUserId(userId: () => string | null): string | null {
  try {
    const id = userId();
    return typeof id === "string" ? id : null;
  } catch {
    return null;
  }
}
