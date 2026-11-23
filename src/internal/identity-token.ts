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
  // One fetch at a time per user, keyed by user: a fetch started for one user is never shared with, or answered to,
  // another, and switching away and back (A -> B -> A) while A's fetch runs shares it rather than starting another.
  const pending = new Map<string | null, Promise<string | null>>();
  let missingFor: { readonly userId: string | null } | null = null;
  return async () => {
    const cached = readToken(input.current);
    if (cached) return cached;
    const userId = readUserId(input.userId);
    if (missingFor !== null && missingFor.userId === userId) return null;
    let token = pending.get(userId);
    if (token === undefined) {
      const started = (async () => {
        try {
          const fetched = await input.fetch();
          return typeof fetched === "string" && fetched !== "" ? fetched : null;
        } catch {
          return null;
        }
      })();
      token = started;
      pending.set(userId, started);
      // Registered before any caller's await, so the state is updated before a caller sees the answer.
      void started.then((result) => {
        // Only this fetch's own entry is removed (a newer one for the same user stays).
        if (pending.get(userId) === started) pending.delete(userId);
        // The user changed while the fetch ran: its answer belongs to an earlier user and marks no one.
        if (readUserId(input.userId) !== userId) return;
        if (result) {
          if (missingFor !== null && missingFor.userId === userId) {
            missingFor = null;
          }
        } else {
          missingFor = { userId };
        }
      });
    }
    const result = await token;
    // The user changed while the fetch ran: its answer belongs to the earlier user, so it is discarded.
    if (readUserId(input.userId) !== userId) return null;
    return result;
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
