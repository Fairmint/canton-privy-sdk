/** Privy's identity token for an app's backend headers, read without hammering Privy. Browser-safe. */

/**
 * Reads Privy's identity token the cheap way: the hook's cached token first (`current`, `useIdentityToken()`'s
 * `identityToken` through a ref). With none, one `fetch()` (`getIdentityToken`, which refetches the user) at a time is
 * shared by the same user's concurrent callers, and a user for whom a fetch found none (the app may not issue identity
 * tokens) is not asked again until a user change. This avoids Privy's 429 on `/users/me`.
 *
 * `getIdentityToken` takes no user: it answers for whatever Privy session exists while it runs. So a fetch counts only
 * while no user change was seen since it started. The reader sees `userId` at each call and at each fetch's end; a
 * change it sees (A -> B, A -> logged out, and the way back) drops every pending fetch, clears the missing mark, and
 * a read after it starts a fresh fetch in the new session. A dropped fetch answers its callers null and marks no one
 * missing. A fetch that does not settle within `timeoutMs` answers null, is dropped and marks no one missing, so a
 * stalled request never blocks later reads. The reader resolves null when there is no token and never rejects: a
 * failed fetch counts as none.
 */
export function createPrivyIdentityTokenReader(input: {
  /** `useIdentityToken().identityToken`, through a ref. */
  readonly current: () => string | null;
  /** `getIdentityToken` from `@privy-io/react-auth`. */
  readonly fetch: () => Promise<string | null>;
  /** `usePrivy().user?.id`, through a ref. */
  readonly userId: () => string | null;
  /** How long one fetch may run before it answers null (default 15 000 ms). */
  readonly timeoutMs?: number;
}): () => Promise<string | null> {
  const timeoutMs =
    typeof input.timeoutMs === "number" &&
    Number.isFinite(input.timeoutMs) &&
    input.timeoutMs > 0
      ? input.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  // Pending fetches by user, each tagged with the session generation it started in. A user change clears the map, so
  // an entry always belongs to the current user and generation.
  const pending = new Map<string | null, PendingFetch>();
  let missingFor: { readonly userId: string | null } | null = null;
  // The user last seen and the session generation, bumped at every change seen.
  let seenUser: { readonly userId: string | null } | null = null;
  let generation = 0;

  /** Reads the user and records a change: a new generation, no pending fetch, no missing mark. */
  function observeUser(): string | null {
    const userId = readUserId(input.userId);
    if (seenUser === null) {
      seenUser = { userId };
    } else if (seenUser.userId !== userId) {
      seenUser = { userId };
      generation += 1;
      pending.clear();
      missingFor = null;
    }
    return userId;
  }

  function startFetch(userId: string | null): PendingFetch {
    const startedIn = generation;
    const promise = (async (): Promise<FetchOutcome> => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const timedOut = new Promise<FetchOutcome>((resolve) => {
          timer = setTimeout(() => resolve({ kind: "timeout" }), timeoutMs);
        });
        const fetched = (async (): Promise<FetchOutcome> => {
          try {
            const token = await input.fetch();
            return {
              kind: "answered",
              token: typeof token === "string" && token !== "" ? token : null,
            };
          } catch {
            // A failed fetch counts as none.
            return { kind: "answered", token: null };
          }
        })();
        return await Promise.race([fetched, timedOut]);
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    })();
    const entry: PendingFetch = { generation: startedIn, promise };
    pending.set(userId, entry);
    // Registered before any caller's await, so the state is updated before a caller sees the answer.
    void promise.then((outcome) => {
      // Only this fetch's own entry is removed (a newer one for the same user stays).
      if (pending.get(userId) === entry) pending.delete(userId);
      // A user change was seen while it ran: its answer belongs to another session and marks no one.
      if (observeUser() !== userId || generation !== startedIn) return;
      if (outcome.kind !== "answered") return;
      if (outcome.token) {
        if (missingFor !== null && missingFor.userId === userId)
          missingFor = null;
      } else {
        missingFor = { userId };
      }
    });
    return entry;
  }

  return async () => {
    const cached = readToken(input.current);
    if (cached) return cached;
    const userId = observeUser();
    if (missingFor !== null && missingFor.userId === userId) return null;
    const entry = pending.get(userId) ?? startFetch(userId);
    const outcome = await entry.promise;
    // A user change was seen while the fetch ran: its answer is discarded.
    if (observeUser() !== userId || generation !== entry.generation)
      return null;
    return outcome.kind === "answered" ? outcome.token : null;
  };
}

const DEFAULT_TIMEOUT_MS = 15_000;

type FetchOutcome =
  | { readonly kind: "answered"; readonly token: string | null }
  | { readonly kind: "timeout" };

interface PendingFetch {
  readonly generation: number;
  readonly promise: Promise<FetchOutcome>;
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
