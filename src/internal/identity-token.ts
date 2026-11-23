/** Privy's identity token for an app's backend headers, read without hammering Privy. Browser-safe. */
import { CantonPrivyError } from "../index.js";

/**
 * What {@link createPrivyIdentityTokenReader} returns: call it to read the token, and call `userChanged(userId)` from the
 * app's Privy user-change effect.
 */
export interface PrivyIdentityTokenReader {
  /** The identity token, or null when there is none. Never rejects. */
  (): Promise<string | null>;
  /**
   * Tells the reader that Privy's user changed (a login, a logout, another user). Pass the new user's id, the value
   * `userId` now returns (`user?.id ?? null`). When the reader has not already seen that user, every fetch pending at
   * this call is discarded (its callers get null and it marks no one missing), and the next read starts a fresh fetch.
   * When a read already sampled that user since the last change it knew of, the pending fetches are kept: that read
   * already dropped the older fetches, and its own fetch ran in the new user's session. So a call that lands after a
   * read (React runs a child's mount effect, which may read, before the parent's user-change effect) keeps that read's
   * token, and a repeated call for the same user is harmless. Every call clears the missing mark, and a fetch pending at
   * the call may still answer its callers but never marks anyone missing (a read's sample can lag the push, so its
   * fetch may have run in another session).
   *
   * Without an id, the call cannot tell whether a read already saw the change, so it always discards every pending
   * fetch: a read that sampled the new user before the call loses its token (its caller gets null). Pass the id.
   *
   * An extra call is safe but not free: it clears the missing mark, so a user Privy issues no token for costs one more
   * fetch (a refetch of `/users/me`) on the next read.
   *
   * Call it from the effect that sees `usePrivy().user` change (for example
   * `useEffect(() => reader.userChanged(user?.id ?? null), [user?.id, authenticated])`); `createCantonPrivySession`
   * calls it for you, with the id, when the reader is passed as its `identityTokenReader`.
   */
  userChanged(userId?: string | null): void;
}

/**
 * Reads Privy's identity token the cheap way: the hook's cached token first (`current`, `useIdentityToken()`'s
 * `identityToken` through a ref). With none, one `fetch()` (`getIdentityToken`, which refetches the user) at a time is
 * shared by the same user's concurrent callers, and a user for whom a fetch found none (the app may not issue identity
 * tokens) is not asked again until a user change. This avoids Privy's 429 on `/users/me`.
 *
 * `getIdentityToken` takes no user: it answers for whatever Privy session exists while it runs. So a fetch counts only
 * while no user change happened since it started. The reader learns of a change two ways: pushed, by `userChanged()`,
 * which the app must call from its user-change effect (or which `createCantonPrivySession` calls when it owns the
 * reader); and sampled, by reading `userId` at each call and at each fetch's end. Only the push closes the window
 * where the session goes A -> B -> A with no read in between: sampling alone sees A both times and would hand A a
 * fetch that ran during B's session. A change (pushed or sampled) drops every pending fetch and clears the missing
 * mark; a push naming a user the reader already sampled is not a new change (the sample already dropped the older
 * fetches), so it keeps the fetch that read started (that fetch may still answer, but marks no one missing). A push
 * without an id always counts as a change. After a change, a read starts a fresh fetch in the new session. A dropped
 * fetch answers its callers null and marks no one missing. A fetch that does not settle within `timeoutMs` answers
 * null, is dropped and marks no one missing, so a stalled request never blocks later reads. Only a fetch that resolved with no token marks the user
 * missing: a failed (rejected) fetch answers null and marks no one, so a transient failure (a 429, a network blip)
 * never leaves the user without a token. Every push clears the missing mark, and a fetch a push kept marks no one. The
 * reader resolves null when there is no token and never rejects.
 *
 * Throws `INVALID_SIGNING_REQUEST` when `timeoutMs` is not a whole number of milliseconds from 1 to 2147483647 (the
 * timer limit).
 */
export function createPrivyIdentityTokenReader(input: {
  /** `useIdentityToken().identityToken`, through a ref. */
  readonly current: () => string | null;
  /** `getIdentityToken` from `@privy-io/react-auth`. */
  readonly fetch: () => Promise<string | null>;
  /** `usePrivy().user?.id`, through a ref. */
  readonly userId: () => string | null;
  /** How long one fetch may run before it answers null: 1 to 2147483647 ms (default 15 000 ms). */
  readonly timeoutMs?: number;
}): PrivyIdentityTokenReader {
  const requestedTimeout = input.timeoutMs;
  if (
    requestedTimeout !== undefined &&
    (!Number.isSafeInteger(requestedTimeout) ||
      requestedTimeout < 1 ||
      requestedTimeout > MAX_TIMER_DELAY_MS)
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "timeoutMs must be a positive whole number of milliseconds, at most 2147483647 (the timer limit, about 24.8 days).",
    );
  }
  const timeoutMs = requestedTimeout ?? DEFAULT_TIMEOUT_MS;
  // Pending fetches by user, each tagged with the session generation it started in. A user change clears the map, so
  // an entry always belongs to the current user and generation.
  const pending = new Map<string | null, PendingFetch>();
  let missingFor: { readonly userId: string | null } | null = null;
  // The user last seen and the session generation, bumped at every change seen.
  let seenUser: { readonly userId: string | null } | null = null;
  let generation = 0;
  // Bumped at every push. A fetch that started before a push may still answer its callers (when the push named a user
  // a read already sampled) but never marks anyone missing: its read's sample may have lagged the push (the app's ref
  // and the push can update on different ticks), so its none may come from a session that was not that user's.
  let pushes = 0;

  /** A user change: a new generation, no pending fetch, no missing mark. */
  function newGeneration(): void {
    generation += 1;
    pending.clear();
    missingFor = null;
  }

  /** Reads the user and records a change it sees (the sampled guard). */
  function observeUser(): string | null {
    const userId = readUserId(input.userId);
    if (seenUser === null) {
      seenUser = { userId };
    } else if (seenUser.userId !== userId) {
      seenUser = { userId };
      newGeneration();
    }
    return userId;
  }

  function startFetch(userId: string | null): PendingFetch {
    const startedIn = generation;
    const pushesAtStart = pushes;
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
            // A failed fetch (a 429, a network blip) answers none but, like a timeout, marks no one missing: a
            // transient failure must not leave the user without a token for the rest of the session.
            return { kind: "failed" };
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
      // A push landed while it ran (one naming a user already sampled, so the fetch was kept): it marks no one.
      if (pushes !== pushesAtStart) return;
      // A token marks nothing. It never has a missing mark to clear: a mark for this user is set only by a fetch of
      // this generation answering none, no fetch for the user starts while it is set, and fetches for one user and
      // generation run one at a time (an entry leaves the map only when its fetch settles or the generation changes).
      if (outcome.kind === "answered" && outcome.token === null) {
        missingFor = { userId };
      }
    });
    return entry;
  }

  const read = async (): Promise<string | null> => {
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
  return Object.assign(read, {
    userChanged(userId?: string | null): void {
      pushes += 1;
      // Every push clears the missing mark, even one that keeps the pending fetches below: a read whose sample lagged
      // the push (it still saw the old user after a logout push) may have marked that user missing from a fetch that
      // ran logged out. Clearing costs at most one fetch.
      missingFor = null;
      if (userId === undefined) {
        newGeneration();
        // The next sample records the user afresh rather than counting this change again.
        seenUser = null;
        return;
      }
      const id = typeof userId === "string" ? userId : null;
      // Already seen (by a read's sample, which bumped the generation then, or by an earlier push): every pending fetch
      // started after that change, in this user's session. An A -> B -> A change still drops them: B's push (or a
      // read's sample of B) moved `seenUser` off A in between.
      if (seenUser !== null && seenUser.userId === id) return;
      seenUser = { userId: id };
      newGeneration();
    },
  });
}

const DEFAULT_TIMEOUT_MS = 15_000;

/** The longest delay `setTimeout` honours; a longer one fires after 1 ms. */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

type FetchOutcome =
  | { readonly kind: "answered"; readonly token: string | null }
  | { readonly kind: "failed" }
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
