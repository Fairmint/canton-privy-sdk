/** Privy's identity token for an app's backend headers, read without triggering Privy's rate limit. Browser-safe. */
import { CantonPrivyError } from "../core/errors.js";

/**
 * What {@link createPrivyIdentityTokenReader} returns: call it to read the token, and call `userChanged(userId)` from the
 * app's Privy user-change effect.
 */
export interface PrivyIdentityTokenReader {
  /** The identity token, or null when there is none. Never rejects. */
  (): Promise<string | null>;
  /**
   * Tells the reader that Privy's user changed (a login, a logout, another user). Pass the new user's id, the value
   * `userId` now returns (`user?.id ?? null`). From then on the reader takes the user from these calls and does not
   * sample `userId`, except while the last call gave no id.
   *
   * A call that names another user than the last one (null counts as a user), the first call and a call with no id are
   * changes: pending fetches answer null and the next read fetches afresh. Repeating the same user changes nothing.
   *
   * Call it from the effect that sees `usePrivy().user` change (for example
   * `useEffect(() => reader.userChanged(user?.id ?? null), [user?.id, authenticated])`); `createCantonPrivySession`
   * calls it for you when the reader is passed as its `identityTokenReader`.
   */
  userChanged(userId?: string | null): void;
}

/** The options of {@link createPrivyIdentityTokenReader}. */
export interface PrivyIdentityTokenReaderOptions {
  /** `useIdentityToken().identityToken`, through a ref. */
  readonly current: () => string | null;
  /** `getIdentityToken` from `@privy-io/react-auth`. */
  readonly fetch: () => Promise<string | null>;
  /** `usePrivy().user?.id`, through a ref. */
  readonly userId: () => string | null;
  /** How long one fetch may run before it answers null: 1 to 2147483647 ms (default 15 000 ms). */
  readonly timeoutMs?: number;
}

/**
 * Reads Privy's identity token: the hook's cached token first (`current`), else one `fetch()` (`getIdentityToken`,
 * which refetches the user) shared by the same user's concurrent callers. A user for whom a fetch found no token (the
 * app may not issue them) is not asked again until a user change. This avoids Privy's 429 on `/users/me`.
 *
 * `getIdentityToken` answers for whatever Privy session exists while it runs, so a fetch counts only when no user
 * change happened since it started. Changes are pushed with `userChanged()` or, until an id is pushed, sampled from
 * `userId` when a read starts. Sampling alone misses a session that goes A -> B -> A between reads and could hand A
 * a fetch that ran during B's session, so the app must push.
 *
 * Never rejects. A failed fetch, one dropped by a user change and one that outlives `timeoutMs` answer null, and a
 * later read tries again.
 *
 * Throws `INVALID_SIGNING_REQUEST` when `timeoutMs` is not a whole number of milliseconds from 1 to 2147483647 (the
 * timer limit).
 */
export function createPrivyIdentityTokenReader(
  input: PrivyIdentityTokenReaderOptions,
): PrivyIdentityTokenReader {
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
  // Pending fetches by user. A user change clears the map, so an entry always belongs to the current generation.
  const pending = new Map<UserKey, PendingFetch>();
  let missingFor: { readonly userId: UserKey } | null = null;
  // The user a read last sampled, and the session generation, bumped at every change.
  let seenUser: { readonly userId: string | null } | null = null;
  // The user the app last pushed (undefined when the push gave no id). Once it has an id, reads do not sample: the
  // app's ref can lag the push, and a lagging sample would drop the new user's fetch.
  let pushedUser: { readonly userId: UserKey } | null = null;
  let generation = 0;

  function newGeneration(): void {
    generation += 1;
    pending.clear();
    missingFor = null;
  }

  /** Whether reads sample `userId`: before any push, and while the last push gave no id. */
  function sampling(): boolean {
    return pushedUser === null || pushedUser.userId === undefined;
  }

  /** The current user, recording a change when it samples one. Only a read's start calls it. */
  function observeUser(): UserKey {
    if (!sampling()) return pushedUser?.userId;
    const userId = readUserId(input.userId);
    if (seenUser === null) {
      seenUser = { userId };
    } else if (seenUser.userId !== userId) {
      seenUser = { userId };
      newGeneration();
    }
    return userId;
  }

  /** Whether a fetch for `userId` started in generation `startedIn` still answers. Records no change. */
  function stillCurrent(startedIn: number, userId: UserKey): boolean {
    if (generation !== startedIn) return false;
    return !sampling() || readUserId(input.userId) === userId;
  }

  function startFetch(userId: UserKey): PendingFetch {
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
            // Marks no one missing: a transient failure (a 429, a network blip) must not leave the user without a
            // token for the rest of the session.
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
      // A newer entry for the same user stays.
      if (pending.get(userId) === entry) pending.delete(userId);
      // The user changed while it ran: the answer belongs to another session.
      if (!stillCurrent(startedIn, userId)) return;
      // A token has no missing mark to clear: no fetch starts for a user while the mark is set.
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
    if (!stillCurrent(entry.generation, userId)) return null;
    return outcome.kind === "answered" ? outcome.token : null;
  };
  return Object.assign(read, {
    userChanged(userId?: string | null): void {
      const id: UserKey =
        userId === undefined
          ? undefined
          : typeof userId === "string"
            ? userId
            : null;
      if (pushedUser !== null && id !== undefined && pushedUser.userId === id) {
        return;
      }
      pushedUser = { userId: id };
      seenUser = null;
      newGeneration();
    },
  });
}

/** A user as the reader keys it: an id, null (logged out), or undefined (pushed with no id). */
type UserKey = string | null | undefined;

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
