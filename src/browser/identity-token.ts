/** Privy's identity token for an app's backend headers, read without hammering Privy. Browser-safe. */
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
   * `userId` now returns (`user?.id ?? null`). From the first call on, the reader takes the user from these calls only
   * and does not sample `userId`, except while the last call gave no id: reads then sample `userId` as before any call,
   * so an id that arrives later starts the user's own session. A call naming another user than the last call (null,
   * after a logout, counts as a user, so a logout then a login of the same user are two changes) discards every fetch
   * pending at the call (its callers get null and it marks no one missing) and clears the missing mark; the next read
   * starts a fresh fetch in the new session. The first call, and a call with no id, always count as a change. A
   * repeated call naming the same user changes nothing: a fetch a read started after the earlier call keeps answering.
   *
   * A read that started just before a change (React runs a child's mount effect, which may read, before the parent's
   * user-change effect) gets null, and a later read fetches afresh.
   *
   * Call it from the effect that sees `usePrivy().user` change (for example
   * `useEffect(() => reader.userChanged(user?.id ?? null), [user?.id, authenticated])`); `createCantonPrivySession`
   * calls it for you, with the id, when the reader is passed as its `identityTokenReader`.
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
 * Reads Privy's identity token the cheap way: the hook's cached token first (`current`, `useIdentityToken()`'s
 * `identityToken` through a ref). With none, one `fetch()` (`getIdentityToken`, which refetches the user) at a time is
 * shared by the same user's concurrent callers, and a user for whom a fetch found none (the app may not issue identity
 * tokens) is not asked again until a user change. This avoids Privy's 429 on `/users/me`.
 *
 * `getIdentityToken` takes no user: it answers for whatever Privy session exists while it runs. So a fetch counts only
 * while no user change happened since it started. The reader learns of a change two ways: pushed, by `userChanged()`,
 * which the app must call from its user-change effect (or which `createCantonPrivySession` calls when it owns the
 * reader); and, until the first push (and while the last push gave no id), sampled, by reading `userId` when a read
 * starts. Only the push closes the window where the session goes A -> B -> A with no read in between: sampling alone
 * sees A both times and would hand A a fetch that ran during B's session. Once the app pushes an id, the reader does
 * not sample `userId`: the app's ref can lag the push, and a lagging sample would count the old user as a new change
 * and drop the new user's fetch. A change (a push naming another user than the last push, or, while reads sample, a
 * read's sample of another user) drops every pending fetch and clears the missing mark. A fetch's end never records a
 * change. A dropped fetch answers its callers null and marks no one missing. A fetch that does not settle within
 * `timeoutMs` answers null, is dropped and marks no one missing, so a stalled request never blocks later reads. Only a
 * fetch that resolved with no token marks the user missing: a failed (rejected) fetch answers null and marks no one, so
 * a transient failure (a 429, a network blip) never leaves the user without a token. The reader resolves null when
 * there is no token and never rejects.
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
  // Pending fetches by user, each tagged with the session generation it started in. A user change clears the map, so
  // an entry always belongs to the current user and generation.
  const pending = new Map<UserKey, PendingFetch>();
  let missingFor: { readonly userId: UserKey } | null = null;
  // The user a read last sampled (before any push, or since a push with no id) and the session generation, bumped at
  // every change.
  let seenUser: { readonly userId: string | null } | null = null;
  // The user the app last pushed (undefined when the push gave no id). Once set with an id, it is the only source of
  // the user.
  let pushedUser: { readonly userId: UserKey } | null = null;
  let generation = 0;

  /** A user change: a new generation, no pending fetch, no missing mark. */
  function newGeneration(): void {
    generation += 1;
    pending.clear();
    missingFor = null;
  }

  /** Whether reads sample `userId`: before any push, and while the last push gave no id. */
  function sampling(): boolean {
    return pushedUser === null || pushedUser.userId === undefined;
  }

  /**
   * The current user: the last pushed one once the app pushes an id; before any push, and while the last push gave no
   * id, a sample of `userId`, recording a change it sees (the sampled guard). Only a read's start calls it.
   */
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

  /**
   * Whether a fetch for `userId` started in generation `startedIn` still answers: no change since, and, while reads
   * sample, `userId` still names its user (not recorded as a change: only a read's start records one).
   */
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
      // A user change was seen while it ran (or, before any push, `userId` no longer names its user): its answer
      // belongs to another session and marks no one.
      if (!stillCurrent(startedIn, userId)) return;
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
    // A user change was seen while the fetch ran: its answer is discarded. The end of a fetch never records a change.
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
      // Another user than the last push (the first push, and a push with no id, always are): drop every pending fetch.
      // A repeated push of the same user keeps them.
      if (pushedUser !== null && id !== undefined && pushedUser.userId === id) {
        return;
      }
      pushedUser = { userId: id };
      // After a push with no id, reads sample `userId` afresh until the next push.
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
