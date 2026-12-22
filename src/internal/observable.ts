/**
 * The observable plumbing the browser controllers share (`subscribe`/`getSnapshot`, as `useSyncExternalStore` expects).
 * Browser-safe.
 */

/**
 * Calls every listener once, on a copy of the set (a listener may unsubscribe while it runs). A listener that throws
 * does not stop the others.
 */
export function notifyListeners(listeners: ReadonlySet<() => void>): void {
  for (const listener of [...listeners]) {
    try {
      listener();
    } catch {
      // A listener's own failure is the app's: the other listeners still hear the change.
    }
  }
}

/**
 * Where the SDK keeps small public data (the hint each wallet last used), structurally: `localStorage`,
 * `sessionStorage`, React Native's `AsyncStorage` or a fake. Each method may answer at once or with a promise.
 */
export interface CantonPrivyStorageLike {
  /** The value kept under `key`, or null. */
  getItem(key: string): string | null | Promise<string | null>;
  /** Keeps `value` under `key`. */
  setItem(key: string, value: string): void | Promise<void>;
  /** Forgets `key`. */
  removeItem(key: string): void | Promise<void>;
}

/** `globalThis.localStorage`, or null where reading it throws or there is none. */
export function defaultLocalStorage(): CantonPrivyStorageLike | null {
  try {
    const storage: unknown = (globalThis as { localStorage?: unknown })
      .localStorage;
    return typeof storage === "object" && storage !== null
      ? (storage as CantonPrivyStorageLike)
      : null;
  } catch {
    return null;
  }
}
