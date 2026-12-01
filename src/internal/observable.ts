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

/** `Pick<Storage, "getItem" | "setItem" | "removeItem">`, structurally: `localStorage`, `sessionStorage` or a fake. */
export interface CantonPrivyStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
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
