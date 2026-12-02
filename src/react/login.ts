/**
 * Turns Privy's modal login (`useLogin().login`, which returns at once) into a promise the session can wait on:
 * it resolves on `onComplete` and rejects on `onError`, which Privy calls when the user closes the modal
 * (`exited_auth_flow`) or the login fails. So `connect()` ends at once with `PRIVY_IDENTITY_REQUIRED` instead of
 * waiting out its login bound.
 */
export interface ModalLoginBridge {
  /** Opens the modal and returns a promise that settles with the next `complete()` or `fail()`. */
  login(open: () => void): Promise<void>;
  /** Privy's `onComplete`. */
  complete(): void;
  /** Privy's `onError`. */
  fail(error: unknown): void;
}

export function createModalLoginBridge(): ModalLoginBridge {
  let pending: {
    resolve: () => void;
    reject: (error: unknown) => void;
  } | null = null;
  const settle = (outcome: (p: NonNullable<typeof pending>) => void) => {
    const current = pending;
    pending = null;
    if (current) outcome(current);
  };
  return {
    login(open) {
      // A second login() supersedes the first: the earlier caller's wait is ended as a failure.
      settle((p) => p.reject(new Error("superseded by another login")));
      const promise = new Promise<void>((resolve, reject) => {
        pending = { resolve, reject };
      });
      try {
        open();
      } catch (error) {
        settle((p) => p.reject(error));
      }
      return promise;
    },
    complete() {
      settle((p) => p.resolve());
    },
    fail(error) {
      settle((p) => p.reject(error));
    },
  };
}
