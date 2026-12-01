/**
 * TODO(H4): delete this file once the session exposes `connect()` and `restore()` itself (H4's `connectCantonPrivy` /
 * `CantonPrivySessionLike`); then pass the session to `createCantonPrivyProviderAdapter` directly.
 *
 * Until then, this drives today's `createCantonPrivySession` steps to a provider: load the user's parties (recovering
 * the stored or last-used party), use the first listed party this participant hosts, or create one with the
 * suggested hint (the user approves the topology in the app's dialog).
 */
import { CantonPrivyError } from "@fairmint/canton-privy-sdk";
import {
  type CantonPrivySession,
  type CantonPrivySessionLike,
  type CantonPrivySessionResult,
  type Cip103Provider,
} from "@fairmint/canton-privy-sdk/browser";

function refused(step: string, result: CantonPrivySessionResult): never {
  const why =
    result.status === "refused" ? `refused (${result.reason})` : result.status;
  throw new CantonPrivyError(
    "STATE_CONFLICT",
    "state",
    `The Privy session's ${step} step ${why}.`,
  );
}

async function run(
  step: string,
  call: () => Promise<CantonPrivySessionResult>,
): Promise<void> {
  const result = await call();
  if (result.status !== "done") refused(step, result);
}

/** The built provider, once the session publishes it (or its build fails). */
function providerOf(session: CantonPrivySession): Promise<Cip103Provider> {
  return new Promise((resolve, reject) => {
    let unsubscribe: () => void = () => undefined;
    const check = () => {
      const snapshot = session.getSnapshot();
      if (snapshot.provider) {
        unsubscribe();
        resolve(snapshot.provider);
      } else if (snapshot.buildFailed || snapshot.partyId === null) {
        unsubscribe();
        reject(
          new CantonPrivyError(
            "STATE_CONFLICT",
            "state",
            "The Privy session has no provider for a party.",
          ),
        );
      }
    };
    unsubscribe = session.subscribe(check);
    check();
  });
}

export function sessionForAdapter(
  session: CantonPrivySession,
): CantonPrivySessionLike {
  return {
    async connect() {
      let snapshot = session.getSnapshot();
      if (snapshot.provider) return snapshot.provider;
      if (snapshot.phase === "login") {
        throw new CantonPrivyError(
          "PRIVY_IDENTITY_REQUIRED",
          "identity",
          "Log in with Privy first.",
        );
      }
      if (snapshot.phase === "wallet") {
        if (snapshot.walletStep !== "create") {
          throw new CantonPrivyError(
            "NO_CANTON_WALLET",
            "identity",
            "Privy has not listed the user's canton wallet yet.",
          );
        }
        await run("create-wallet", () => session.createWallet());
      }
      snapshot = session.getSnapshot();
      if (snapshot.parties === null) {
        await run("load", () => session.load({ recoverPreferred: true }));
      }
      snapshot = session.getSnapshot();
      if (snapshot.partyId === null) {
        const usable = snapshot.parties?.find(
          (row) => row.blocker === null && !row.missing,
        );
        if (usable) {
          await run("choose-party", () => session.choose(usable.partyHint));
        } else {
          const hint = snapshot.suggestedHint;
          await run("create-party", () => session.create(hint));
        }
      }
      return providerOf(session);
    },
    async restore() {
      const snapshot = session.getSnapshot();
      if (snapshot.provider) return snapshot.provider;
      if (snapshot.phase !== "load") return null;
      // A returning visit: recover the stored party without asking the user anything.
      const result = await session.load({ recoverPreferred: true });
      if (result.status !== "done" || session.getSnapshot().partyId === null) {
        return null;
      }
      return providerOf(session);
    },
    dispose() {
      session.dispose();
    },
  };
}
