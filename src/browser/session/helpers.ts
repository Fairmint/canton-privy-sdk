/** The session's module-level helpers. */

import type { Cip103Provider } from "../../provider/core.js";
import { linksCantonWallet, type PrivyUserLike } from "../user-wallet.js";
import type {
  CantonPrivySessionRefusal,
  CantonPrivySessionResult,
  CantonPrivyWriteLatch,
} from "./types.js";

/** Thrown inside a step whose context ended: the step publishes nothing. */
export class Superseded extends Error {
  constructor() {
    super("superseded");
    this.name = "Superseded";
  }
}

/**
 * How long a superseded `createWallet()` whose Privy call has not settled still holds off a second create. Privy's
 * create normally answers in seconds; past this, the session offers "create" again rather than block it for the rest
 * of the login. A late answer still records the wallet it created, and the hold returns.
 */
export const SUPERSEDED_CREATE_HOLD_MS = 60_000;

/**
 * How long `connect()` waits for the login once the hook state's `login` returned without a promise (Privy's
 * `usePrivy().login` opens its modal and returns at once, so this covers the user typing a code). Past it, with no
 * login reported, `connect()` rejects `PRIVY_IDENTITY_REQUIRED`: a modal the user closed never reports anything.
 */
export const CONNECT_LOGIN_WAIT_MS = 300_000;

/**
 * How long `connect()` waits for `update()` to report the login once a `login` that returned a promise has settled
 * (the app's own flow, resolved when it ends). Past it, with Privy ready and still logged out, the login ended
 * without a session and `connect()` rejects `PRIVY_IDENTITY_REQUIRED`.
 */
export const CONNECT_LOGIN_SETTLE_MS = 10_000;

/**
 * How long `connect()` waits for Privy to be `ready`. Past it, `connect()` rejects `PRIVY_UNAVAILABLE` (retryable): a
 * wrong app id, an origin Privy does not allow or a missing `PrivyProvider` never becomes ready and reports nothing.
 */
export const CONNECT_PRIVY_WAIT_MS = 30_000;

/** How long `connect()` and `restore()` pause before they ask a busy shared latch that does not show its holder again. */
export const CONNECT_BUSY_RETRY_MS = 100;

/**
 * How long `connect()` waits for Privy's wallet list to give the user a wallet it can select: after a logout or a user
 * switch while the list still shows only the previous user's wallet (and no create can run), or while a wallet this
 * login created is not listed yet. Past it, `connect()` rejects `NO_CANTON_WALLET`.
 */
export const CONNECT_WALLET_WAIT_MS = 30_000;

export const DONE: CantonPrivySessionResult = Object.freeze({ status: "done" });
export const FAILED: CantonPrivySessionResult = Object.freeze({
  status: "failed",
});
export const SUPERSEDED: CantonPrivySessionResult = Object.freeze({
  status: "superseded",
});
export function refused(
  reason: CantonPrivySessionRefusal,
): CantonPrivySessionResult {
  return Object.freeze({ status: "refused", reason });
}

export const EMPTY_WALLETS: readonly never[] = Object.freeze([]);
export const EMPTY_SET: ReadonlySet<string> = new Set<string>();

/** A selected wallet's checked Ed25519 key (canonical DER base64) and its Canton fingerprint. */
export interface WalletKey {
  readonly publicKeyDer: string;
  readonly fingerprint: string;
}

/** An embedded wallet's owner: a Privy user `id`, or the sentinel of a login that had none. */
export type WalletOwner = string | symbol;

/** The ids a new list still leaves out (the same set when nothing changed, so the rows memo holds). */
export function keepUnlisted(
  ids: ReadonlySet<string>,
  parties: readonly { readonly partyId: string }[],
): ReadonlySet<string> {
  if (ids.size === 0) return ids;
  const kept = [...ids].filter(
    (id) => !parties.some((party) => party.partyId === id),
  );
  if (kept.length === ids.size) return ids;
  return kept.length === 0 ? EMPTY_SET : new Set(kept);
}

export function shallowEqual<T extends object>(left: T, right: T): boolean {
  const keys = Object.keys(left) as (keyof T)[];
  if (keys.length !== Object.keys(right).length) return false;
  return keys.every((key) => Object.is(left[key], right[key]));
}

/** The created wallet's address: Privy's extended-chains `createWallet` answers `{ user, wallet }`. */
export function readWalletAddress(created: unknown): string | null {
  if (typeof created !== "object" || created === null) return null;
  const nested: unknown = Reflect.get(created, "wallet");
  const wallet =
    typeof nested === "object" && nested !== null ? nested : created;
  const address: unknown = Reflect.get(wallet, "address");
  return typeof address === "string" && address !== "" ? address : null;
}

export async function disconnectProvider(
  provider: Cip103Provider,
): Promise<void> {
  try {
    await provider.request({ method: "disconnect" });
  } catch {
    // A provider that already lost its session needs no disconnect.
  }
}

/** The session's own latch when the app shares none: its steps are single-flight among themselves. */
export function createOwnLatch(): CantonPrivyWriteLatch {
  let held = false;
  return {
    async run(_label, fn) {
      if (held) return { status: "refused", reason: "busy" };
      held = true;
      const controller = new AbortController();
      try {
        await fn({ signal: controller.signal });
        return { status: "done" };
      } catch {
        return { status: "failed" };
      } finally {
        held = false;
      }
    },
  };
}

/**
 * Privy's refusal of a second embedded wallet: `createWallet()` without `createAdditional` throws
 * `Error("User already has an embedded wallet.")` (and reports `embedded_wallet_already_exists` to `onError`).
 */
export function isEmbeddedWalletExistsError(cause: unknown): boolean {
  if (typeof cause !== "object" || cause === null) return false;
  try {
    const code: unknown = Reflect.get(cause, "code");
    if (
      typeof code === "string" &&
      code.toLowerCase() === "embedded_wallet_already_exists"
    ) {
      return true;
    }
    const message: unknown = Reflect.get(cause, "message");
    return (
      typeof message === "string" &&
      message.includes("User already has an embedded wallet")
    );
  } catch {
    return false;
  }
}

/** Whether the user's linked accounts link this address as a `canton` embedded wallet of the user. */
export function linksCantonEmbeddedAddress(
  user: PrivyUserLike | null | undefined,
  address: string,
): boolean {
  try {
    return linksCantonWallet(user, address);
  } catch {
    return false;
  }
}

/** `user.id` when it is a non-empty string, else null (an unknown id never counts as another user). */
export function readUserId(user: PrivyUserLike | null): string | null {
  try {
    const id: unknown = user?.id;
    return typeof id === "string" && id !== "" ? id : null;
  } catch {
    return null;
  }
}
