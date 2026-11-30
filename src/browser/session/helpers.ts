/** The session's module-level helpers. */

import type { CantonPrivyCip103Provider } from "../../provider/core.js";
import type { PrivyUserLike } from "../user-wallet.js";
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
  readonly publicKeyBase64: string;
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
  provider: CantonPrivyCip103Provider,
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

/** Whether `linkedAccounts` links this address as a `canton` embedded wallet of the user. */
export function linksCantonEmbeddedAddress(
  user: PrivyUserLike | null | undefined,
  address: string,
): boolean {
  try {
    const accounts: unknown = user?.linkedAccounts;
    if (!Array.isArray(accounts)) return false;
    return accounts.some(
      (account: unknown) =>
        typeof account === "object" &&
        account !== null &&
        Reflect.get(account, "type") === "wallet" &&
        Reflect.get(account, "walletClientType") === "privy" &&
        Reflect.get(account, "chainType") === "canton" &&
        Reflect.get(account, "address") === address,
    );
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
