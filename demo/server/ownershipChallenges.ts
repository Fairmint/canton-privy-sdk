/**
 * A hand-written challenge store: it issues a challenge (a random, single-use nonce that expires in 5 minutes) and
 * takes it back exactly once. The wallet-sdk path uses it, because wallet-sdk has no ownership proof
 * (`integrations/wallet-sdk/server.ts`), and so does the node-sdk path's static-build stand-in
 * (`integrations/node-sdk/pageVerifier.ts`). The node-sdk path's server does not: node-sdk ships its own challenger
 * (`createWalletOwnershipChallenger`). Browser-safe, and imports neither SDK.
 */

/**
 * What the store issues. Structurally node-sdk's `WalletOwnershipChallenge`, so the node-sdk stand-in can hand it to
 * `proveWalletOwnership`; the wallet-sdk path signs its own message over the same fields.
 */
export interface OwnershipChallenge {
  readonly domain: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly network?: string;
}

/** The host the user proves ownership to. A real server names its own host from its configuration. */
export const OWNERSHIP_DOMAIN = "canton-privy-demo.localhost";
export const OWNERSHIP_TTL_MS = 5 * 60_000;

export interface IssuedChallenge {
  readonly challenge: OwnershipChallenge;
  readonly partyId: string;
}

/** What an app server needs from the store: issue a challenge for a party, and take it back once. */
export interface ChallengeStore {
  /** `network` defaults to the simulation's own CIP-0103 network id. */
  issue(partyId: string, network?: string): OwnershipChallenge;
  take(nonce: string): IssuedChallenge | null;
}

export class OwnershipChallenges {
  readonly #now: () => number;
  readonly #issued = new Map<string, IssuedChallenge>();

  constructor(options: { readonly now?: () => number } = {}) {
    this.#now = options.now ?? Date.now;
  }

  issue(partyId: string, network: string): OwnershipChallenge {
    const now = this.#now();
    for (const [nonce, issued] of this.#issued) {
      if (Date.parse(issued.challenge.expiresAt) <= now) {
        this.#issued.delete(nonce);
      }
    }
    const nonce = Array.from(
      globalThis.crypto.getRandomValues(new Uint8Array(24)),
      (byte) => byte.toString(16).padStart(2, "0"),
    ).join("");
    const challenge: OwnershipChallenge = {
      domain: OWNERSHIP_DOMAIN,
      nonce,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + OWNERSHIP_TTL_MS).toISOString(),
      network,
    };
    this.#issued.set(nonce, { challenge, partyId });
    return challenge;
  }

  /** The challenge issued with `nonce`, removed so it is accepted once; null if unknown, used or expired. */
  take(nonce: string): IssuedChallenge | null {
    const issued = this.#issued.get(nonce);
    if (!issued) return null;
    this.#issued.delete(nonce);
    return Date.parse(issued.challenge.expiresAt) > this.#now() ? issued : null;
  }

  clear(): void {
    this.#issued.clear();
  }
}

/**
 * What the page shows for a proof: verified, or why not. node-sdk's `WalletOwnershipVerdict` is a structural subtype,
 * so the node-sdk path returns the SDK's verdict as is.
 */
export type OwnershipVerdict =
  | { readonly verified: true; readonly partyId: string }
  | {
      readonly verified: false;
      readonly reason: string;
      readonly message: string;
    };
