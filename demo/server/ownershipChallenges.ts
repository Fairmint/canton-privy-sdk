/**
 * The app server's side of a wallet ownership proof, minus the verification itself, shared by both SDK paths: it
 * issues a challenge (a random, single-use nonce that expires in 5 minutes) and takes it back exactly once. Each path
 * verifies the proof its own way (`integrations/<sdk>/server.ts`). Browser-safe, and imports neither SDK.
 */

/**
 * What the app server issues. Structurally node-sdk's `WalletOwnershipChallenge` (its path checks that with
 * `satisfies`); the wallet-sdk path signs its own message over the same fields.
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

/** What a verifier needs from the issuer: the challenge issued with a nonce, once. */
export interface ChallengeTaker {
  take(nonce: string): IssuedChallenge | null;
}

export class OwnershipChallenges implements ChallengeTaker {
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

/** What the page shows for a proof: verified, or why not, and who checked it. */
export type OwnershipVerdict =
  | {
      readonly verified: true;
      readonly verifiedBy: "server" | "page";
      readonly partyId: string;
    }
  | {
      readonly verified: false;
      readonly verifiedBy: "server" | "page";
      readonly reason: string;
      readonly message: string;
    };
