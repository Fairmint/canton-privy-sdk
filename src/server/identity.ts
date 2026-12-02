/** The identity checks for `user` callers: the Privy identity token's linked Canton wallet. */

import { CantonPrivyError } from "../core/errors.js";
import { isRecord } from "../internal/cip103.js";
import { cantonPublicKeyFingerprint } from "../internal/keys.js";

/** A Privy `canton` embedded wallet linked to a verified Privy identity. */
export interface PrivyLinkedCantonWallet {
  /** The wallet's Canton fingerprint (Privy's `canton` address). */
  readonly address: string;
  readonly raw: unknown;
}

/** The options of {@link findPrivyIdentityLinkedCantonKey}. */
export interface FindPrivyIdentityLinkedCantonKeyOptions {
  readonly verifiedIdentity: unknown;
  readonly publicKeyDer: string;
}

/**
 * The verified identity's linked Privy `canton` embedded wallet whose address is the key's Canton fingerprint, or null:
 * one of `cantonWallets` (the identity `verifyPrivyRequest` in `/privy-node` returns), or a linked account of type `wallet`, chain type `canton` and wallet client `privy` (snake or camel case, as
 * `@privy-io/node` and older Privy clients return them) whose address is exactly
 * `fingerprintEd25519PublicKey(publicKeyDer)` (`@fairmint/canton-protocol/party`).
 */
export function findPrivyIdentityLinkedCantonKey(
  input: FindPrivyIdentityLinkedCantonKeyOptions,
): PrivyLinkedCantonWallet | null {
  const expectedAddress = cantonPublicKeyFingerprint(input.publicKeyDer);
  // `verifyPrivyRequest`'s identity (`/privy-node`): its `cantonWallets` were read from verified Privy answers.
  const verified: unknown = isRecord(input.verifiedIdentity)
    ? input.verifiedIdentity.cantonWallets
    : undefined;
  if (Array.isArray(verified)) {
    for (const wallet of verified as readonly unknown[]) {
      if (isRecord(wallet) && wallet.address === expectedAddress) {
        return { address: expectedAddress, raw: wallet };
      }
    }
  }
  for (const account of readLinkedAccounts(input.verifiedIdentity)) {
    if (!isRecord(account)) continue;
    const type = readString(account, "type")?.toLowerCase();
    const chainType = (
      readString(account, "chain_type") ?? readString(account, "chainType")
    )?.toLowerCase();
    const walletClientType = (
      readString(account, "wallet_client_type") ??
      readString(account, "walletClientType")
    )?.toLowerCase();
    const address = readString(account, "address");
    if (
      type === "wallet" &&
      chainType === "canton" &&
      walletClientType === "privy" &&
      address === expectedAddress
    ) {
      return { address, raw: account };
    }
  }
  return null;
}

/** The options of {@link assertPrivyIdentityLinkedCantonKey}. */
export interface AssertPrivyIdentityLinkedCantonKeyOptions {
  readonly verifiedIdentity: unknown | null | undefined;
  readonly publicKeyDer: string;
}

/**
 * {@link findPrivyIdentityLinkedCantonKey}, or throws: `PRIVY_IDENTITY_REQUIRED` without an identity,
 * `PRIVY_LINKED_WALLET_REQUIRED` when no linked `canton` embedded wallet has the key's fingerprint.
 */
export function assertPrivyIdentityLinkedCantonKey(
  input: AssertPrivyIdentityLinkedCantonKeyOptions,
): PrivyLinkedCantonWallet {
  if (input.verifiedIdentity == null) {
    throw new CantonPrivyError(
      "PRIVY_IDENTITY_REQUIRED",
      "identity",
      "A verified Privy identity is required.",
    );
  }
  const linked = findPrivyIdentityLinkedCantonKey({
    verifiedIdentity: input.verifiedIdentity,
    publicKeyDer: input.publicKeyDer,
  });
  if (!linked) {
    throw new CantonPrivyError(
      "PRIVY_LINKED_WALLET_REQUIRED",
      "identity",
      "The submitted Ed25519 key is not a Privy canton wallet linked to the verified Privy identity.",
    );
  }
  return linked;
}

function readLinkedAccounts(identity: unknown): readonly unknown[] {
  if (!isRecord(identity)) return [];
  return parseAccountCollection(
    identity.linked_accounts ?? identity.linkedAccounts ?? [],
  );
}

function parseAccountCollection(value: unknown): readonly unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function readString(
  record: Record<string, unknown>,
  key: string,
): string | null {
  const value = record[key];
  return typeof value === "string" && value.trim() ? value.trim() : null;
}
