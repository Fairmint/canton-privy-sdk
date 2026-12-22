/** The identity checks for `user` callers: the Privy identity token's linked Canton wallet. */

import { CantonPrivyError } from "../core/errors.js";
import { isRecord } from "../internal/cip103.js";
import { cantonPublicKeyFingerprint } from "../internal/keys.js";

/** A Privy `canton` embedded wallet linked to a verified Privy identity. */
export interface PrivyLinkedCantonWallet {
  /** The wallet's Canton fingerprint (Privy's `canton` address). */
  readonly address: string;
  /**
   * Privy's wallet ID, when the identity names it: the linked account's `id`, or the `walletId` of
   * `verifyPrivyRequest`'s `cantonWallets`. Absent when Privy left it out.
   */
  readonly walletId?: string;
  /** The linked account, or the verified wallet, it was read from. */
  readonly raw: unknown;
}

/** The options of {@link findPrivyIdentityLinkedCantonKey}. */
export interface FindPrivyIdentityLinkedCantonKeyOptions {
  /**
   * The user as Privy verified them: `verifyPrivyRequest`'s `identity`, or `@privy-io/node`'s user. Never client input.
   */
  readonly verifiedIdentity: unknown;
  /** The claimed key, base64 (raw or DER). */
  readonly publicKeyDer: string;
  /**
   * Linked `canton` wallets that are not the user's own (an organization's key-quorum wallet the user is a member of,
   * as the app's backend classified them; Canton fingerprints, compared exactly). Privy lists such a wallet among the
   * user's linked accounts like the user's own embedded wallet, so a key at one of these addresses is taken as not
   * linked. Defaults to none.
   */
  readonly excludedWalletAddresses?: readonly string[];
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
  if (
    excludedAddresses(input.excludedWalletAddresses).includes(expectedAddress)
  )
    return null;
  // `verifyPrivyRequest`'s identity (`/privy-node`): its `cantonWallets` were read from verified Privy answers.
  const verified: unknown = isRecord(input.verifiedIdentity)
    ? input.verifiedIdentity.cantonWallets
    : undefined;
  if (Array.isArray(verified)) {
    for (const wallet of verified as readonly unknown[]) {
      if (isRecord(wallet) && wallet.address === expectedAddress) {
        const walletId = readString(wallet, "walletId");
        return {
          address: expectedAddress,
          ...(walletId !== null ? { walletId } : {}),
          raw: wallet,
        };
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
      const walletId = readString(account, "id");
      return {
        address,
        ...(walletId !== null ? { walletId } : {}),
        raw: account,
      };
    }
  }
  return null;
}

/** The options of {@link assertPrivyIdentityLinkedCantonKey}. */
export interface AssertPrivyIdentityLinkedCantonKeyOptions {
  /** The user as Privy verified them; null or undefined throws `PRIVY_IDENTITY_REQUIRED`. */
  readonly verifiedIdentity: unknown | null | undefined;
  /** The claimed key, base64 (raw or DER). */
  readonly publicKeyDer: string;
  /** As {@link FindPrivyIdentityLinkedCantonKeyOptions.excludedWalletAddresses}. */
  readonly excludedWalletAddresses?: readonly string[];
}

/**
 * {@link findPrivyIdentityLinkedCantonKey}, or throws: `PRIVY_IDENTITY_REQUIRED` without an identity,
 * `PRIVY_LINKED_WALLET_REQUIRED` when no linked `canton` embedded wallet has the key's fingerprint
 * (`safeContext.reason` `not-linked`), or when the key's wallet is one of `excludedWalletAddresses`
 * (`safeContext.reason` `not-personal`: not the user's own).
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
  const excluded = excludedAddresses(input.excludedWalletAddresses);
  const linked = findPrivyIdentityLinkedCantonKey({
    verifiedIdentity: input.verifiedIdentity,
    publicKeyDer: input.publicKeyDer,
  });
  if (linked && excluded.includes(linked.address)) {
    throw new CantonPrivyError(
      "PRIVY_LINKED_WALLET_REQUIRED",
      "identity",
      "The submitted Ed25519 key is not the user's own Privy canton wallet.",
      { safeContext: { reason: "not-personal" } },
    );
  }
  if (!linked) {
    throw new CantonPrivyError(
      "PRIVY_LINKED_WALLET_REQUIRED",
      "identity",
      "The submitted Ed25519 key is not a Privy canton wallet linked to the verified Privy identity.",
      { safeContext: { reason: "not-linked" } },
    );
  }
  return linked;
}

/** `excludedWalletAddresses`, checked: anything but an array of strings is refused, never read as "none". */
function excludedAddresses(
  value: readonly string[] | undefined,
): readonly string[] {
  if (value === undefined) return [];
  if (
    !Array.isArray(value) ||
    !(value as readonly unknown[]).every((entry) => typeof entry === "string")
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "excludedWalletAddresses must be an array of canton addresses.",
    );
  }
  return value;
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
