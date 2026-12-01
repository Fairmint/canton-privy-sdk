/**
 * The `delegated` wallet kind: the user's own Privy `canton` wallet, which the user let the app's server sign with by
 * adding the app's key quorum as an additional signer. Found by Privy's listing of the user's wallets and checked
 * exactly before anything is signed; then signed with as a server wallet is, under the app's policy.
 */

import { CantonPrivyError } from "../../core/errors.js";
import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { cantonPublicKeyFingerprint } from "../../internal/keys.js";
import { throwIfAborted } from "../../provider/seam.js";
import { validateRequiredString } from "../ledger-shared.js";
import { sameStrings, sameUserIds } from "./records.js";
import type {
  CantonPrivyDelegatedWalletPolicy,
  CantonPrivyServerWalletAdapter,
  PrivyUserWalletRecord,
} from "./types.js";
import {
  raceAbortSignal,
  resolveAppAuthorizationKey,
  wrapManagedError,
} from "./wallet.js";

/** The fields of a delegated wallet's spec. */
const DELEGATED_KEYS = [
  "kind",
  "userId",
  "address",
  "signer",
  "policy",
  "networkId",
] as const;

/** A delegated wallet's spec, checked, with the server's adapter. */
export interface DelegatedSpec {
  /** Canonical (without `did:privy:`). */
  readonly userId: string;
  readonly address: string;
  readonly signerId: string;
  /** The override policy the app's signer must carry, exactly (empty: none). */
  readonly policyIds: readonly string[];
  readonly policy: CantonPrivyDelegatedWalletPolicy;
  readonly policyId: string;
  readonly privy: CantonPrivyServerWalletAdapter;
}

/** A Canton fingerprint: `1220` and 64 lowercase hex characters. */
const CANTON_ADDRESS = /^1220[0-9a-f]{64}$/u;

/** Checks a delegated wallet's spec before Privy is asked anything; `INVALID_SIGNING_REQUEST` (policy: its own code). */
export function validateDelegatedSpec(
  spec: unknown,
  privy: CantonPrivyServerWalletAdapter,
): DelegatedSpec {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(spec) || !hasOnlyKeys(spec, DELEGATED_KEYS)) {
    throw invalid(
      `A delegated wallet takes only ${DELEGATED_KEYS.join(", ")}.`,
    );
  }
  const userId = validateRequiredString(spec["userId"], "userId");
  const canonical = canonicalPrivyUserId(userId);
  if (!canonical || /[\s/?#]/u.test(canonical)) {
    throw invalid("userId must be a Privy user ID.");
  }
  const address = spec["address"];
  if (typeof address !== "string" || !CANTON_ADDRESS.test(address)) {
    throw invalid(
      "address must be the wallet's Canton address (1220 and 64 lowercase hex characters).",
    );
  }
  const signer = spec["signer"];
  if (!isRecord(signer) || !hasOnlyKeys(signer, ["keyQuorumId", "policyIds"])) {
    throw invalid("signer must be { keyQuorumId, policyIds? }.");
  }
  const signerId = validateRequiredString(
    signer["keyQuorumId"],
    "signer.keyQuorumId",
  );
  const policyIds: unknown = signer["policyIds"] ?? [];
  if (
    !Array.isArray(policyIds) ||
    policyIds.length > 1 ||
    !policyIds.every(
      (id: unknown) => typeof id === "string" && id !== "" && id.trim() === id,
    )
  ) {
    throw invalid(
      "signer.policyIds must hold at most one Privy policy ID (Privy's limit).",
    );
  }
  const policy = spec["policy"];
  if (!isRecord(policy) || typeof policy["authorize"] !== "function") {
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "policy.authorize must be a function.",
    );
  }
  if (
    !isRecord(privy) ||
    typeof privy.findUserWallet !== "function" ||
    typeof privy.rawSign !== "function"
  ) {
    throw invalid(
      "A delegated wallet needs a privy adapter with findUserWallet and rawSign: use privyServerWallets(client, { authorizationKey }).",
    );
  }
  return Object.freeze({
    userId: canonical,
    address,
    signerId,
    policyIds: Object.freeze([...(policyIds as string[])]),
    policy: policy as unknown as CantonPrivyDelegatedWalletPolicy,
    policyId: validateRequiredString(policy["id"], "policy.id"),
    privy,
  });
}

/**
 * Finds the user's wallet and checks it exactly (see {@link assertDelegatedWallet}), and reads the app's key: the wallet
 * and the key reference the app's signer signs with.
 */
export async function resolveDelegatedWallet(
  spec: DelegatedSpec,
  signal: AbortSignal | undefined,
): Promise<{
  readonly wallet: PrivyUserWalletRecord;
  readonly authorizationKeyRef: string;
}> {
  throwIfAborted(signal, "wallet");
  const { keyRef } = await resolveAppAuthorizationKey(
    spec.privy,
    undefined,
    signal,
  );
  throwIfAborted(signal, "wallet");
  const findUserWallet = spec.privy.findUserWallet;
  let found: PrivyUserWalletRecord | null;
  try {
    found = await raceAbortSignal(
      () =>
        (findUserWallet as NonNullable<typeof findUserWallet>).call(
          spec.privy,
          {
            userId: spec.userId,
            address: spec.address,
            ...(signal ? { signal } : {}),
          },
        ),
      signal,
      "wallet",
    );
  } catch (cause) {
    throwIfAborted(signal, "wallet");
    throw wrapManagedError(
      cause,
      "PRIVY_UNAVAILABLE",
      "wallet",
      "The user's Privy wallet could not be read.",
      true,
    );
  }
  throwIfAborted(signal, "wallet");
  if (found === null) {
    throw new CantonPrivyError(
      "NO_CANTON_WALLET",
      "wallet",
      "Privy lists no canton wallet of the user at this address.",
    );
  }
  assertDelegatedWallet(found, spec);
  return { wallet: found, authorizationKeyRef: keyRef };
}

/**
 * The user's wallet, exactly as configured: when Privy names an owner quorum, owned by that user alone; its key the
 * address's; the app's key quorum among its signers, with exactly the configured override policy (none when none is
 * configured). Other signers the user added are not the app's concern.
 *
 * Ownership: Privy's wallet names no user, so the wallet must come from Privy's listing of that user's wallets
 * (`findUserWallet`, which filters by `user_id` on Privy's side), plus the owner quorum check here. The live owner shape
 * is checked by `scripts/live-privy-checks.ts`.
 */
export function assertDelegatedWallet(
  wallet: PrivyUserWalletRecord,
  spec: Pick<DelegatedSpec, "userId" | "address" | "signerId" | "policyIds">,
): void {
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid user wallet.",
    );
  if (
    !isRecord(wallet) ||
    typeof wallet.walletId !== "string" ||
    !wallet.walletId ||
    typeof wallet.address !== "string" ||
    typeof wallet.publicKeyDer !== "string" ||
    !Array.isArray(wallet.additionalSigners)
  ) {
    throw invalid();
  }
  const context = {
    safeContext: { walletId: wallet.walletId, keyQuorumId: spec.signerId },
  };
  let fingerprint: string;
  try {
    fingerprint = cantonPublicKeyFingerprint(wallet.publicKeyDer);
  } catch (cause) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The user's Privy wallet does not expose a valid Ed25519 public key.",
      { cause },
    );
  }
  if (wallet.address !== spec.address || fingerprint !== spec.address) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The user's Privy wallet key is not the configured address's.",
    );
  }
  const owner = wallet.ownerKeyQuorum;
  if (
    owner !== undefined &&
    (!sameUserIds(owner.userIds, [spec.userId]) ||
      owner.threshold !== 1 ||
      owner.authorizationPublicKeysDer.length > 0 ||
      (owner.nestedKeyQuorumIds ?? []).length > 0)
  ) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The Privy wallet is not owned by the configured user alone.",
      context,
    );
  }
  const signer = wallet.additionalSigners.find(
    (entry) => isRecord(entry) && entry.signerId === spec.signerId,
  );
  if (signer === undefined) {
    throw new CantonPrivyError(
      "SIGNER_NOT_GRANTED",
      "wallet",
      "The user's wallet does not have the app's key quorum as a signer: the user grants it in the browser.",
      context,
    );
  }
  if (
    !Array.isArray(signer.overridePolicyIds) ||
    !sameStrings(signer.overridePolicyIds, spec.policyIds)
  ) {
    throw new CantonPrivyError(
      "WALLET_POLICY_MISMATCH",
      "wallet",
      spec.policyIds.length === 0
        ? "The app's signer on the user's wallet has an override policy, and none is configured."
        : "The app's signer on the user's wallet has another override policy than the configured one.",
      context,
    );
  }
}
