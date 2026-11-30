/** Organization wallets: a `canton` wallet owned by a Privy key quorum, and the context its operations share. */

import { readPartyNamespace } from "@fairmint/canton-protocol/party";
import type { Cip103Account } from "../../core/cip103-types.js";
import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyTransport } from "../../core/wire.js";
import { isBoundedIdentifier } from "../../internal/cip103.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../../internal/keys.js";
import { requireWalletKind, validateIdentifier } from "../../provider/seam.js";
import type { CantonPrivyBackend } from "../backend/options.js";
import { createInProcessTransport } from "../managed/provider.js";
import type {
  CantonPrivyServerWalletAuth,
  CantonPrivyServerWalletSpec,
  ManagedSpec,
  PrivyKeyQuorumOwner,
  CantonPrivyServerWalletAdapter,
  PrivyServerWalletRecord,
} from "../managed/types.js";
import {
  resolveManagedAuth,
  resolveManagedWallet,
  validateBackend,
  validateManagedSpec,
} from "../managed/wallet.js";
import type { IntentAdapterMethod } from "./intent.js";
import { organizationSpec } from "./signers-intent.js";
import type { CantonPrivyOrganizationOptions } from "./transaction.js";

/** The organization wallet {@link createCantonPrivyOrganizationWallet} found or created, checked. */
export interface CantonPrivyOrganizationWallet {
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** The wallet's Ed25519 key, base64: every party of the organization is in its namespace. */
  readonly publicKeyDer: string;
  /** The key's Canton fingerprint (`1220…`), the namespace of the organization's party IDs (`partyHint::fingerprint`). */
  readonly publicKeyFingerprint: string;
}

/** The options of {@link createCantonPrivyOrganizationWallet}. */
export interface CantonPrivyOrganizationWalletOptions {
  /** A `server` wallet with `keyQuorum`, and an adapter with `createKeyQuorumWallet`. */
  readonly wallet: CantonPrivyServerWalletSpec;
  readonly signal?: AbortSignal;
}

/**
 * Finds or creates an organization's wallet: a Privy `canton` wallet owned by `wallet.keyQuorum`, with exactly
 * `additionalSignerIds` and the policy's Privy policies (the adapter's `createKeyQuorumWallet`). Server only. Call it
 * once the app decided to create the organization (its members, threshold, signers and policies come from the app's
 * server configuration, never from request input), then store the result and propose the party
 * ({@link proposeCantonPrivyOrganizationParty}), which never creates a wallet.
 *
 * Safe to repeat: the wallet is found by the external ID the SDK derives from `resourceKey` (never derive it yourself),
 * and a create carries an idempotency key derived from it, so a retry after a lost answer or a crash finds or gets the
 * same wallet. Whether found or created, the wallet is checked exactly (key and address, external ID, owner quorum,
 * signers, policies): a difference is `WALLET_OWNERSHIP_MISMATCH` or `WALLET_POLICY_MISMATCH`. It asks no backend, no
 * policy and no hook: there is no party yet, and nothing is signed. `INVALID_SIGNING_REQUEST` without `keyQuorum` or
 * without the adapter's `createKeyQuorumWallet`, before Privy is asked.
 */
export async function createCantonPrivyOrganizationWallet(
  options: CantonPrivyOrganizationWalletOptions,
): Promise<CantonPrivyOrganizationWallet> {
  requireWalletKind(options.wallet, "server");
  const spec = validateManagedSpec(options.wallet);
  if (spec.keyQuorum === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "An organization wallet needs keyQuorum.",
    );
  }
  if (typeof spec.privy.createKeyQuorumWallet !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privy must implement createKeyQuorumWallet.",
    );
  }
  const { wallet } = await resolveManagedWallet(spec, {
    allowCreate: true,
    ...(options.signal ? { signal: options.signal } : {}),
  });
  const publicKeyDer = canonicalCantonPublicKey(wallet.publicKeyDer);
  return Object.freeze({
    walletId: wallet.walletId,
    publicKeyDer,
    publicKeyFingerprint: cantonPublicKeyFingerprint(publicKeyDer),
  });
}

export interface OrganizationContext {
  readonly spec: ManagedSpec & { readonly keyQuorum: PrivyKeyQuorumOwner };
  readonly adapter: CantonPrivyServerWalletAdapter;
  readonly wallet: PrivyServerWalletRecord;
  /** The app's validated (trimmed) authorization key reference. */
  readonly authorizationKeyRef: string;
  /** Whether the app's validated authorization key is a member of the wallet's key quorum. */
  readonly appKeyIsQuorumMember: boolean;
  readonly audience: string;
  readonly account: Cip103Account;
  readonly client: CantonPrivyTransport;
  readonly now: () => number;
}

/** An organization wallet found and checked at Privy, before its party is known. */
interface OrganizationWallet<TAuth> {
  readonly spec: OrganizationContext["spec"];
  readonly wallet: PrivyServerWalletRecord;
  readonly authorizationKeyRef: string;
  readonly appKeyIsQuorumMember: boolean;
  readonly publicKeyDer: string;
  readonly backend: CantonPrivyBackend<TAuth>;
  readonly audience: string;
  readonly now: () => number;
}

/**
 * Checks the wallet (it must have `keyQuorum`) and the adapter, and finds and checks the wallet at Privy. It never
 * creates one: a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY` ({@link createCantonPrivyOrganizationWallet}
 * creates it).
 */
export async function openOrganizationWallet<TAuth>(
  options: {
    readonly wallet: CantonPrivyServerWalletSpec;
    readonly audience: string;
    readonly backend: CantonPrivyBackend<TAuth>;
    readonly now?: () => number;
    readonly signal?: AbortSignal;
  },
  methods: readonly IntentAdapterMethod[],
): Promise<OrganizationWallet<TAuth>> {
  requireWalletKind(options.wallet, "server");
  const spec = organizationSpec(options.wallet, methods);
  const backend = validateBackend(options.backend);
  const audience = validateIdentifier(options.audience, "audience");
  const now = options.now ?? Date.now;
  const { wallet, authorizationKeyRef, appKeyIsQuorumMember } =
    await resolveManagedWallet(spec, {
      allowCreate: false,
      ...(options.signal ? { signal: options.signal } : {}),
    });
  return {
    spec,
    wallet,
    authorizationKeyRef,
    appKeyIsQuorumMember,
    publicKeyDer: canonicalCantonPublicKey(wallet.publicKeyDer),
    backend,
    audience,
    now,
  };
}

/** The organization context for `partyId`, whose namespace must be the wallet key's fingerprint. */
export function organizationContext<TAuth>(
  opened: OrganizationWallet<TAuth>,
  partyId: unknown,
  auth: CantonPrivyServerWalletAuth<TAuth>,
): OrganizationContext {
  if (
    typeof partyId !== "string" ||
    !isBoundedIdentifier(partyId) ||
    readPartyNamespace(partyId) !==
      cantonPublicKeyFingerprint(opened.publicKeyDer)
  ) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "partyId's namespace is not the organization wallet key's fingerprint.",
    );
  }
  const account = Object.freeze({
    partyId,
    publicKeyDer: opened.publicKeyDer,
  });
  return {
    spec: opened.spec,
    adapter: opened.spec.privy,
    wallet: opened.wallet,
    authorizationKeyRef: opened.authorizationKeyRef,
    appKeyIsQuorumMember: opened.appKeyIsQuorumMember,
    audience: opened.audience,
    account,
    client: createInProcessTransport(
      opened.backend,
      resolveManagedAuth(auth, account),
    ),
    now: opened.now,
  };
}

/** Checks the wallet (it must have `keyQuorum`) and the adapter, finds and checks the wallet at Privy, and the party. */
export async function openOrganization<TAuth>(
  options: CantonPrivyOrganizationOptions<TAuth>,
  methods: readonly IntentAdapterMethod[],
): Promise<OrganizationContext> {
  return organizationContext(
    await openOrganizationWallet(options, methods),
    options.partyId,
    options.auth,
  );
}
