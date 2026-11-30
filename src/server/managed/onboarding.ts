/** A managed wallet's party onboarding, in process. */

import { buildExternalPartyId } from "@fairmint/canton-protocol/party";
import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyPartyResult } from "../../core/party.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
  withInputErrors,
} from "../../internal/keys.js";
import { runOnboardingCore } from "../../provider/onboarding.js";
import { requireWalletKind, validateIdentifier } from "../../provider/seam.js";
import type { CantonPrivyBackend } from "../backend/options.js";
import { createInProcessTransport } from "./provider.js";
import {
  createManagedSeam,
  validateQuorumApprovals,
  withAppKeyApproval,
} from "./seam.js";
import type {
  CantonPrivyServerWalletAuth,
  CantonPrivyServerWalletSpec,
  PrivyKeyQuorumApprovals,
} from "./types.js";
import {
  resolveManagedAuth,
  resolveManagedWallet,
  validateBackend,
  validateManagedSpec,
} from "./wallet.js";

/** The options of {@link onboardCantonPrivyParty}. */
export interface OnboardCantonPrivyServerPartyOptions<TAuth> {
  readonly wallet: CantonPrivyServerWalletSpec;
  /**
   * Required. True only for a new lifecycle: a wallet that is not found is created. False for an existing or uncertain
   * resource: a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`, never replaced. Always false for a `keyQuorum`
   * wallet, which {@link createCantonPrivyOrganizationWallet} creates.
   */
  readonly allowCreate: boolean;
  readonly audience: string;
  readonly backend: CantonPrivyBackend<TAuth>;
  readonly auth: CantonPrivyServerWalletAuth<TAuth>;
  /** Defaults to a stable ID of the audience and party, so a retry shares it. */
  readonly requestId?: string;
  /**
   * Required: the party ID's hint, the part before `::`. It is public and permanent on the Canton ledger: use an app
   * label (`"treasury"`), never personal data.
   */
  readonly partyHint: string;
  /** A `keyQuorum` wallet's approvals for the topology signature (see the provider's `approvals`). */
  readonly approvals?: PrivyKeyQuorumApprovals;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours
   * (`MAX_PREPARED_TTL_MS`). Must be at least the backend's `ttlMs`.
   */
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/**
 * Creates or recovers the external party whose key is a Privy-managed wallet (`wallet.kind: "server"`), finding
 * the wallet or, only when `allowCreate` is true, creating it. Server only. `partyHint` is required and checked before
 * any Privy, policy or ledger call. Calls `backend` in-process with `auth`:
 * backend `findParty` first, and a party the participant already has is returned as `recovered` with no policy call
 * and no Privy signature. Otherwise backend `prepareParty`, the policy's approval of the topology, Privy raw signing
 * (verified here), backend `allocateParty`.
 *
 * A `keyQuorum` (organization) wallet's party, when every approval is at hand in this one call, is onboarded as an
 * organization's: `prepareParty` and `allocateParty` are marked `organization`, so the backend (which needs
 * `organization`, and so an explicit replay store) asks `organization.authorizeActor` for `propose` and then `execute`
 * (kind `party`) exactly as for {@link proposeCantonPrivyOrganizationParty}, and claims the allocation once: a lost
 * allocation answer is -32002, and onboarding again recovers the party. Such a wallet is never created here
 * (`allowCreate: true` with `keyQuorum` is `INVALID_SIGNING_REQUEST` before Privy is asked): create it with
 * {@link createCantonPrivyOrganizationWallet}.
 */
export async function onboardCantonPrivyParty<TAuth>(
  options: OnboardCantonPrivyServerPartyOptions<TAuth>,
): Promise<CantonPrivyPartyResult> {
  requireWalletKind(options.wallet, "server");
  if (typeof options.allowCreate !== "boolean") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "allowCreate must be true or false.",
    );
  }
  const spec = validateManagedSpec(options.wallet);
  if (options.allowCreate && spec.keyQuorum !== undefined) {
    // An organization's wallet is created on its own, by the app's decision, before any party or proposal exists.
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "allowCreate must be false for a keyQuorum wallet: create it with createCantonPrivyOrganizationWallet.",
    );
  }
  const quorumApprovals = validateQuorumApprovals(spec, options.approvals);
  const backend = validateBackend(options.backend);
  const now = options.now ?? Date.now;
  // Before any Privy, policy or ledger call: a managed party has no user to list or choose for.
  const partyHint = readManagedPartyHint(options.partyHint);
  const resolved = await resolveManagedWallet(spec, {
    allowCreate: options.allowCreate,
    ...(options.signal ? { signal: options.signal } : {}),
  });
  const { wallet, authorizationKeyRef } = resolved;
  const publicKeyDer = canonicalCantonPublicKey(wallet.publicKeyDer);
  const auth = resolveManagedAuth(options.auth, {
    partyId: `${partyHint}::${cantonPublicKeyFingerprint(publicKeyDer)}`,
    publicKeyDer,
  });
  return runOnboardingCore({
    seam: createManagedSeam(
      spec,
      wallet,
      authorizationKeyRef,
      now,
      withAppKeyApproval(quorumApprovals, resolved),
    ),
    audience: options.audience,
    // An organization's party: the backend asks its actor hook and claims the allocation, as for a proposal.
    client: createInProcessTransport(
      backend,
      auth,
      spec.keyQuorum !== undefined ? {} : undefined,
    ),
    ...(options.requestId !== undefined
      ? { requestId: options.requestId }
      : {}),
    partyHint,
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/** A canonical Canton hash that stands in for a key not looked up yet, so `buildExternalPartyId` checks only the hint. */
const HINT_CHECK_PLACEHOLDER_FINGERPRINT = `1220${"0".repeat(64)}`;

/**
 * A managed party's required hint, checked against every rule the party ID will be held to (characters, no `::`, no
 * trailing `:`, length), none of which needs the key: a hint the party ID would refuse must not first find or create a
 * Privy wallet. `INVALID_SIGNING_REQUEST`.
 */
export function readManagedPartyHint(value: unknown): string {
  if (value === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint is required: the managed party's hint, the part of its party ID before ::.",
    );
  }
  const partyHint = validateIdentifier(value, "partyHint");
  if (partyHint.includes("::")) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint must not contain the Canton party separator (::).",
    );
  }
  // canton-protocol's own hint rules and messages, run with a placeholder fingerprint since there is no key yet: its
  // refusal is the one the party ID would get, carried as the cause.
  withInputErrors(() =>
    buildExternalPartyId(partyHint, HINT_CHECK_PLACEHOLDER_FINGERPRINT),
  );
  return partyHint;
}
