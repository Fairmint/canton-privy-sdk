/** A managed wallet's party onboarding, in process. */

import { assertPartyHint } from "@fairmint/canton-protocol/party";
import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyPartyResult } from "../../core/party.js";
import {
  hasSurroundingWhitespace,
  PARTY_HINT_WHITESPACE_MESSAGE,
} from "../../internal/identifier.js";
import { withInputErrors } from "../../internal/keys.js";
import type { Cip103SigningSeam } from "../../provider/core.js";
import { runOnboardingCore } from "../../provider/onboarding.js";
import { requireWalletKind, validateIdentifier } from "../../provider/seam.js";
import type { CantonPrivyBackend } from "../backend/options.js";
import { createInProcessTransport } from "./provider.js";
import { createManagedSeam } from "./seam.js";
import type {
  CantonPrivyServerWalletAuth,
  ManagedWalletConfig,
} from "./types.js";
import {
  refuseKeyQuorum,
  resolveManagedAuth,
  resolveManagedWallet,
  validateBackend,
  validateManagedSpec,
} from "./wallet.js";

/** The options of {@link onboardCantonPrivyParty}. */
export interface OnboardCantonPrivyServerPartyOptions<TAuth> {
  readonly wallet: ManagedWalletConfig;
  /**
   * Required. True only for a new lifecycle: a wallet that is not found is created. False for an existing or uncertain
   * resource: a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`, never replaced.
   */
  readonly allowCreate: boolean;
  readonly audience: string;
  readonly backend: CantonPrivyBackend<TAuth>;
  readonly auth: CantonPrivyServerWalletAuth<TAuth>;
  /** Defaults to a stable ID of the audience and party, so a retry shares it. */
  readonly requestId?: string;
  /**
   * The party ID's hint, the part before `::`; required unless `discoverPartyHint`. It is public and permanent on the
   * Canton ledger: use an app label (`"treasury"`), never personal data.
   */
  readonly partyHint?: string;
  /**
   * With no `partyHint`: the key's hosted party is recovered (the first by hint), else a new party gets a short suggested
   * hint, as for a user. Without this flag a missing `partyHint` is refused.
   */
  readonly discoverPartyHint?: true;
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
 * A wallet owned by a key quorum is an organization's and is refused (`INVALID_SIGNING_REQUEST`, before Privy is
 * asked): its party is proposed and approved through `server.organization(spec)`.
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
  const spec = refuseKeyQuorum(validateManagedSpec(options.wallet));
  const backend = validateBackend(options.backend);
  const now = options.now ?? Date.now;
  // Before any Privy, policy or ledger call: the hint is checked first, or (only when asked for) left to discovery.
  const partyHint =
    options.partyHint === undefined && options.discoverPartyHint === true
      ? undefined
      : readManagedPartyHint(options.partyHint);
  const { wallet, authorizationKeyRef } = await resolveManagedWallet(spec, {
    allowCreate: options.allowCreate,
    ...(options.signal ? { signal: options.signal } : {}),
  });
  return runManagedOnboarding({
    seam: createManagedSeam(spec, wallet, authorizationKeyRef, now),
    audience: options.audience,
    backend,
    auth: options.auth,
    ...(partyHint !== undefined ? { partyHint } : {}),
    ...(options.requestId !== undefined
      ? { requestId: options.requestId }
      : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/**
 * Onboarding once the wallet is resolved and its seam built: the backend in process with `auth` (resolved per call from
 * the account it acts as), the party `partyHint::fingerprint`, or with no hint the key's hosted party (else a suggested
 * hint), as `onboardCantonPrivyParty` in `/browser` does for a user.
 */
export function runManagedOnboarding<TAuth, TContext>(options: {
  readonly seam: Cip103SigningSeam<TContext>;
  readonly audience: string;
  readonly backend: CantonPrivyBackend<TAuth>;
  readonly auth: CantonPrivyServerWalletAuth<TAuth>;
  readonly partyHint?: string;
  readonly requestId?: string;
  readonly maxPreparedTtlMs?: number;
  readonly now: () => number;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyResult> {
  return runOnboardingCore({
    seam: options.seam,
    audience: options.audience,
    client: createInProcessTransport(options.backend, (account) =>
      resolveManagedAuth(options.auth, account),
    ),
    ...(options.requestId !== undefined
      ? { requestId: options.requestId }
      : {}),
    ...(options.partyHint !== undefined
      ? { partyHint: options.partyHint }
      : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now: options.now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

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
  if (hasSurroundingWhitespace(value)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      PARTY_HINT_WHITESPACE_MESSAGE,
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
  // canton-protocol's own hint rules and messages (the ones buildExternalPartyId applies): its refusal is the one the
  // party ID would get, carried as the cause.
  withInputErrors(() => {
    assertPartyHint(partyHint);
  });
  return partyHint;
}
