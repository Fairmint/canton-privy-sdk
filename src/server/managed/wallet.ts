/** A managed wallet's spec, its validation, and finding or creating its Privy wallet. */

import type { Cip103Account } from "../../core/cip103-types.js";
import { base64ToBytes, bytesToBase64 } from "../../core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorCode,
  type CantonPrivyErrorPhase,
} from "../../core/errors.js";
import {
  canonicalPrivyUserId,
  deriveCantonPrivyStableId,
} from "../../core/privy-keys.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { throwIfAborted } from "../../provider/seam.js";
import type { CantonPrivyBackend } from "../backend/options.js";
import { validateRequiredString } from "../ledger-shared.js";
import {
  assertManagedWallet,
  normalizeNonEmptyStrings,
  parseManagedWallet,
  validateAuthorizationKey,
} from "./records.js";
import type {
  CantonPrivyServerWalletAdapter,
  CantonPrivyServerWalletAuth,
  ManagedWalletConfig,
  ManagedSpec,
  PrivyKeyQuorumOwner,
  PrivyAuthorizationKeyRef,
  PrivyServerWalletRecord,
} from "./types.js";

/**
 * A server wallet's spec only: a wallet owned by a key quorum is an organization's, whose signatures are proposed and
 * approved through `server.organization(spec)`, never made in one call. `INVALID_SIGNING_REQUEST` before Privy is asked.
 */
export function refuseKeyQuorum(spec: ManagedSpec): ManagedSpec {
  if (spec.keyQuorum !== undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A wallet owned by a key quorum is an organization's: use server.organization({ wallet }).",
    );
  }
  return spec;
}

/** The most members a configured key quorum may have. */
export const MAX_QUORUM_MEMBERS = 64;

const P256_SPKI_PREFIX_BASE64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE";

const MANAGED_WALLET_KEYS = [
  "kind",
  "resourceKey",
  "displayName",
  "authorizationKey",
  "privy",
  "policy",
  "keyQuorum",
  "additionalSignerIds",
] as const;

export function validateManagedSpec(wallet: ManagedWalletConfig): ManagedSpec {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  // Unknown fields are refused, not ignored: a field that no longer exists (or a misspelt one) must not quietly
  // select a new wallet and so a new party.
  if (!isRecord(wallet) || !hasOnlyKeys(wallet, MANAGED_WALLET_KEYS)) {
    throw invalid(`wallet takes only ${MANAGED_WALLET_KEYS.join(", ")}.`);
  }
  const { privy, policy } = wallet;
  if (
    !isRecord(privy) ||
    typeof privy.findWalletByExternalId !== "function" ||
    typeof privy.createWallet !== "function" ||
    typeof privy.rawSign !== "function"
  ) {
    throw invalid(
      "wallet.privy must implement findWalletByExternalId, createWallet and rawSign.",
    );
  }
  if (!isRecord(policy) || typeof policy.authorize !== "function") {
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "wallet.policy.authorize must be a function.",
    );
  }
  return {
    resourceKey: validateRequiredString(wallet.resourceKey, "resourceKey"),
    displayName: validateRequiredString(wallet.displayName, "displayName"),
    ...(wallet.authorizationKey !== undefined
      ? { authorizationKey: wallet.authorizationKey }
      : {}),
    privy,
    policy,
    policyId: validateRequiredString(policy.id, "policy.id"),
    policyIds: normalizeNonEmptyStrings(
      policy.privyPolicyIds,
      "policy.privyPolicyIds",
      { code: "MANAGED_POLICY_INVALID", phase: "policy" },
    ),
    ...(wallet.keyQuorum !== undefined
      ? { keyQuorum: validateKeyQuorumOwner(wallet.keyQuorum) }
      : {}),
    additionalSignerIds: validateIdList(
      wallet.additionalSignerIds ?? [],
      "wallet.additionalSignerIds",
    ),
  };
}

/** A configured key quorum, checked and normalized: unique members, keys as canonical P-256 SPKI, 1 <= m <= n. */
export function validateKeyQuorumOwner(
  value: unknown,
  label = "wallet.keyQuorum",
): PrivyKeyQuorumOwner {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "keyQuorumId",
      "threshold",
      "userIds",
      "authorizationPublicKeysDer",
    ])
  ) {
    throw invalid(
      `${label} must be { keyQuorumId, threshold, userIds, authorizationPublicKeysDer }.`,
    );
  }
  const keyQuorumId = validateRequiredString(
    value["keyQuorumId"],
    `${label}.keyQuorumId`,
  );
  const userIds = validateIdList(value["userIds"], `${label}.userIds`);
  // One user named in both forms (with and without `did:privy:`) is one member, never two.
  if (new Set(userIds.map(canonicalPrivyUserId)).size !== userIds.length) {
    throw invalid(`${label}.userIds names one user twice.`);
  }
  const keys = value["authorizationPublicKeysDer"];
  if (!Array.isArray(keys)) {
    throw invalid(`${label}.authorizationPublicKeysDer must be a list.`);
  }
  const authorizationPublicKeysDer = keys.map((key) => {
    const canonical = canonicalP256Spki(key);
    if (canonical === null) {
      throw invalid(
        `${label}.authorizationPublicKeysDer must hold P-256 SPKI public keys.`,
      );
    }
    return canonical;
  });
  if (new Set(authorizationPublicKeysDer).size !== keys.length) {
    throw invalid(`${label}.authorizationPublicKeysDer repeats a key.`);
  }
  const members = userIds.length + authorizationPublicKeysDer.length;
  const threshold = value["threshold"];
  if (members === 0 || members > MAX_QUORUM_MEMBERS) {
    throw invalid(
      `${label} must have 1 to ${String(MAX_QUORUM_MEMBERS)} members.`,
    );
  }
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > members
  ) {
    throw invalid(
      `${label}.threshold must be an integer from 1 to the number of members.`,
    );
  }
  return Object.freeze({
    keyQuorumId,
    threshold,
    userIds: Object.freeze([...userIds]),
    authorizationPublicKeysDer: Object.freeze(authorizationPublicKeysDer),
  });
}

/** A list of distinct bounded IDs (user IDs, key quorum IDs); a repeat or an invalid entry is refused. */
function validateIdList(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} must be a list.`,
    );
  }
  const ids = value.map((id) => validateRequiredString(id, label));
  if (new Set(ids).size !== ids.length || ids.length > MAX_QUORUM_MEMBERS) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} must hold at most ${String(MAX_QUORUM_MEMBERS)} distinct IDs.`,
    );
  }
  return ids;
}

/** A P-256 SPKI public key as canonical base64 (Privy may wrap it in lines), or null for anything else. */
export function canonicalP256Spki(value: unknown): string | null {
  if (typeof value !== "string") return null;
  let der: Uint8Array;
  try {
    der = base64ToBytes(value.replace(/\s/gu, ""));
  } catch {
    return null;
  }
  const prefix = base64ToBytes(P256_SPKI_PREFIX_BASE64);
  if (
    der.length !== 91 ||
    !prefix.every((byte, index) => der[index] === byte)
  ) {
    return null;
  }
  return bytesToBase64(der);
}

export function validateBackend<TAuth>(
  backend: CantonPrivyBackend<TAuth>,
): CantonPrivyBackend<TAuth> {
  if (!isRecord(backend) || typeof backend.handle !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "backend must be a CantonPrivyBackend.",
    );
  }
  return backend;
}

export function resolveManagedAuth<TAuth>(
  auth: CantonPrivyServerWalletAuth<TAuth>,
  account: Cip103Account,
): TAuth {
  return typeof auth === "function"
    ? (auth as (account: Cip103Account) => TAuth)(Object.freeze({ ...account }))
    : auth;
}

/**
 * The Privy `external_id` of a server or organization wallet: derived from the app's `resourceKey`, never by the app.
 * Frozen by the golden vectors in `test/vectors/derivations/` (it drifted once between releases, which orphans every
 * wallet: the SDK no longer finds it).
 */
export function managedWalletExternalId(resourceKey: string): string {
  return deriveCantonPrivyStableId("canton_privy", [resourceKey]);
}

/**
 * The app's authorization key, checked, and the managed wallet found by its external ID (or null), parsed but not yet
 * checked against the configuration. While the current key cannot sign, a single-key wallet that a listed previous
 * key owns is still found, with that key: it neither signs for the wallet nor needs the current one.
 */
export async function findManagedWallet(
  spec: ManagedSpec,
  signal: AbortSignal | undefined,
): Promise<{
  readonly wallet: PrivyServerWalletRecord | null;
  readonly authorizationKey: PrivyAuthorizationKeyRef;
  readonly externalId: string;
}> {
  throwIfAborted(signal, "wallet");
  let authorizationKey: PrivyAuthorizationKeyRef | undefined;
  let keyFailure: unknown;
  try {
    authorizationKey = await resolveAppAuthorizationKey(
      spec.privy,
      spec.authorizationKey,
      signal,
    );
  } catch (error) {
    throwIfAborted(signal, "wallet");
    // Only an outage (a KMS that did not sign), never a malformed or repeated key.
    if (
      !(error instanceof CantonPrivyError && error.retryable) ||
      spec.keyQuorum !== undefined ||
      typeof spec.privy.previousAuthorizationKeys !== "function"
    ) {
      throw error;
    }
    keyFailure = error;
  }
  throwIfAborted(signal, "wallet");
  const externalId = managedWalletExternalId(spec.resourceKey);
  const wallet = await recoverManagedWallet(spec, externalId, signal);
  if (authorizationKey === undefined) {
    const owner =
      wallet === null
        ? undefined
        : await previousOwnerKey(spec.privy, wallet, signal);
    if (owner === undefined) throw keyFailure;
    authorizationKey = owner;
  }
  return { wallet, authorizationKey, externalId };
}

async function recoverManagedWallet(
  spec: ManagedSpec,
  externalId: string,
  signal: AbortSignal | undefined,
): Promise<PrivyServerWalletRecord | null> {
  try {
    // Raced against the signal too: an adapter that ignores it must not leave onboarding hanging.
    const recovered = await raceAbortSignal(
      () =>
        spec.privy.findWalletByExternalId({
          externalId,
          ...(signal ? { signal } : {}),
        }),
      signal,
      "wallet",
    );
    throwIfAborted(signal, "wallet");
    return recovered === null ? null : parseManagedWallet(recovered);
  } catch (cause) {
    throwIfAborted(signal, "wallet");
    throw wrapManagedError(
      cause,
      "PRIVY_UNAVAILABLE",
      "wallet",
      "The managed Privy wallet could not be recovered.",
      true,
    );
  }
}

/**
 * The app's authorization key, checked: the one configured, else the adapter's `appAuthorizationKey()` (the key
 * `privyServerWallets` was given). `AUTHORIZATION_KEY_UNAVAILABLE` when there is neither, or the adapter's fails (its
 * failure is never quoted: it may name a key handle).
 */
export async function resolveAppAuthorizationKey(
  privy: CantonPrivyServerWalletAdapter,
  configured: PrivyAuthorizationKeyRef | undefined,
  signal: AbortSignal | undefined,
): Promise<PrivyAuthorizationKeyRef> {
  if (configured !== undefined) return validateAuthorizationKey(configured);
  const read = privy.appAuthorizationKey;
  if (typeof read !== "function") {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The server's privy adapter does not name the app's authorization key (appAuthorizationKey): use privyServerWallets(client, { authorizationKey }).",
    );
  }
  let key: PrivyAuthorizationKeyRef;
  try {
    key = await raceAbortSignal(
      () => read.call(privy, signal ? { signal } : {}),
      signal,
      "authorization-key",
    );
  } catch (cause) {
    throwIfAborted(signal, "authorization-key");
    if (cause instanceof CantonPrivyError) throw cause;
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The app's authorization key could not be read.",
    );
  }
  return validateAuthorizationKey(key);
}

/**
 * The key that owns a found single-key wallet: the app's current key, or one of the previous keys the adapter lists
 * (`previousAuthorizationKeys`) while wallets move to a new one. The current key when it is neither, so the caller's
 * exact owner check refuses the wallet.
 */
async function resolveOwnerKey(
  privy: CantonPrivyServerWalletAdapter,
  wallet: PrivyServerWalletRecord,
  current: PrivyAuthorizationKeyRef,
  signal: AbortSignal | undefined,
): Promise<PrivyAuthorizationKeyRef> {
  return canonicalP256Spki(wallet.ownerAuthorizationPublicKeyDer) ===
    current.publicKeyDer
    ? current
    : ((await previousOwnerKey(privy, wallet, signal)) ?? current);
}

/** The listed previous key that owns the wallet, or undefined. */
async function previousOwnerKey(
  privy: CantonPrivyServerWalletAdapter,
  wallet: PrivyServerWalletRecord,
  signal: AbortSignal | undefined,
): Promise<PrivyAuthorizationKeyRef | undefined> {
  const owner = canonicalP256Spki(wallet.ownerAuthorizationPublicKeyDer);
  const read = privy.previousAuthorizationKeys;
  if (owner === null || typeof read !== "function") return undefined;
  let listed: unknown;
  try {
    listed = await raceAbortSignal(
      () => read.call(privy, signal ? { signal } : {}),
      signal,
      "authorization-key",
    );
  } catch (cause) {
    throwIfAborted(signal, "authorization-key");
    if (cause instanceof CantonPrivyError) throw cause;
    // Never quoted: the failure may name a key handle.
    listed = undefined;
  }
  if (!Array.isArray(listed)) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The app's previous authorization keys could not be read.",
    );
  }
  const previous = await Promise.all(
    (listed as PrivyAuthorizationKeyRef[]).map(validateAuthorizationKey),
  );
  return previous.find((key) => key.publicKeyDer === owner);
}

/**
 * Finds the managed wallet by its external ID, or creates it when `allowCreate` is true, and checks it exactly: key,
 * address, external ID, owner key and policy set. A single-key wallet may be owned by a previous key the app lists
 * ({@link resolveOwnerKey}), which then signs for it; a new wallet, and a key quorum's, know the current key only.
 */
export async function resolveManagedWallet(
  spec: ManagedSpec,
  options: { readonly allowCreate: boolean; readonly signal?: AbortSignal },
): Promise<{
  readonly wallet: PrivyServerWalletRecord;
  /**
   * The validated (trimmed) reference of the key that owns the wallet (for a key quorum's, the app's current key), read
   * once: the seam raw-signs under it, never re-reading the config.
   */
  readonly authorizationKeyRef: string;
  /** Whether the validated authorization key is a member of the wallet's key quorum (false without `keyQuorum`). */
  readonly appKeyIsQuorumMember: boolean;
}> {
  const { signal } = options;
  const found = await findManagedWallet(spec, signal);
  const { authorizationKey, externalId } = found;
  let { wallet } = found;

  if (!wallet) {
    if (!options.allowCreate) {
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The managed Canton party requires wallet recovery before it can sign.",
      );
    }
    const { keyQuorum } = spec;
    const createKeyQuorumWallet = spec.privy.createKeyQuorumWallet;
    if (
      keyQuorum !== undefined &&
      typeof createKeyQuorumWallet !== "function"
    ) {
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The organization wallet does not exist, and wallet.privy cannot create key-quorum wallets.",
      );
    }
    if (keyQuorum === undefined && spec.additionalSignerIds.length > 0) {
      // createWallet takes no signers, so the wallet it made would fail the check below with its external ID taken.
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The managed wallet does not exist, and createWallet cannot add wallet.additionalSignerIds: create it with its signers at Privy first.",
      );
    }
    try {
      const idempotencyKey = deriveCantonPrivyStableId("privy_wallet", [
        spec.resourceKey,
        externalId,
      ]);
      // Raced against the signal: a cancelled create may still finish at Privy, and its idempotency key and external
      // ID let the next onboarding recover that wallet.
      const created = await raceAbortSignal(
        () =>
          keyQuorum !== undefined && createKeyQuorumWallet !== undefined
            ? createKeyQuorumWallet.call(spec.privy, {
                externalId,
                displayName: spec.displayName,
                ownerKeyQuorumId: keyQuorum.keyQuorumId,
                additionalSignerIds: [...spec.additionalSignerIds],
                policyIds: spec.policyIds,
                idempotencyKey,
                ...(signal ? { signal } : {}),
              })
            : spec.privy.createWallet({
                externalId,
                displayName: spec.displayName,
                ownerAuthorizationPublicKeyDer: authorizationKey.publicKeyDer,
                policyIds: spec.policyIds,
                idempotencyKey,
                ...(signal ? { signal } : {}),
              }),
        signal,
        "wallet",
      );
      throwIfAborted(signal, "wallet");
      wallet = parseManagedWallet(created);
    } catch (cause) {
      throwIfAborted(signal, "wallet");
      // During a rotation, an instance with the other current key may have created it at the same time: Privy refuses
      // the same idempotency key with another owner.
      wallet =
        keyQuorum === undefined &&
        typeof spec.privy.previousAuthorizationKeys === "function"
          ? await recoverManagedWallet(spec, externalId, signal).catch(
              () => null,
            )
          : null;
      throwIfAborted(signal, "wallet");
      if (wallet === null) {
        throw wrapManagedError(
          cause,
          "PRIVY_UNAVAILABLE",
          "wallet",
          "The managed Privy wallet could not be created.",
          true,
        );
      }
    }
  }

  // After a create too: it can answer the wallet an instance with a listed previous key made first.
  const ownerKey =
    spec.keyQuorum === undefined
      ? await resolveOwnerKey(spec.privy, wallet, authorizationKey, signal)
      : authorizationKey;
  assertManagedWallet(wallet, {
    externalId,
    authorizationKey: ownerKey,
    policyIds: spec.policyIds,
    ...(spec.keyQuorum !== undefined ? { keyQuorum: spec.keyQuorum } : {}),
    additionalSignerIds: spec.additionalSignerIds,
  });
  return {
    wallet,
    authorizationKeyRef: ownerKey.keyRef,
    appKeyIsQuorumMember:
      spec.keyQuorum !== undefined &&
      spec.keyQuorum.authorizationPublicKeysDer.includes(
        canonicalP256Spki(authorizationKey.publicKeyDer) ?? "",
      ),
  };
}

export function wrapManagedError(
  error: unknown,
  code: CantonPrivyErrorCode,
  phase: "wallet" | "raw-sign",
  message: string,
  retryable: boolean,
): CantonPrivyError {
  if (error instanceof CantonPrivyError) return error;
  return new CantonPrivyError(code, phase, message, {
    retryable,
    cause: error,
  });
}

/**
 * Starts `start()` unless `signal` already aborted, then answers it or `aborted()` once `signal` aborts first. The
 * port's request may still finish in the background; its answer is then ignored.
 */
/**
 * `start()`, raced against `signal` (`SIGNING_ABORTED` in `phase`). Through {@link raceAbort}, so the abort listener is
 * removed once either side settles: a long-lived signal reused for many calls (polling a proposal) keeps none.
 */
export function raceAbortSignal<T>(
  start: () => T | Promise<T>,
  signal: AbortSignal | undefined,
  phase: CantonPrivyErrorPhase,
): Promise<T> {
  return raceAbort(
    () => {
      try {
        return Promise.resolve(start());
      } catch (error) {
        return Promise.reject(error);
      }
    },
    signal,
    () =>
      new CantonPrivyError(
        "SIGNING_ABORTED",
        phase,
        "Privy signing was cancelled.",
      ),
  );
}

async function raceAbort<T>(
  start: () => Promise<T>,
  signal: AbortSignal | undefined,
  aborted: () => Error,
): Promise<T> {
  if (!signal) return start();
  if (signal.aborted) throw aborted();
  // The listener is installed before `start()` runs, so an abort raised inside it (synchronously) is still seen.
  let onAbort: () => void = () => undefined;
  const abortedWait = new Promise<never>((_, reject) => {
    onAbort = () => reject(aborted());
    signal.addEventListener("abort", onAbort, { once: true });
  });
  abortedWait.catch(() => undefined);
  try {
    if (signal.aborted) throw aborted();
    const promise = start();
    promise.catch(() => undefined);
    return await Promise.race([promise, abortedWait]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}
