/**
 * Standalone signers over a Privy `canton` wallet the server's adapter reaches: a single-key wallet (owned by the app's
 * authorization key, or a user's wallet the app's key quorum signs for) signs at once through Privy's raw signing; a
 * key-quorum wallet opens Privy intents its members approve. Both run every check of the external signer rule and ask
 * the app's policy first (`src/internal/external-signer.ts`). Used by `createPrivyCantonSigner`, the Wallet Gateway
 * driver (`/privy-node`) and `server.serverWallet(spec).signer()`.
 */

import { CantonPrivyError } from "../../core/errors.js";
import type {
  CantonKnownContracts,
  CantonPrivySigningIntent,
} from "../../core/intent.js";
import { deriveCantonPrivyStableId } from "../../core/privy-keys.js";
import {
  PRIVY_INTENT_EXPIRY_SKEW_MS,
  PRIVY_INTENT_MAX_TTL_MS,
} from "../../core/privy-limits.js";
import { isRecord } from "../../internal/cip103.js";
import {
  cantonPublicKeyOf,
  createExternalQuorumSigner,
  MIN_INTENT_TTL_MS,
  createExternalSigner,
  type CantonPrivyQuorumSigner,
  type CantonPrivySigner,
  type CantonPublicKey,
  type ExternalSigningRequest,
} from "../../internal/external-signer.js";
import { throwIfAborted } from "../../provider/seam.js";
import { findReusableRawSignIntent } from "../organization/intent.js";
import { signedMembers } from "../organization/status.js";
import { authorizeManagedIntent, signatureHexToBytes } from "./seam.js";
import type {
  CantonPrivyServerWalletAdapter,
  PrivyPolicyIds,
  PrivyIntentRecord,
  PrivyRawSignIntentRecord,
  PrivyServerWalletPolicyDecision,
  PrivyServerWalletRecord,
} from "./types.js";
import {
  canonicalP256Spki,
  raceAbortSignal,
  wrapManagedError,
} from "./wallet.js";

/** What a standalone signer's policy is asked with, besides the intent. */
export interface CantonPrivySignerPolicyOptions {
  /** The call's own signal: once it aborts, the decision is no longer used. */
  readonly signal?: AbortSignal;
  /** The registry contracts the transaction consumes, read from its bytes: for `describeCantonPrivySigningIntent`. */
  readonly knownContracts?: CantonKnownContracts;
}

/**
 * The app's policy for a standalone signer: asked with the `CantonPrivySigningIntent` the signer read from the bytes
 * before every signature (or every intent of a key quorum), with no user in the loop. Deny anything you do not
 * recognize. A server wallet's `PrivyServerWalletPolicy` is one.
 */
export interface CantonPrivySignerPolicy {
  /** The policy's stable ID, in every signature's idempotency key. */
  readonly id: string;
  /** Allows or denies one signature. A throw refuses it (`MANAGED_POLICY_INVALID`). */
  readonly authorize: (
    intent: CantonPrivySigningIntent,
    options: CantonPrivySignerPolicyOptions,
  ) => Promise<PrivyServerWalletPolicyDecision>;
  /**
   * The Privy policy IDs a wallet must carry, exactly, and a wallet the signer creates gets. When absent, the wallet's
   * Privy policies are not checked and the signer creates no wallet.
   */
  readonly privyPolicyIds?: PrivyPolicyIds;
  /** Required to sign any message: true for the messages it allows. Absent, the signer signs none. */
  readonly allowMessage?: (message: string) => boolean;
}

/** How long a synchronous raw signature request stays valid at Privy. */
const SIGNER_REQUEST_TTL_MS = 2 * 60_000;

/** A quorum intent's default lifetime, for a transaction without a max record time or a topology. */
const DEFAULT_QUORUM_INTENT_TTL_MS = 24 * 60 * 60_000;

/** Whether `policy` is a {@link CantonPrivySignerPolicy}; `INVALID_SIGNING_REQUEST` otherwise. */
export function readSignerPolicy(policy: unknown): CantonPrivySignerPolicy {
  if (
    !isRecord(policy) ||
    typeof policy["id"] !== "string" ||
    !policy["id"].trim() ||
    typeof policy["authorize"] !== "function" ||
    (policy["allowMessage"] !== undefined &&
      typeof policy["allowMessage"] !== "function") ||
    (policy["privyPolicyIds"] !== undefined &&
      (!Array.isArray(policy["privyPolicyIds"]) ||
        policy["privyPolicyIds"].length === 0 ||
        !policy["privyPolicyIds"].every(
          (id: unknown) => typeof id === "string" && id.length > 0,
        )))
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "policy must be { id, authorize, privyPolicyIds?, allowMessage? }.",
    );
  }
  return policy as unknown as CantonPrivySignerPolicy;
}

/** The policy's decision on a checked request, or its denial as `MANAGED_POLICY_DENIED`. */
async function askPolicy(
  policy: CantonPrivySignerPolicy,
  request: ExternalSigningRequest,
  signal: AbortSignal | undefined,
): Promise<void> {
  await authorizeManagedIntent(
    {
      policy: {
        id: policy.id,
        authorize: (intent, options) =>
          policy.authorize(intent, {
            ...options,
            ...(request.knownContracts !== undefined
              ? { knownContracts: request.knownContracts }
              : {}),
          }),
      },
    },
    request.intent,
    signal,
  );
}

/**
 * How the wallet may be signed with: `key` when its owner is exactly the app's authorization key, `quorum` when a key
 * quorum (without nested quorums) owns it. Refused: a key that is not the address's (`WALLET_PUBLIC_KEY_MISMATCH`),
 * another owner key, or additional signers, which could sign outside this signer's policy
 * (`WALLET_OWNERSHIP_MISMATCH`); and, when the policy names Privy policies, another policy set
 * (`WALLET_POLICY_MISMATCH`).
 */
export function signerWalletKind(
  wallet: PrivyServerWalletRecord,
  appKeyDer: string,
  privyPolicyIds: PrivyPolicyIds | undefined,
): { readonly kind: "key" | "quorum"; readonly publicKey: CantonPublicKey } {
  let publicKey: CantonPublicKey;
  try {
    publicKey = cantonPublicKeyOf(wallet.publicKeyDer);
  } catch {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "The Privy wallet's public key is not an Ed25519 key.",
    );
  }
  if (publicKey.fingerprint !== wallet.address) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The Privy wallet's key is not its address's.",
    );
  }
  if (wallet.additionalSignerIds.length > 0) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The Privy wallet has additional signers, which could sign outside this signer's policy.",
    );
  }
  if (
    privyPolicyIds !== undefined &&
    [...wallet.policyIds].sort().join("\n") !==
      [...privyPolicyIds].sort().join("\n")
  ) {
    throw new CantonPrivyError(
      "WALLET_POLICY_MISMATCH",
      "wallet",
      "The Privy wallet's policies are not the signer policy's privyPolicyIds.",
    );
  }
  if (wallet.ownerAuthorizationPublicKeyDer !== undefined) {
    const owner = canonicalP256Spki(wallet.ownerAuthorizationPublicKeyDer);
    if (owner === null || owner !== canonicalP256Spki(appKeyDer)) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The Privy wallet is owned by another authorization key than the app's.",
      );
    }
    return { kind: "key", publicKey };
  }
  const quorum = wallet.ownerKeyQuorum;
  if (quorum === undefined || (quorum.nestedKeyQuorumIds ?? []).length > 0) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The Privy wallet's owner is neither the app's key nor a key quorum without nested quorums.",
    );
  }
  return { kind: "quorum", publicKey };
}

/** What both signers take. */
interface PrivySignerInput {
  readonly privy: CantonPrivyServerWalletAdapter;
  readonly walletId: string;
  readonly publicKey: CantonPublicKey;
  readonly policy: CantonPrivySignerPolicy;
  readonly participantId: () => Promise<string | undefined>;
  readonly now: () => number;
}

/** A single-key wallet's signer: the policy, then Privy's raw signing with the app's key, verified. */
export function createPrivyWalletSigner(
  input: PrivySignerInput & { readonly authorizationKeyRef: string },
): CantonPrivySigner {
  const { privy, walletId, policy, now } = input;
  return createExternalSigner({
    publicKey: input.publicKey,
    phase: "raw-sign",
    participantId: input.participantId,
    allowMessage: (message) => policy.allowMessage?.(message) === true,
    approve: (request, signal) => askPolicy(policy, request, signal),
    now,
    async sign(request, signal) {
      throwIfAborted(signal, "raw-sign");
      const expiresAtMs = Math.min(
        request.expiresAtMs ?? Number.POSITIVE_INFINITY,
        now() + SIGNER_REQUEST_TTL_MS,
      );
      const expiresAt = new Date(expiresAtMs).toISOString();
      try {
        const response = await raceAbortSignal(
          () =>
            privy.rawSign({
              walletId,
              authorizationKeyRef: input.authorizationKeyRef,
              payloadHex: request.payloadHex,
              idempotencyKey: deriveCantonPrivyStableId("privy_signer", [
                walletId,
                policy.id,
                request.intent.kind,
                request.payloadHex,
                expiresAt,
              ]),
              expiresAtMs,
              ...(signal ? { signal } : {}),
            }),
          signal,
          "raw-sign",
        );
        if (!isRecord(response) || typeof response.signatureHex !== "string") {
          throw new CantonPrivyError(
            "PRIVY_INVALID_RESPONSE",
            "raw-sign",
            "Privy raw signing returned an invalid response.",
          );
        }
        return signatureHexToBytes(response.signatureHex);
      } catch (cause) {
        throwIfAborted(signal, "raw-sign");
        throw wrapManagedError(
          cause,
          "PRIVY_UNAVAILABLE",
          "raw-sign",
          "Privy raw signing failed.",
          true,
        );
      }
    },
  });
}

/** A key-quorum wallet's signer: the policy, then a Privy raw-sign intent its members approve. */
export function createPrivyQuorumWalletSigner(
  input: PrivySignerInput,
): CantonPrivyQuorumSigner {
  const { privy, walletId, policy } = input;
  const create = privy.createRawSignIntent;
  const get = privy.getIntent;
  const getWallet = privy.getWallet;
  if (
    typeof create !== "function" ||
    typeof get !== "function" ||
    typeof getWallet !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A key-quorum wallet's signer needs the adapter's intents and wallet read (createRawSignIntent, getIntent, getWallet).",
    );
  }
  return createExternalQuorumSigner({
    publicKey: input.publicKey,
    participantId: input.participantId,
    approve: (request, signal) => askPolicy(policy, request, signal),
    now: input.now,
    maxIntentTtlMs: PRIVY_INTENT_MAX_TTL_MS,
    defaultIntentTtlMs: DEFAULT_QUORUM_INTENT_TTL_MS,
    async open(request, expiresAtMs, signal) {
      const reused = await reusableIntent(
        privy,
        walletId,
        request.payloadHex,
        expiresAtMs,
        // Only an intent that still leaves the quorum its minimum time to approve.
        input.now() + MIN_INTENT_TTL_MS,
        signal,
      );
      if (reused !== undefined) {
        return { intentId: reused.intentId, expiresAtMs: reused.expiresAtMs };
      }
      let intent: PrivyIntentRecord;
      try {
        intent = await raceAbortSignal(
          () =>
            create.call(privy, {
              walletId,
              payloadHex: request.payloadHex,
              expiresAtMs,
              idempotencyKey: deriveCantonPrivyStableId("privy_signer_intent", [
                walletId,
                policy.id,
                request.payloadHex,
                new Date(expiresAtMs).toISOString(),
              ]),
              ...(signal ? { signal } : {}),
            }),
          signal,
          "raw-sign",
        );
      } catch (cause) {
        throwIfAborted(signal, "raw-sign");
        throw wrapManagedError(
          cause,
          "PRIVY_UNAVAILABLE",
          "raw-sign",
          "Privy could not open the signing intent.",
          true,
        );
      }
      const opened = rawSignIntentOf(intent, walletId);
      if (stripHex(opened.hashHex) !== request.payloadHex) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "raw-sign",
          "Privy's intent does not sign the requested hash.",
        );
      }
      // The expiry is Privy's record, which must be the one asked for (within clock skew).
      if (
        Math.abs(opened.expiresAtMs - expiresAtMs) > PRIVY_INTENT_EXPIRY_SKEW_MS
      ) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "raw-sign",
          "Privy's intent does not expire when it was asked to.",
        );
      }
      return { intentId: opened.intentId, expiresAtMs: opened.expiresAtMs };
    },
    async read(intentId, signal) {
      let intent: PrivyIntentRecord;
      try {
        intent = await raceAbortSignal(
          () => get.call(privy, { intentId, ...(signal ? { signal } : {}) }),
          signal,
          "raw-sign",
        );
      } catch (cause) {
        throwIfAborted(signal, "raw-sign");
        throw wrapManagedError(
          cause,
          "PRIVY_UNAVAILABLE",
          "raw-sign",
          "Privy could not read the signing intent.",
          true,
        );
      }
      const record = rawSignIntentOf(intent, walletId);
      const hashHex = stripHex(record.hashHex);
      switch (record.status) {
        case "pending":
        case "processing":
          return { status: "pending", hashHex };
        case "executed":
          // Privy keeps an intent's members as they were when it was opened and does not close it when the quorum
          // changes: an intent opened under old signers may execute under them. Count it against the current quorum.
          await assertCurrentQuorumSigned(
            () =>
              getWallet.call(privy, {
                walletId,
                ...(signal ? { signal } : {}),
              }),
            record,
            signal,
          );
          return {
            status: "signed",
            hashHex,
            ...(record.signatureHex !== undefined
              ? { signatureHex: record.signatureHex }
              : {}),
          };
        case "expired":
          return {
            status: "expired",
            hashHex,
            code: "SIGNING_REQUEST_EXPIRED",
          };
        case "failed":
          return {
            status: "failed",
            hashHex,
            code:
              record.actionStatusCode === 400
                ? "PRIVY_POLICY_DENIED"
                : "PRIVY_SIGNING_FAILED",
          };
        default:
          // rejected or dismissed: a member (or the app) refused it.
          return { status: "rejected", hashHex, code: "USER_REJECTED" };
      }
    },
  });
}

/**
 * A pending intent already open for this exact signature (`findReusableRawSignIntent`): same wallet, hash and expiry
 * (within the skew) and closing after `expiresAfterMs`, opened under the wallet's owner quorum as Privy reports it now. Only when the adapter lists
 * intents; a failed wallet read or listing finds none, so the signer opens a new intent as before (a possible duplicate
 * signs the same bytes). Only a cancellation throws.
 */
async function reusableIntent(
  privy: CantonPrivyServerWalletAdapter,
  walletId: string,
  payloadHex: string,
  expiresAtMs: number,
  expiresAfterMs: number,
  signal: AbortSignal | undefined,
): Promise<PrivyRawSignIntentRecord | undefined> {
  const getWallet = privy.getWallet;
  if (
    typeof privy.listIntentPage !== "function" ||
    typeof getWallet !== "function"
  ) {
    return undefined;
  }
  let wallet: PrivyServerWalletRecord | null;
  try {
    wallet = await raceAbortSignal(
      () => getWallet.call(privy, { walletId, ...(signal ? { signal } : {}) }),
      signal,
      "raw-sign",
    );
  } catch {
    throwIfAborted(signal, "raw-sign");
    return undefined;
  }
  const quorum = wallet?.ownerKeyQuorum;
  if (
    wallet?.walletId !== walletId ||
    quorum === undefined ||
    (quorum.nestedKeyQuorumIds ?? []).length > 0
  ) {
    return undefined;
  }
  return findReusableRawSignIntent(
    { privy },
    { walletId, payloadHex, expiresAtMs, quorum, expiresAfterMs },
    signal,
  );
}

/**
 * An executed intent's approvals must meet the wallet's current owner quorum (read now, not when the signer was made):
 * `STATE_CONFLICT` otherwise, and the signature is never returned.
 */
async function assertCurrentQuorumSigned(
  readWallet: () => Promise<PrivyServerWalletRecord | null>,
  record: PrivyIntentRecord & { readonly intentId: string },
  signal: AbortSignal | undefined,
): Promise<void> {
  let wallet: PrivyServerWalletRecord | null;
  try {
    wallet = await raceAbortSignal(readWallet, signal, "raw-sign");
  } catch (cause) {
    throwIfAborted(signal, "raw-sign");
    throw wrapManagedError(
      cause,
      "PRIVY_UNAVAILABLE",
      "raw-sign",
      "Privy could not read the wallet's signers.",
      true,
    );
  }
  const quorum = wallet?.ownerKeyQuorum;
  const approvals = "approvals" in record ? record.approvals : [];
  if (
    quorum === undefined ||
    (quorum.nestedKeyQuorumIds ?? []).length > 0 ||
    signedMembers(quorum, approvals) < quorum.threshold
  ) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "Privy executed the intent without the approvals of the wallet's current signers.",
      { safeContext: { intentId: record.intentId } },
    );
  }
}

function stripHex(value: string): string {
  return value.trim().replace(/^0x/iu, "").toLowerCase();
}

/** The intent as a raw-sign intent of this wallet; anything else is not this signer's. */
function rawSignIntentOf(
  intent: PrivyIntentRecord,
  walletId: string,
): Extract<PrivyIntentRecord, { readonly intentType: "RAW_SIGN" }> {
  if (intent.intentType !== "RAW_SIGN" || intent.walletId !== walletId) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The intent is not a raw-sign intent of this signer's wallet.",
    );
  }
  return intent;
}
