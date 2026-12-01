/** The managed signing seam: the app's policy, then Privy's raw signing with the authorization key or a quorum. */

import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivySigningIntent } from "../../core/intent.js";
import {
  canonicalPrivyUserId,
  deriveCantonPrivyStableId,
} from "../../core/privy-keys.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import { canonicalCantonPublicKey } from "../../internal/keys.js";
import type { Cip103SigningSeam } from "../../provider/core.js";
import { bytesToHex, throwIfAborted } from "../../provider/seam.js";
import { validateRequiredString } from "../ledger-shared.js";
import type {
  CantonPrivyDelegatedWalletPolicy,
  ManagedSpec,
  PrivyKeyQuorumApprovals,
  PrivyServerWalletPolicyDecision,
  PrivyServerWalletRecord,
  QuorumApprovals,
  QuorumUserApprovals,
} from "./types.js";
import {
  MAX_QUORUM_MEMBERS,
  raceAbortSignal,
  wrapManagedError,
} from "./wallet.js";

/**
 * The quorum approvals a seam signs with, once the wallet is resolved: the members' tokens, and the app's validated
 * (trimmed) key reference when its validated key is a member. Undefined for a single-key wallet.
 */
export function withAppKeyApproval(
  approvals: QuorumUserApprovals | undefined,
  resolved: {
    readonly authorizationKeyRef: string;
    readonly appKeyIsQuorumMember: boolean;
  },
): QuorumApprovals | undefined {
  if (approvals === undefined) return undefined;
  return Object.freeze({
    ...approvals,
    authorizationKeyRefs: Object.freeze(
      resolved.appKeyIsQuorumMember ? [resolved.authorizationKeyRef] : [],
    ),
  });
}

/**
 * Checks synchronous quorum approvals against the configured quorum: each user a distinct member. Whether they meet the
 * threshold (with the app's key, when it is a member) is checked before each signature, so a provider or onboarding
 * that only reads or recovers needs none. Undefined for a single-key wallet, which takes no approvals.
 */
export function validateQuorumApprovals(
  spec: ManagedSpec,
  approvals: PrivyKeyQuorumApprovals | undefined,
): QuorumUserApprovals | undefined {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const quorum = spec.keyQuorum;
  if (quorum === undefined) {
    if (approvals !== undefined) {
      throw invalid("approvals are for a wallet with keyQuorum only.");
    }
    return undefined;
  }
  if (
    approvals !== undefined &&
    (!isRecord(approvals) || !hasOnlyKeys(approvals, ["users"]))
  ) {
    throw invalid("approvals must be { users? }.");
  }
  const { userIds, userJwts } = validateQuorumApprovalUsers(
    spec,
    approvals?.users ?? [],
  );
  return Object.freeze({
    userIds: Object.freeze(userIds),
    userJwts: Object.freeze(userJwts),
    threshold: quorum.threshold,
  });
}

/** Each user approval a distinct member of the configured quorum, with a JWT (never quoted in an error). */
export function validateQuorumApprovalUsers(
  spec: ManagedSpec,
  users: unknown,
): {
  readonly userIds: readonly string[];
  readonly userJwts: readonly string[];
} {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const quorum = spec.keyQuorum;
  if (quorum === undefined) {
    throw invalid("approvals are for a wallet with keyQuorum only.");
  }
  if (!Array.isArray(users) || users.length > MAX_QUORUM_MEMBERS) {
    throw invalid("approvals.users must be a list of members.");
  }
  const userIds: string[] = [];
  const userJwts: string[] = [];
  for (const user of users as unknown[]) {
    if (
      !isRecord(user) ||
      !hasOnlyKeys(user, ["userId", "jwt"]) ||
      typeof user["jwt"] !== "string" ||
      !/^[A-Za-z0-9_\-.=+/]{1,16384}$/u.test(user["jwt"])
    ) {
      // Never quote the value: it is an access token.
      throw invalid("approvals.users must be { userId, jwt } with a JWT.");
    }
    const userId = validateRequiredString(user["userId"], "approvals userId");
    // Compared without `did:privy:`, which Privy writes in some answers and not in others.
    const member = canonicalPrivyUserId(userId);
    if (
      !quorum.userIds.some((id) => canonicalPrivyUserId(id) === member) ||
      userIds.some((id) => canonicalPrivyUserId(id) === member)
    ) {
      throw invalid(
        "approvals.users must name distinct members of the wallet's key quorum.",
      );
    }
    userIds.push(userId);
    userJwts.push(user["jwt"]);
  }
  return { userIds, userJwts };
}

/**
 * The managed seam: the app's policy approves, Privy raw-signs with the application authorization key or, for a
 * key-quorum wallet, with the quorum approvals given.
 */
export function createManagedSeam(
  spec: SeamSpec,
  wallet: Pick<PrivyServerWalletRecord, "walletId" | "publicKeyDer">,
  /** The reference resolveManagedWallet validated (trimmed), fixed for the seam's lifetime. */
  authorizationKeyRef: string,
  now: () => number,
  quorumApprovals?: QuorumApprovals,
  /** `delegated`: a user's wallet the app's key quorum signs for (the same path, reported as its own kind). */
  kind: "server" | "delegated" = "server",
): Cip103SigningSeam<PrivyServerWalletPolicyDecision> {
  const publicKeyDer = canonicalCantonPublicKey(wallet.publicKeyDer);
  return {
    kind,
    publicKeyDer,
    providerType: "remote",
    async authorize(intent, { signal }) {
      // A signature the quorum cannot give now is refused before the policy or Privy is asked.
      if (quorumApprovals !== undefined) {
        const given =
          quorumApprovals.authorizationKeyRefs.length +
          quorumApprovals.userIds.length;
        if (given < quorumApprovals.threshold) {
          throw new CantonPrivyError(
            "QUORUM_APPROVALS_INSUFFICIENT",
            "authorization-key",
            `The wallet's key quorum needs ${String(quorumApprovals.threshold)} approvals; ${String(given)} were given. Propose the transaction for approval instead.`,
          );
        }
      }
      return authorizeManagedIntent(spec, intent, signal);
    },
    async sign({ bytes, intent, expiresAtMs, signal, recheck }) {
      throwIfAborted(signal, "raw-sign");
      if (intent.kind === "delegation" || intent.kind === "export") {
        // A grant or a key export is the user's browser action; a server seam never signs one.
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "A server wallet does not sign signer grants or key exports.",
        );
      }
      recheck();
      const payloadHex = bytesToHex(bytes);
      const requestExpiresAtMs = expiresAtMs ?? now() + MANAGED_MESSAGE_TTL_MS;
      // The idempotency key keeps the expiry's ISO form, so a retry derives the same key.
      const expiresAt = new Date(requestExpiresAtMs).toISOString();
      // Who approves is part of the request: a retry with other approvers is a new request at Privy.
      const approvers =
        quorumApprovals === undefined
          ? []
          : [
              "quorum",
              ...quorumApprovals.authorizationKeyRefs.map(() => "app-key"),
              ...[...quorumApprovals.userIds].sort(),
            ];
      const idempotencyKey =
        intent.kind === "message"
          ? deriveCantonPrivyStableId("privy_raw_sign_message", [
              wallet.walletId,
              spec.policyId,
              payloadHex,
              expiresAt,
              ...approvers,
            ])
          : deriveCantonPrivyStableId("privy_raw_sign", [
              wallet.walletId,
              intent.prepared.operationId,
              intent.prepared.purpose,
              intent.prepared.partyId,
              intent.prepared.publicKeyFingerprint,
              intent.prepared.synchronizerId,
              spec.policyId,
              payloadHex,
              expiresAt,
              ...approvers,
            ]);
      let response: { readonly signatureHex: string };
      try {
        const pending = spec.privy.rawSign({
          walletId: wallet.walletId,
          authorizationKeyRef,
          payloadHex,
          idempotencyKey,
          expiresAtMs: requestExpiresAtMs,
          signal,
          ...(quorumApprovals !== undefined
            ? {
                quorum: {
                  authorizationKeyRefs: [
                    ...quorumApprovals.authorizationKeyRefs,
                  ],
                  userJwts: [...quorumApprovals.userJwts],
                },
              }
            : {}),
        });
        // Started before the race: if the abort wins (even one raised inside rawSign), its later failure is handled.
        Promise.resolve(pending).catch(() => undefined);
        response = parseRawSignResponse(
          await raceAbortSignal(() => pending, signal, "raw-sign"),
        );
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
      return signatureHexToBytes(response.signatureHex);
    },
  };
}

/** What the managed seam signs with: the adapter, the app's policy and its ID (in every idempotency key). */
export interface SeamSpec {
  readonly privy: ManagedSpec["privy"];
  readonly policy: CantonPrivyDelegatedWalletPolicy;
  readonly policyId: string;
}

/** Asks the app's managed policy about `intent`: its decision, or the denial or failure as a `CantonPrivyError`. */
export async function authorizeManagedIntent(
  spec: Pick<SeamSpec, "policy">,
  intent: CantonPrivySigningIntent,
  givenSignal: AbortSignal | undefined,
): Promise<PrivyServerWalletPolicyDecision> {
  const signal = givenSignal ?? new AbortController().signal;
  throwIfAborted(signal, "policy");
  let decision: unknown;
  try {
    // If the abort wins the race, the policy's later failure is handled and the abort listener is removed.
    decision = await raceAbortSignal(
      () => spec.policy.authorize(intent, { signal }),
      signal,
      "policy",
    );
  } catch (cause) {
    throwIfAborted(signal, "policy");
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "The managed Privy policy could not authorize this request.",
      { cause },
    );
  }
  throwIfAborted(signal, "policy");
  if (!isPolicyDecision(decision)) {
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "The managed Privy policy returned an invalid decision.",
    );
  }
  if (!decision.allow) {
    throw new CantonPrivyError(
      "MANAGED_POLICY_DENIED",
      "policy",
      "The managed Privy policy denied this request.",
    );
  }
  if (!decision.decisionId.trim()) {
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "The managed Privy policy returned an empty decision ID.",
    );
  }
  return decision;
}

/** How long a managed message signature request stays valid at Privy. */
const MANAGED_MESSAGE_TTL_MS = 2 * 60_000;

export function signatureHexToBytes(value: string): Uint8Array {
  const normalized = value.trim().replace(/^0x/iu, "");
  if (!/^[0-9a-f]{128}$/iu.test(normalized)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "verify",
      "Privy raw signing must return a 64-byte hexadecimal signature.",
    );
  }
  return Uint8Array.from({ length: 64 }, (_, index) =>
    Number.parseInt(normalized.slice(index * 2, index * 2 + 2), 16),
  );
}

function isPolicyDecision(
  value: unknown,
): value is PrivyServerWalletPolicyDecision {
  if (!isRecord(value) || typeof value.allow !== "boolean") return false;
  if (value.allow) return typeof value.decisionId === "string";
  return typeof value.reason === "string";
}

function parseRawSignResponse(value: unknown): {
  readonly signatureHex: string;
} {
  if (!isRecord(value) || typeof value.signatureHex !== "string") {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "verify",
      "Privy raw signing returned an invalid response.",
    );
  }
  return { signatureHex: value.signatureHex };
}
