/** The managed signing seam: the app's policy, then Privy's raw signing with the authorization key. */

import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivySigningIntent } from "../../core/intent.js";
import { deriveCantonPrivyStableId } from "../../core/privy-keys.js";
import { isRecord } from "../../internal/cip103.js";
import { canonicalCantonPublicKey } from "../../internal/keys.js";
import type { Cip103SigningSeam } from "../../provider/core.js";
import { bytesToHex, throwIfAborted } from "../../provider/seam.js";
import type {
  CantonPrivyDelegatedWalletPolicy,
  ManagedSpec,
  PrivyServerWalletPolicyDecision,
  PrivyServerWalletRecord,
} from "./types.js";
import { raceAbortSignal, wrapManagedError } from "./wallet.js";

/**
 * The managed seam: the app's policy approves, then Privy raw-signs with the application authorization key (a server
 * wallet's owner, or the key quorum a user added as a delegated wallet's signer).
 */
export function createManagedSeam(
  spec: SeamSpec,
  wallet: Pick<PrivyServerWalletRecord, "walletId" | "publicKeyDer">,
  /** The reference resolveManagedWallet validated (trimmed), fixed for the seam's lifetime. */
  authorizationKeyRef: string,
  now: () => number,
  /** `delegated`: a user's wallet the app's key quorum signs for (the same path, reported as its own kind). */
  kind: "server" | "delegated" = "server",
): Cip103SigningSeam<PrivyServerWalletPolicyDecision> {
  const publicKeyDer = canonicalCantonPublicKey(wallet.publicKeyDer);
  return {
    kind,
    publicKeyDer,
    providerType: "remote",
    async authorize(intent, { signal }) {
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
      const idempotencyKey =
        intent.kind === "message"
          ? deriveCantonPrivyStableId("privy_raw_sign_message", [
              wallet.walletId,
              spec.policyId,
              payloadHex,
              expiresAt,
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
