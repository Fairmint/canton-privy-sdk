/** Reading and checking Privy's wallet and key-quorum records. */

import { base64ToBytes, bytesToBase64 } from "../../core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorCode,
  type CantonPrivyErrorPhase,
} from "../../core/errors.js";
import { isRecord } from "../../internal/cip103.js";
import { cantonPublicKeyFingerprint } from "../../internal/keys.js";
import { validateRequiredString } from "../ledger-shared.js";
import type {
  NonEmptyStrings,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumRecord,
  PrivyManagedAuthorizationKeyRef,
  PrivyManagedWalletRecord,
} from "./types.js";
import { canonicalP256Spki } from "./wallet.js";

export function assertManagedWallet(
  wallet: PrivyManagedWalletRecord,
  expected: {
    readonly externalId: string;
    readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
    readonly policyIds: NonEmptyStrings;
    readonly keyQuorum?: PrivyKeyQuorumOwner;
    readonly additionalSignerIds: readonly string[];
  },
): void {
  validateRequiredString(wallet.walletId, "wallet.walletId");
  validateRequiredString(wallet.externalId, "wallet.externalId");
  const address = validateRequiredString(wallet.address, "wallet.address");
  validateRequiredString(wallet.publicKeyBase64, "wallet.publicKeyBase64");
  // Force exact Ed25519 validation before a wallet can become reusable state.
  try {
    cantonPublicKeyFingerprint(wallet.publicKeyBase64);
  } catch (cause) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The managed Privy wallet does not expose a valid Ed25519 public key.",
      { cause },
    );
  }
  // Privy's canton address is the key's Canton fingerprint: exactly, so the wallet's key is the party's.
  if (address !== cantonPublicKeyFingerprint(wallet.publicKeyBase64)) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The managed Privy wallet address is not its Ed25519 public key's Canton fingerprint.",
    );
  }
  if (wallet.externalId !== expected.externalId) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The managed Privy wallet has an unexpected external ID.",
    );
  }
  const ownerMismatch = (message: string) =>
    new CantonPrivyError("WALLET_OWNERSHIP_MISMATCH", "wallet", message);
  if (expected.keyQuorum === undefined) {
    if (
      wallet.ownerKeyQuorum !== undefined ||
      wallet.ownerAuthorizationPublicKeyDerBase64 === undefined ||
      normalizeBase64(wallet.ownerAuthorizationPublicKeyDerBase64) !==
        normalizeBase64(expected.authorizationKey.publicKeyDerBase64)
    ) {
      throw ownerMismatch("The managed Privy wallet has an unexpected owner.");
    }
  } else {
    const owner = wallet.ownerKeyQuorum;
    const quorum = expected.keyQuorum;
    if (
      owner === undefined ||
      wallet.ownerAuthorizationPublicKeyDerBase64 !== undefined
    ) {
      throw ownerMismatch(
        "The organization wallet is not owned by the expected key quorum.",
      );
    }
    if (owner.keyQuorumId !== quorum.keyQuorumId) {
      throw ownerMismatch(
        "The organization wallet is owned by another key quorum.",
      );
    }
    if (owner.threshold !== quorum.threshold) {
      throw ownerMismatch(
        "The organization wallet's key quorum has an unexpected threshold.",
      );
    }
    if (
      !sameStrings(owner.userIds, quorum.userIds) ||
      !sameStrings(
        owner.authorizationPublicKeysDerBase64,
        quorum.authorizationPublicKeysDerBase64,
      )
    ) {
      throw ownerMismatch(
        "The organization wallet's key quorum has unexpected members.",
      );
    }
    if ((owner.nestedKeyQuorumIds ?? []).length > 0) {
      throw ownerMismatch(
        "The organization wallet's key quorum nests other quorums, which are not supported.",
      );
    }
  }
  // A signer can sign without the owner: the set must be exactly the configured one (none by default).
  if (!sameStrings(wallet.additionalSignerIds, expected.additionalSignerIds)) {
    throw ownerMismatch(
      "The managed Privy wallet has unexpected additional signers.",
    );
  }
  if (!sameStrings(wallet.policyIds, expected.policyIds)) {
    throw new CantonPrivyError(
      "WALLET_POLICY_MISMATCH",
      "wallet",
      "The managed Privy wallet has an unexpected policy set.",
    );
  }
}

export async function validateAuthorizationKey(
  value: PrivyManagedAuthorizationKeyRef,
): Promise<PrivyManagedAuthorizationKeyRef> {
  if (!isRecord(value)) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "wallet.authorizationKey is required.",
    );
  }
  // Missing or blank configuration is a missing key, not caller input; no message names the values.
  const required = (field: unknown): string => {
    const normalized = typeof field === "string" ? field.trim() : "";
    if (!normalized || normalized.length > 512 || /[\r\n]/u.test(normalized)) {
      throw new CantonPrivyError(
        "AUTHORIZATION_KEY_UNAVAILABLE",
        "authorization-key",
        "wallet.authorizationKey needs a keyRef and a P-256 publicKeyDerBase64.",
      );
    }
    return normalized;
  };
  const keyRef = required(value.keyRef);
  const publicKeyDerBase64 = required(value.publicKeyDerBase64);
  let der: Uint8Array;
  try {
    der = base64ToBytes(publicKeyDerBase64);
  } catch (cause) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a P-256 SPKI public key.",
      { cause },
    );
  }
  const p256SpkiPrefix = base64ToBytes("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE");
  if (
    der.length !== 91 ||
    !p256SpkiPrefix.every((byte, index) => der[index] === byte)
  ) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a P-256 SPKI public key.",
    );
  }
  try {
    await globalThis.crypto.subtle.importKey(
      "spki",
      Uint8Array.from(der).buffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch (cause) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a valid P-256 SPKI public key.",
      { cause },
    );
  }
  return { keyRef, publicKeyDerBase64: bytesToBase64(der) };
}

export function normalizeNonEmptyStrings(
  values: unknown,
  label: string,
  error: {
    readonly code: CantonPrivyErrorCode;
    readonly phase: CantonPrivyErrorPhase;
  },
): NonEmptyStrings {
  if (
    !Array.isArray(values) ||
    values.some((value) => typeof value !== "string")
  ) {
    throw new CantonPrivyError(
      error.code,
      error.phase,
      `${label} must contain only strings.`,
    );
  }
  const normalized = Array.from(
    new Set(values.map((value) => value.trim()).filter(Boolean)),
  );
  if (normalized.length === 0) {
    throw new CantonPrivyError(
      error.code,
      error.phase,
      `${label} must contain at least one value.`,
    );
  }
  return normalized as [string, ...string[]];
}

function normalizeBase64(value: string): string {
  return value.trim().replace(/\s/gu, "").replace(/=+$/u, "");
}

export function sameStrings(
  left: readonly string[],
  right: readonly string[],
): boolean {
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

export function parseManagedWallet(value: unknown): PrivyManagedWalletRecord {
  if (!isRecord(value)) throw invalidManagedWalletResponse();
  const walletId = readManagedWalletString(value, "walletId");
  const externalId = readManagedWalletString(value, "externalId");
  const address = readManagedWalletString(value, "address");
  const publicKeyBase64 = readManagedWalletString(value, "publicKeyBase64");
  const ownerAuthorizationPublicKeyDerBase64 =
    value.ownerAuthorizationPublicKeyDerBase64 === undefined
      ? undefined
      : readManagedWalletString(value, "ownerAuthorizationPublicKeyDerBase64");
  const ownerKeyQuorum =
    value.ownerKeyQuorum === undefined
      ? undefined
      : parseKeyQuorumRecord(value.ownerKeyQuorum);
  if (
    (ownerAuthorizationPublicKeyDerBase64 === undefined) ===
    (ownerKeyQuorum === undefined)
  ) {
    throw invalidManagedWalletResponse();
  }
  // Required for every wallet: an absent list could hide signers that sign without the owner.
  const additionalSignerIds = readIdList(value.additionalSignerIds);
  const policyIds = normalizeNonEmptyStrings(
    value.policyIds,
    "wallet.policyIds",
    { code: "PRIVY_INVALID_RESPONSE", phase: "wallet" },
  );
  return {
    walletId,
    externalId,
    address,
    publicKeyBase64,
    ...(ownerAuthorizationPublicKeyDerBase64 !== undefined
      ? { ownerAuthorizationPublicKeyDerBase64 }
      : {}),
    ...(ownerKeyQuorum !== undefined ? { ownerKeyQuorum } : {}),
    additionalSignerIds,
    policyIds,
  };
}

/** Privy's key quorum, as the adapter reports it; keys canonicalized, anything malformed refused. */
function parseKeyQuorumRecord(value: unknown): PrivyKeyQuorumRecord {
  if (!isRecord(value)) throw invalidManagedWalletResponse();
  const keyQuorumId = readManagedWalletString(value, "keyQuorumId");
  const threshold = value["threshold"];
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1
  ) {
    throw invalidManagedWalletResponse();
  }
  const keys = value["authorizationPublicKeysDerBase64"];
  if (!Array.isArray(keys)) throw invalidManagedWalletResponse();
  const authorizationPublicKeysDerBase64 = keys.map((key) => {
    const canonical = canonicalP256Spki(key);
    if (canonical === null) throw invalidManagedWalletResponse();
    return canonical;
  });
  return {
    keyQuorumId,
    threshold,
    userIds: readIdList(value["userIds"]),
    authorizationPublicKeysDerBase64,
    nestedKeyQuorumIds:
      value["nestedKeyQuorumIds"] === undefined
        ? []
        : readIdList(value["nestedKeyQuorumIds"]),
  };
}

function readIdList(value: unknown): readonly string[] {
  if (
    !Array.isArray(value) ||
    value.length > 1_000 ||
    !value.every(
      (id) =>
        typeof id === "string" &&
        id.trim().length > 0 &&
        id.length <= 512 &&
        !/[\r\n]/u.test(id),
    )
  ) {
    throw invalidManagedWalletResponse();
  }
  return (value as string[]).map((id) => id.trim());
}

function readManagedWalletString(
  wallet: Record<string, unknown>,
  key: string,
): string {
  const value = wallet[key];
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > 512 ||
    /[\r\n]/u.test(value)
  ) {
    throw invalidManagedWalletResponse();
  }
  return value.trim();
}

function invalidManagedWalletResponse(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned invalid managed-wallet metadata.",
  );
}
