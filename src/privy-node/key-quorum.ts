/** A Privy key quorum of users and authorization keys, created (or resumed) and checked exactly. */

import type { KeyQuorum } from "@privy-io/node";
import { base64ToBytes, bytesToBase64 } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import { canonicalPrivyUserId } from "../core/privy-keys.js";
import type {
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumRecord,
} from "../server/managed/types.js";
import type { PrivyNodeClient } from "./client.js";
import {
  invalidQuorum,
  isRecord,
  ownerOf,
  privyFailure,
  readKeyQuorum,
} from "./records.js";

/** The longest key quorum display name Privy accepted (seen live). */
export const MAX_KEY_QUORUM_DISPLAY_NAME = 50;

/** The most members one quorum takes here (users and keys together). */
const MAX_KEY_QUORUM_MEMBERS = 64;

/** The DER prefix of a P-256 SPKI public key (`id-ecPublicKey`, `prime256v1`, an uncompressed point). */
const P256_SPKI_PREFIX = base64ToBytes("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE");

/** The options of {@link createPrivyKeyQuorum}. */
export interface CreatePrivyKeyQuorumOptions {
  /** The app's `PrivyClient` (only `keyQuorums()` is called). */
  readonly client: Pick<PrivyNodeClient, "keyQuorums">;
  /**
   * The member users' Privy user IDs, distinct, with or without `did:privy:` (one user in both forms is refused). They
   * are sent as `did:privy:<id>`, the form Privy's quorums carry. May be empty when keys are members.
   */
  readonly userIds: readonly string[];
  /** Member authorization keys: P-256 public keys, base64 DER SPKI (Privy's form), distinct. */
  readonly publicKeysDer?: readonly string[];
  /**
   * Makes the app's own authorization key a member: its public key (`privyNodeAuthorizationKey` derives it from the
   * private key). It must not also be in `publicKeysDer`.
   */
  readonly includeAppKey?: { readonly publicKeyDer: string };
  /** How many members must approve: from 1 to the number of users plus keys. */
  readonly threshold: number;
  /** The quorum's name in Privy's dashboard: 1 to 50 characters on one line. */
  readonly displayName: string;
  /**
   * A quorum created before with these members (its `safeContext.keyQuorumId` from a failed step after it): read and
   * checked exactly, never created again.
   */
  readonly keyQuorumId?: string;
}

/** {@link createPrivyKeyQuorum}'s answer: the quorum as Privy holds it, ready for a wallet's `keyQuorum`. */
export type PrivyKeyQuorum = PrivyKeyQuorumOwner;

/**
 * Creates a Privy key quorum (`keyQuorums().create({ user_ids, public_keys, authorization_threshold, display_name })`)
 * of users and authorization keys, and checks Privy's answer exactly: the same users (compared through
 * `canonicalPrivyUserId`), the same keys byte for byte (Privy returns them as sent), the threshold, the display name,
 * and no nested quorums; `WALLET_OWNERSHIP_MISMATCH` otherwise.
 *
 * Idempotent: Privy answers a create identical to an earlier one (same users, keys, threshold and display name) with
 * the earlier quorum (seen live). With `keyQuorumId`, the quorum is read and checked the same way instead of created.
 *
 * `threshold` is at most the number of users plus keys (`INVALID_SIGNING_REQUEST` otherwise). **A quorum whose keys
 * alone meet the threshold lets whoever holds those keys (the app, with `includeAppKey`) sign without any human
 * approval.** Keep the threshold above the number of keys when people must approve. A single member, or a threshold
 * every member must meet, is accepted and discouraged: losing members below the threshold loses every wallet the quorum
 * owns. The policy is the app's; the SDK enforces none.
 */
export async function createPrivyKeyQuorum(
  options: CreatePrivyKeyQuorumOptions,
): Promise<PrivyKeyQuorum> {
  const request = readKeyQuorumRequest(options);
  const { client } = options;
  let quorum: KeyQuorum;
  if (request.keyQuorumId !== undefined) {
    const { keyQuorumId } = request;
    try {
      quorum = await client.keyQuorums().get(keyQuorumId);
    } catch (error) {
      throw privyFailure(error, "wallet", "key quorum lookup", {
        keyQuorumId,
      });
    }
    return checkKeyQuorum(quorum, keyQuorumId, request);
  }
  try {
    quorum = await client.keyQuorums().create({
      // A key-only quorum omits `user_ids`: its create with `user_ids: []` answered 400 on DevNet.
      ...(request.userIds.length > 0 ? { user_ids: request.userIds } : {}),
      ...(request.publicKeysDer.length > 0
        ? { public_keys: request.publicKeysDer }
        : {}),
      authorization_threshold: request.threshold,
      display_name: request.displayName,
    });
  } catch (error) {
    throw privyFailure(error, "wallet", "key quorum creation");
  }
  const id: unknown = isRecord(quorum) ? quorum.id : undefined;
  if (typeof id !== "string" || !id) throw invalidQuorum();
  return checkKeyQuorum(quorum, id, request);
}

/** A validated {@link CreatePrivyKeyQuorumOptions}: users as `did:privy:<id>`, keys as canonical base64 DER. */
export interface KeyQuorumRequest {
  readonly userIds: string[];
  readonly publicKeysDer: string[];
  readonly threshold: number;
  readonly displayName: string;
  readonly keyQuorumId?: string;
}

/** Validates the options of {@link createPrivyKeyQuorum} before any request. */
export function readKeyQuorumRequest(
  options: CreatePrivyKeyQuorumOptions,
): KeyQuorumRequest {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.keyQuorums !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const userIds: unknown = options.userIds;
  if (
    !Array.isArray(userIds) ||
    !userIds.every(
      (id: unknown) =>
        typeof id === "string" &&
        id.trim() === id &&
        canonicalPrivyUserId(id) !== "" &&
        !/[\s,]/u.test(id),
    )
  ) {
    throw invalid("userIds must be a list of non-empty Privy user IDs.");
  }
  const canonicalUsers = (userIds as string[]).map(canonicalPrivyUserId);
  // One user with and without `did:privy:` is one user (Privy writes both forms).
  if (new Set(canonicalUsers).size !== canonicalUsers.length) {
    throw invalid("userIds must be distinct, non-empty Privy user IDs.");
  }
  const keys: unknown = options.publicKeysDer ?? [];
  if (!Array.isArray(keys)) {
    throw invalid("publicKeysDer must be a list of P-256 SPKI public keys.");
  }
  const appKey: unknown = options.includeAppKey;
  if (
    appKey !== undefined &&
    (!isRecord(appKey) || typeof appKey.publicKeyDer !== "string")
  ) {
    throw invalid("includeAppKey must be { publicKeyDer }.");
  }
  const publicKeysDer = [
    ...(keys as unknown[]),
    ...(appKey === undefined ? [] : [appKey.publicKeyDer]),
  ].map(p256PublicKeyDer);
  if (new Set(publicKeysDer).size !== publicKeysDer.length) {
    throw invalid(
      "publicKeysDer must be distinct and must not repeat the app's key.",
    );
  }
  const members = canonicalUsers.length + publicKeysDer.length;
  if (members === 0 || members > MAX_KEY_QUORUM_MEMBERS) {
    throw invalid(
      `A key quorum needs 1 to ${String(MAX_KEY_QUORUM_MEMBERS)} members (users and keys).`,
    );
  }
  const threshold: unknown = options.threshold;
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > members
  ) {
    throw invalid(
      "threshold must be an integer from 1 to the number of users plus keys.",
    );
  }
  const displayName = boundedName(
    options.displayName,
    MAX_KEY_QUORUM_DISPLAY_NAME,
    "displayName",
  );
  const keyQuorumId: unknown = options.keyQuorumId;
  if (
    keyQuorumId !== undefined &&
    (typeof keyQuorumId !== "string" || !keyQuorumId.trim())
  ) {
    throw invalid("keyQuorumId must be a Privy key quorum ID.");
  }
  return {
    userIds: canonicalUsers.map((id) => `did:privy:${id}`),
    publicKeysDer,
    threshold,
    displayName,
    ...(typeof keyQuorumId === "string"
      ? { keyQuorumId: keyQuorumId.trim() }
      : {}),
  };
}

/**
 * Privy's quorum, checked against the request exactly: users canonically, keys byte for byte, threshold, display name,
 * no nested quorums. `WALLET_OWNERSHIP_MISMATCH` (with `safeContext.keyQuorumId`) otherwise.
 */
export function checkKeyQuorum(
  quorum: unknown,
  keyQuorumId: string,
  request: KeyQuorumRequest,
): PrivyKeyQuorum {
  const found = readKeyQuorum(quorum, keyQuorumId);
  if (!sameMembers(found, request)) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The key quorum does not have exactly these users, keys and threshold, and no other members.",
      { safeContext: { keyQuorumId } },
    );
  }
  if (!isRecord(quorum) || quorum.display_name !== request.displayName) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The key quorum's display name is not the one requested.",
      { safeContext: { keyQuorumId } },
    );
  }
  return ownerOf(found);
}

function sameMembers(
  found: PrivyKeyQuorumRecord,
  request: KeyQuorumRequest,
): boolean {
  if (
    found.threshold !== request.threshold ||
    (found.nestedKeyQuorumIds ?? []).length > 0
  ) {
    return false;
  }
  const users = found.userIds.map(canonicalPrivyUserId);
  const wanted = request.userIds.map(canonicalPrivyUserId);
  if (
    new Set(users).size !== users.length ||
    users.length !== wanted.length ||
    !wanted.every((id) => users.includes(id))
  ) {
    return false;
  }
  // Byte for byte: a key Privy answers in another encoding of the same bytes is the same key; any other byte is not.
  let foundKeys: string[];
  try {
    foundKeys = found.authorizationPublicKeysDer.map((key) =>
      bytesToBase64(base64ToBytes(key)),
    );
  } catch {
    return false;
  }
  return (
    new Set(foundKeys).size === foundKeys.length &&
    foundKeys.length === request.publicKeysDer.length &&
    request.publicKeysDer.every((key) => foundKeys.includes(key))
  );
}

/** A P-256 SPKI public key as canonical base64 DER; `INVALID_SIGNING_REQUEST` otherwise (never quoting it). */
export function p256PublicKeyDer(value: unknown): string {
  const refused = () =>
    invalid("Each key must be a P-256 public key, base64 DER SPKI.");
  if (typeof value !== "string") throw refused();
  let der: Uint8Array;
  try {
    der = base64ToBytes(value);
  } catch {
    throw refused();
  }
  if (
    der.length !== 91 ||
    !P256_SPKI_PREFIX.every((byte, index) => der[index] === byte)
  ) {
    throw refused();
  }
  return bytesToBase64(der);
}

/** A name of 1 to `max` UTF-16 units on one line, trimmed. */
export function boundedName(value: unknown, max: number, name: string): string {
  const trimmed = typeof value === "string" ? value.trim() : "";
  if (!trimmed || trimmed.length > max || /[\r\n]/u.test(trimmed)) {
    throw invalid(
      `${name} must be 1 to ${String(max)} characters on one line.`,
    );
  }
  return trimmed;
}

/** `name` cut to at most `max` UTF-16 units, never inside a character, without trailing whitespace. */
export function shortenName(name: string, max: number): string {
  let head = "";
  for (const character of name) {
    if (head.length + character.length > max) break;
    head += character;
  }
  return head.trimEnd();
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
