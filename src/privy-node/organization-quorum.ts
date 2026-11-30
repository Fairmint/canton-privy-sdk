/** An organization's key quorum and the policy it owns, created at Privy. */

import type { KeyQuorum, Policy } from "@privy-io/node";
import { CantonPrivyError } from "../core/errors.js";
import {
  canonicalPrivyUserId,
  deriveCantonPrivyStableId,
} from "../core/privy-keys.js";
import type { PrivyKeyQuorumOwner } from "../server/managed/types.js";
import type { PrivyNodeClient } from "./client.js";
import {
  field,
  isRecord,
  ownerOf,
  privyFailure,
  readKeyQuorum,
} from "./records.js";

/** {@link createPrivyNodeOrganizationQuorum}'s answer, ready for a {@link CantonPrivyServerWalletSpec}. */
export interface PrivyNodeOrganizationQuorum {
  /** The wallet's `keyQuorum`. */
  readonly keyQuorum: PrivyKeyQuorumOwner;
  /** The Privy policy the quorum owns: the wallet policy's `privyPolicyIds: [policyId]`. */
  readonly policyId: string;
  /** The quorum's display name at Privy: the caller's `displayName`, shortened to fit, then the organization's suffix. */
  readonly displayName: string;
}

/** The longest key quorum display name Privy accepted (apiv2's organizations, DevNet). */
const MAX_QUORUM_DISPLAY_NAME = 50;

/** Privy's limit for a policy name. */
const MAX_POLICY_NAME = 100;

/** Privy's limit for a policy rule name: a 54-character rule name was refused live on DevNet (30 November 2026). */
const MAX_POLICY_RULE_NAME = 50;

/** The longest `organizationId` accepted. */
const MAX_ORGANIZATION_ID = 256;

/** How many characters of the organization ID's hash the quorum's display name carries (60 bits). */
const ORGANIZATION_SUFFIX_LENGTH = 10;

/** The options of {@link createPrivyNodeOrganizationQuorum}. */
export interface PrivyNodeOrganizationQuorumOptions {
  readonly client: Pick<PrivyNodeClient, "keyQuorums" | "policies">;
  /** The members' Privy user IDs (DIDs), distinct. */
  readonly userIds: readonly string[];
  readonly threshold: number;
  /**
   * The app's own stable, unique ID for the organization (at most 256 characters, no surrounding whitespace). Its hash
   * ends the quorum's display name, and it is part of the policy's idempotency key.
   */
  readonly organizationId: string;
  /**
   * The organization's name for Privy's dashboard, at most 50 characters; shortened so the organization's suffix fits
   * (see the result's `displayName`).
   */
  readonly displayName: string;
  /** The policy's name in Privy's dashboard, at most 100 characters. */
  readonly policyName: string;
  /**
   * The name of the policy's one rule, at most 50 characters (Privy's limit for a rule name, lower than a policy
   * name's). Defaults to `policyName` shortened to 50 characters (never inside a character).
   */
  readonly policyRuleName?: string;
  /** A quorum this call created before for this organization, whose policy could not be created: resume with it. */
  readonly keyQuorumId?: string;
}

/**
 * Creates an organization's Privy key quorum of users (`keyQuorums.create({ user_ids, authorization_threshold,
 * display_name })`) and a `canton` policy that quorum owns, which allows every signature: Privy cannot judge a canton
 * signature, so the content check is the wallet's `policy` and the backend's command policy, and owning the policy
 * means the app secret alone cannot change it. Returns the `keyQuorum` and the policy ID for the organization's
 * `CantonPrivyServerWalletSpec` (`keyQuorum`, `policy.privyPolicyIds: [policyId]`), whose wallet
 * `server.organization(spec).createWallet()` then creates.
 *
 * Users only: the app's authorization key is never a member here. `threshold` is from 1 to the number of users.
 * One user at threshold 1 is accepted and discouraged, as is a threshold every user must meet: the party's key can
 * never be rotated, so losing signers below the threshold loses the wallet, its party and everything it holds. Prefer
 * a backup signer (a threshold below the number of users). The policy is the app's; the SDK enforces none.
 *
 * Privy deduplicates key quorum creates: a create identical to an earlier one (same users, threshold and display name)
 * answers the earlier quorum (seen live by apiv2). So `organizationId`, the app's own stable and unique ID for the
 * organization, is required: Privy's display name is `displayName` (shortened to fit Privy's 50 characters) then
 * ` · ` and a short hash of `organizationId`, so two organizations with the same name, users and threshold get two
 * quorums, never one shared quorum, and a retry for one organization answers its own quorum. When the policy cannot be
 * created after the quorum was, the error's `safeContext.keyQuorumId` names the quorum, and passing it back as
 * `keyQuorumId` resumes with that quorum (checked against `userIds`, `threshold`, no keys or nested quorums, and the
 * display name this call builds, so another organization's quorum is refused) instead of creating another. The policy
 * create carries an idempotency key of the quorum, `organizationId` and `policyName`, so a retry within Privy's 24
 * hours answers the same policy.
 */
export async function createPrivyNodeOrganizationQuorum(
  input: PrivyNodeOrganizationQuorumOptions,
): Promise<PrivyNodeOrganizationQuorum> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(input) ||
    !isRecord(input.client) ||
    typeof input.client.keyQuorums !== "function" ||
    typeof input.client.policies !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const { client, threshold } = input;
  const userIds: unknown = input.userIds;
  if (
    !Array.isArray(userIds) ||
    userIds.length === 0 ||
    !userIds.every(
      (id: unknown) => typeof id === "string" && id.trim() === id && id !== "",
    ) ||
    // One user with and without `did:privy:` is one user (Privy writes both forms).
    new Set(userIds.map((id: string) => canonicalPrivyUserId(id))).size !==
      userIds.length
  ) {
    throw invalid("userIds must be distinct, non-empty Privy user IDs.");
  }
  const members = [...(userIds as string[])];
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > members.length
  ) {
    throw invalid(
      "threshold must be an integer from 1 to the number of users.",
    );
  }
  const organizationId: unknown = input.organizationId;
  if (
    typeof organizationId !== "string" ||
    !organizationId ||
    organizationId.trim() !== organizationId ||
    organizationId.length > MAX_ORGANIZATION_ID ||
    /[\r\n]/u.test(organizationId)
  ) {
    throw invalid(
      `organizationId must be the organization's own ID: 1 to ${String(MAX_ORGANIZATION_ID)} characters on one line, without surrounding whitespace.`,
    );
  }
  const displayName = organizationQuorumName(
    boundedName(input.displayName, MAX_QUORUM_DISPLAY_NAME, "displayName"),
    organizationId,
  );
  const policyName = boundedName(
    input.policyName,
    MAX_POLICY_NAME,
    "policyName",
  );
  const policyRuleName =
    input.policyRuleName === undefined
      ? shortenName(policyName, MAX_POLICY_RULE_NAME)
      : boundedName(
          input.policyRuleName,
          MAX_POLICY_RULE_NAME,
          "policyRuleName",
        );
  if (
    input.keyQuorumId !== undefined &&
    (typeof input.keyQuorumId !== "string" || !input.keyQuorumId.trim())
  ) {
    throw invalid("keyQuorumId must be a Privy key quorum ID.");
  }

  let keyQuorum: PrivyKeyQuorumOwner;
  if (input.keyQuorumId !== undefined) {
    const keyQuorumId = input.keyQuorumId.trim();
    let quorum: KeyQuorum;
    try {
      quorum = await client.keyQuorums().get(keyQuorumId);
    } catch (error) {
      throw privyFailure(error, "wallet", "key quorum lookup", {
        keyQuorumId,
      });
    }
    const found = readKeyQuorum(quorum, keyQuorumId);
    if (
      found.threshold !== threshold ||
      found.authorizationPublicKeysDer.length > 0 ||
      (found.nestedKeyQuorumIds ?? []).length > 0 ||
      found.userIds.length !== members.length ||
      !members.every((id) =>
        found.userIds.some(
          (foundId) =>
            canonicalPrivyUserId(foundId) === canonicalPrivyUserId(id),
        ),
      )
    ) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The key quorum does not have exactly these users and threshold, and no other members.",
        { safeContext: { keyQuorumId } },
      );
    }
    // Privy's display name carries the organization's suffix: a quorum built for another organization is not this one's.
    if (!isRecord(quorum) || quorum.display_name !== displayName) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The key quorum was not created for this organization.",
        { safeContext: { keyQuorumId } },
      );
    }
    keyQuorum = ownerOf(found);
  } else {
    let quorum: KeyQuorum;
    try {
      quorum = await client.keyQuorums().create({
        user_ids: members,
        authorization_threshold: threshold,
        display_name: displayName,
      });
    } catch (error) {
      throw privyFailure(error, "wallet", "key quorum creation");
    }
    const id: unknown = isRecord(quorum) ? quorum.id : undefined;
    if (typeof id !== "string" || !id) throw invalidQuorum();
    keyQuorum = ownerOf(readKeyQuorum(quorum, id));
  }

  const { keyQuorumId } = keyQuorum;
  let policy: Policy;
  try {
    policy = await client.policies().create({
      version: "1.0",
      name: policyName,
      chain_type: "canton",
      owner_id: keyQuorumId,
      rules: [
        {
          name: policyRuleName,
          method: "*",
          action: "ALLOW",
          // Privy requires a condition; this one always holds.
          conditions: [
            {
              field_source: "system",
              field: "current_unix_timestamp",
              operator: "gt",
              value: "0",
            },
          ],
        },
      ],
      idempotency_key: deriveCantonPrivyStableId("privy_org_policy", [
        keyQuorumId,
        organizationId,
        policyName,
      ]),
    });
  } catch (error) {
    throw privyFailure(error, "wallet", "policy creation", { keyQuorumId });
  }
  const policyId: unknown = isRecord(policy) ? policy.id : undefined;
  if (typeof policyId !== "string" || !policyId) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid policy.",
      { safeContext: { keyQuorumId } },
    );
  }
  return Object.freeze({ keyQuorum, policyId, displayName });
}

/**
 * The key quorum's Privy display name: `name` shortened (never inside a character) so that ` · ` and a short hash of
 * `organizationId` fit Privy's 50 characters. The hash, not the ID itself, so an ID of any shape gives a distinct suffix.
 */
function organizationQuorumName(name: string, organizationId: string): string {
  const prefix = "org_";
  const hash = deriveCantonPrivyStableId("org", [organizationId]).slice(
    prefix.length,
    prefix.length + ORGANIZATION_SUFFIX_LENGTH,
  );
  const suffix = ` · ${hash}`;
  let head = "";
  for (const character of name) {
    if (
      head.length + character.length >
      MAX_QUORUM_DISPLAY_NAME - suffix.length
    ) {
      break;
    }
    head += character;
  }
  return `${head.trim()}${suffix}`;
}

/** `name` cut to at most `max` UTF-16 units, never inside a character, without trailing whitespace. */
function shortenName(name: string, max: number): string {
  let head = "";
  for (const character of name) {
    if (head.length + character.length > max) break;
    head += character;
  }
  return head.trimEnd();
}

function boundedName(value: unknown, max: number, name: string): string {
  const trimmed = typeof value === "string" ? value.trim() : "";
  if (!trimmed || trimmed.length > max || /[\r\n]/u.test(trimmed)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${name} must be 1 to ${String(max)} characters on one line.`,
    );
  }
  return trimmed;
}

export function invalidQuorum(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned an invalid key quorum.",
  );
}
