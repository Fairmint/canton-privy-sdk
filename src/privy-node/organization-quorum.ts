/** An organization's key quorum and the policy it owns, created at Privy. */

import { CantonPrivyError } from "../core/errors.js";
import { deriveCantonPrivyStableId } from "../core/privy-keys.js";
import type { PrivyKeyQuorumOwner } from "../server/managed/types.js";
import type { PrivyNodeClient } from "./client.js";
import {
  boundedName,
  createPrivyKeyQuorum,
  MAX_KEY_QUORUM_DISPLAY_NAME,
} from "./key-quorum.js";
import {
  allowRuleName,
  createPrivyCantonPolicy,
  MAX_PRIVY_POLICY_NAME,
} from "./policy.js";
import { isRecord } from "./records.js";

/** {@link createPrivyNodeOrganizationQuorum}'s answer, ready for a `CantonPrivyOrganizationWalletSpec`. */
export interface PrivyNodeOrganizationQuorum {
  /** The wallet's `keyQuorum`. */
  readonly keyQuorum: PrivyKeyQuorumOwner;
  /** The Privy policy the quorum owns: the wallet policy's `privyPolicyIds: [policyId]`. */
  readonly policyId: string;
  /** The quorum's display name at Privy: the caller's `displayName`, shortened to fit, then the organization's suffix. */
  readonly displayName: string;
}

/** The longest `organizationId` accepted. */
const MAX_ORGANIZATION_ID = 256;

/** How many characters of the organization ID's hash the quorum's display name carries (60 bits). */
const ORGANIZATION_SUFFIX_LENGTH = 10;

/** The options of {@link createPrivyNodeOrganizationQuorum}. */
export interface PrivyNodeOrganizationQuorumOptions {
  /** The app's `PrivyClient`: `keyQuorums()` and `policies()`. */
  readonly client: Pick<PrivyNodeClient, "keyQuorums" | "policies">;
  /** The member users' Privy user IDs, distinct, with or without `did:privy:`. */
  readonly userIds: readonly string[];
  /** Member authorization keys (P-256, base64 DER SPKI), distinct. See {@link createPrivyKeyQuorum}'s warning. */
  readonly publicKeysDer?: readonly string[];
  /** Makes the app's own authorization key a member. See {@link createPrivyKeyQuorum}'s warning. */
  readonly includeAppKey?: { readonly publicKeyDer: string };
  /** From 1 to the number of users plus keys. */
  readonly threshold: number;
  /**
   * The app's own stable, unique ID for the organization (at most 256 characters, no surrounding whitespace). Its hash
   * ends the quorum's display name, so the quorum (and, by owner, its policy) is this organization's own.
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
   * The name of the policy's allow rule, at most 50 characters (Privy's limit for a rule name, lower than a policy
   * name's). Defaults to `policyName` shortened to 50 characters (never inside a character).
   */
  readonly policyRuleName?: string;
  /** A quorum this call created before for this organization, whose policy could not be created: resume with it. */
  readonly keyQuorumId?: string;
}

/**
 * Creates an organization's Privy key quorum ({@link createPrivyKeyQuorum}: users, and optionally authorization keys
 * including the app's own) and the `canton` policy that quorum owns ({@link createPrivyCantonPolicy}: allow every
 * signature, deny private key export). Privy cannot judge a canton signature, so the content check is the wallet's
 * `policy` and the backend's command policy; owning the policy means the app secret alone cannot change it. Returns the
 * `keyQuorum` and the policy ID for the organization's `CantonPrivyOrganizationWalletSpec` (`keyQuorum`,
 * `policy.privyPolicyIds: [policyId]`), whose wallet `server.organization(spec)` then creates.
 *
 * `threshold` is from 1 to the number of users plus keys. **A quorum whose keys alone meet the threshold lets the app
 * sign for the organization without a human.** One member at threshold 1 is accepted and discouraged, as is a threshold
 * every member must meet: the party's key can never be rotated, so losing signers below the threshold loses the
 * wallet, its party and everything it holds. Prefer a backup signer. The policy is the app's; the SDK enforces none.
 *
 * Privy deduplicates key quorum creates: a create identical to an earlier one (same members, threshold and display
 * name) answers the earlier quorum (observed against Privy's API). So `organizationId`, the app's own stable and unique ID for the
 * organization, is required: Privy's display name is `displayName` (shortened to fit Privy's 50 characters) then ` · `
 * and a short hash of `organizationId`, so two organizations with the same name, members and threshold get two quorums,
 * never one shared quorum, and a retry for one organization answers its own quorum. When the policy cannot be created
 * after the quorum was, the error's `safeContext.keyQuorumId` names the quorum, and passing it back as `keyQuorumId`
 * resumes with that quorum (checked exactly: users canonically, keys byte for byte, threshold, no nested quorums, and
 * the display name this call builds, so another organization's quorum is refused) instead of creating another. The
 * policy is found by name and owner before it is created, so a retry answers the same policy.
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
    boundedName(input.displayName, MAX_KEY_QUORUM_DISPLAY_NAME, "displayName"),
    organizationId,
  );
  const policyName = boundedName(
    input.policyName,
    MAX_PRIVY_POLICY_NAME,
    "policyName",
  );
  const { client } = input;
  // Validates every member, the threshold and the policy's names before any request.
  const quorumOptions = {
    client,
    userIds: input.userIds,
    ...(input.publicKeysDer !== undefined
      ? { publicKeysDer: input.publicKeysDer }
      : {}),
    ...(input.includeAppKey !== undefined
      ? { includeAppKey: input.includeAppKey }
      : {}),
    threshold: input.threshold,
    displayName,
    ...(input.keyQuorumId !== undefined
      ? { keyQuorumId: input.keyQuorumId }
      : {}),
  };
  const policyOptions = (keyQuorumId: string) => ({
    client,
    name: policyName,
    owner: { keyQuorumId },
    ...(input.policyRuleName !== undefined
      ? { ruleName: input.policyRuleName }
      : {}),
  });
  if (input.policyRuleName !== undefined) {
    allowRuleName(input.policyRuleName, "policyRuleName");
  }
  const keyQuorum = await createPrivyKeyQuorum(quorumOptions);
  const { policyId } = await createPrivyCantonPolicy(
    policyOptions(keyQuorum.keyQuorumId),
  );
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
      MAX_KEY_QUORUM_DISPLAY_NAME - suffix.length
    ) {
      break;
    }
    head += character;
  }
  return `${head.trim()}${suffix}`;
}
