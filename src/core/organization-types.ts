/**
 * The organization types `policy.organization.actor` sees besides transactions and parties: a key quorum's members,
 * a Privy policy rule, a change of the organization's wallet or policies, and whose approval an `approve` is. Types
 * only (no runtime code), shared by the server's policy and the organization facade.
 */

/**
 * The key quorum an organization wallet must be owned by (`wallet.keyQuorum`): Privy's quorum ID, its m-of-n
 * threshold, and every member, exactly. Nested quorums are not supported.
 */
export interface PrivyKeyQuorumOwner {
  /** Privy's key quorum ID (the wallet's `owner_id`). */
  readonly keyQuorumId: string;
  /** How many members must approve each signature (Privy's `authorization_threshold`). */
  readonly threshold: number;
  /** The Privy user IDs (DIDs) that are members. */
  readonly userIds: readonly string[];
  /** The P-256 authorization keys that are members, SPKI DER base64 (the app's own key, when it is one). */
  readonly authorizationPublicKeysDer: readonly string[];
}

/** A JSON value as Privy's policy conditions take it. */
export type PrivyJsonValue =
  | string
  | number
  | boolean
  | null
  | readonly PrivyJsonValue[]
  | { readonly [key: string]: PrivyJsonValue };

/**
 * One rule of a Privy policy, as Privy's API takes it (`PolicyRuleRequestBody`): its name (1 to 50 characters), the
 * wallet method it covers (`"*"`, `"exportPrivateKey"`, ...), `ALLOW` or `DENY`, and its conditions (at least one), sent
 * to Privy as given. Privy decides what a condition means; the SDK only checks it is plain JSON of bounded size.
 */
export interface PrivyPolicyRule {
  /** The rule's name at Privy. */
  readonly name: string;
  /** The Privy method it covers; `*` for all of them. */
  readonly method: string;
  /** What Privy does when the rule matches. */
  readonly action: "ALLOW" | "DENY";
  /** Privy's condition objects, unchanged. */
  readonly conditions: readonly {
    readonly [key: string]: PrivyJsonValue;
  }[];
}

/**
 * A change of an organization wallet's Privy resources, approved by its current signers (the owning key quorum, which
 * must own any policy the change acts on):
 *
 * - `owner`: the wallet's owner becomes another key quorum, `to` (declare it exactly as Privy holds it: its ID,
 *   threshold and every member; it is read from Privy and compared before the change is judged, opened or approved).
 *   The organization's current signers lose the wallet, its party and everything it holds to `to`, so
 *   `confirmOwnerChange: true` is required. Privy asks a policy's owner for every change of that policy, and an owner
 *   change moves only the wallet: every one of the wallet's policies must already be owned by `to` (move each first
 *   with `policyOwner`), or the change is refused, since the old signers would otherwise keep the policies that govern
 *   the new owner's wallet. To change the members of the same quorum, use `kind: "signers"`.
 * - `policyOwner`: one of the wallet's policies is owned by another key quorum from now on, `to` (checked against
 *   Privy as for `owner`; `confirmOwnerChange: true` required). The step before an `owner` change: once it applies,
 *   the organization's signers can no longer change that policy, `to` can.
 * - `additionalSigners`: the wallet's additional signers (key quorums that may sign without the owner) become exactly
 *   `signers` (`[]` removes them all), with no override policies. Each is declared exactly as Privy holds it (its ID,
 *   threshold and every member) and read from Privy and compared before the change is judged, opened or approved,
 *   as for `owner`: an additional signer signs for the wallet without the owner's threshold.
 * - `policy`: one of the wallet's policies gets a new `name` and/or a whole new rule set (`rules`, at least one rule).
 * - `rule.create`, `rule.update`, `rule.delete`: one rule of one of the wallet's policies.
 *
 * Policies and rules are changed through Privy intents the policy's owner approves: a change of a policy (or its rules
 * or owner) is refused unless Privy reports the policy owned by the organization's key quorum (as
 * `createPrivyNodeOrganizationQuorum` makes them), since Privy would ask someone else. Privy cannot
 * read a Canton transaction, so its policy is never the semantic check; a policy that denies every request stops the
 * organization signing until the signers approve another policy change.
 */
export type CantonPrivyOrganizationChange =
  | {
      readonly type: "owner";
      /** The key quorum that owns the wallet afterwards. */
      readonly to: PrivyKeyQuorumOwner;
      /** Must be true: once applied, `to` alone approves every signature. */
      readonly confirmOwnerChange: true;
    }
  | {
      readonly type: "policyOwner";
      /** Privy's policy ID. */
      readonly policyId: string;
      /** The key quorum that owns the policy afterwards. */
      readonly to: PrivyKeyQuorumOwner;
      /** Must be true: once applied, `to` alone approves the policy's changes. */
      readonly confirmOwnerChange: true;
    }
  | {
      readonly type: "additionalSigners";
      /** The wallet's additional signers afterwards, exactly; empty removes them all. */
      readonly signers: readonly PrivyKeyQuorumOwner[];
    }
  | {
      readonly type: "policy";
      /** Privy's policy ID. */
      readonly policyId: string;
      /** The policy's new name, when it changes. */
      readonly name?: string;
      /** The policy's whole rule set afterwards, when it changes. */
      readonly rules?: readonly PrivyPolicyRule[];
    }
  | {
      readonly type: "rule.create";
      /** Privy's policy ID. */
      readonly policyId: string;
      readonly rule: PrivyPolicyRule;
    }
  | {
      readonly type: "rule.update";
      /** Privy's policy ID. */
      readonly policyId: string;
      /** Privy's rule ID. */
      readonly ruleId: string;
      /** The rule afterwards, whole. */
      readonly rule: PrivyPolicyRule;
    }
  | {
      readonly type: "rule.delete";
      /** Privy's policy ID. */
      readonly policyId: string;
      /** Privy's rule ID. */
      readonly ruleId: string;
    };

/** Whose approval an `approve` is, as `policy.organization.actor` receives it (`approver`): never the token or signature. */
export type CantonPrivyOrganizationApprover =
  /** The app's own authorization key, a member of the quorum. */
  | { readonly kind: "authorization-key" }
  /**
   * A member, by their Privy user ID (without `did:privy:`), and how they approve:
   *
   * - `token`: their Privy access token, which the SDK verified names this member before anything is asked.
   * - `signature`: their own signature of `approvalRequest(ticket)`, made in their browser. Its key is one Privy holds
   *   for the member and never exposes, so nothing can check whose it is before Privy counts it: the SDK checks Privy's
   *   answer afterwards (exactly this member's approval must be newly counted) and otherwise refuses the proposal
   *   (`APPROVAL_ATTRIBUTION_MISMATCH`). A signers or wallet/policy change Privy applies itself once its threshold is
   *   met, so a signature that could be its final approval is refused before Privy is asked: that one is a token or
   *   the app's key.
   */
  | {
      readonly kind: "user";
      /** The member's Privy user ID, canonical (without `did:privy:`). */
      readonly userId: string;
      /** How the member approves: an access token, or a signature made in their browser. */
      readonly credential: "token" | "signature";
    };

/**
 * An organization's signers as `policy.organization.actor` sees them for a signers or change proposal: the members
 * (Privy user IDs without `did:privy:`, whichever form the app declares in `keyQuorum`, the form an approver's `userId`
 * takes too, and P-256 authorization keys, SPKI DER base64) and how many must approve. Strip `did:privy:` from a
 * `caller`'s user ID before comparing it with them.
 */
export interface CantonPrivyOrganizationSignerSet {
  /** The member users' Privy user IDs. */
  readonly userIds: readonly string[];
  /** The member authorization keys, P-256 SPKI DER base64. */
  readonly publicKeysDer: readonly string[];
  /** How many members must approve. */
  readonly threshold: number;
}
