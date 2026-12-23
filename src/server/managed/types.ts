/**
 * The `server` wallet kind's types: a wallet Privy holds and signs with for the server, the Privy adapter the
 * app passes in, and its records (wallets, key quorums, intents).
 */

import type { Cip103Account } from "../../core/cip103-types.js";
import type { CantonPrivySigningIntent } from "../../core/intent.js";
import type { PrivyAuthorizationRequest } from "../../core/wire-organization.js";
import type {
  PrivyJsonValue,
  PrivyKeyQuorumOwner,
  PrivyPolicyRule,
} from "../../core/organization-types.js";

export type {
  PrivyJsonValue,
  PrivyKeyQuorumOwner,
  PrivyPolicyRule,
} from "../../core/organization-types.js";

/** The IDs of a wallet's Privy policies: at least one. */
export type PrivyPolicyIds = readonly [string, ...string[]];

/** An authorization key an adapter signs with, by name. */
export interface PrivyAuthorizationKeyRef {
  /** The name the adapter knows the key by. */
  readonly keyRef: string;
  /** The key's P-256 public half, SPKI DER base64. */
  readonly publicKeyDer: string;
}

/**
 * The wallet record a {@link CantonPrivyServerWalletAdapter} returns from Privy: a Privy `canton` wallet (the adapter refuses
 * any other chain). Not the provider's wallet config, which is {@link CantonPrivyServerWalletSpec}.
 */
export interface PrivyServerWalletRecord {
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Privy's `external_id`, which the SDK derives. */
  readonly externalId: string;
  /** Privy's `address`: the key's Canton fingerprint (checked exactly). */
  readonly address: string;
  /**
   * The wallet's Ed25519 key, raw or DER base64. Privy's `public_key` is hex (`00` and the 32-byte key):
   * `privyCantonPublicKeyToDer(wallet.public_key)` (root entry) converts it.
   */
  readonly publicKeyDer: string;
  /**
   * The owner when it is one P-256 authorization key (the app's): its SPKI DER, base64. Absent for a wallet owned by a
   * key quorum ({@link ownerKeyQuorum}). Exactly one of the two.
   */
  readonly ownerAuthorizationPublicKeyDer?: string;
  /** The owner when it is a Privy key quorum (an organization wallet): Privy's `owner_id` quorum, read with its members. */
  readonly ownerKeyQuorum?: PrivyKeyQuorumRecord;
  /**
   * Privy's `additional_signers` (their `signer_id`s), `[]` when there are none. Required for every wallet: a signer can
   * sign without the owner, so the set must be exactly the configured one.
   */
  readonly additionalSignerIds: readonly string[];
  /** Privy's `policy_ids`: at least one. */
  readonly policyIds: PrivyPolicyIds;
  /** Privy's `display_name`, when the wallet has one. */
  readonly displayName?: string;
}

/** A key quorum as Privy reports it (`key-quorums.get`): {@link PrivyKeyQuorumOwner} plus any nested quorums. */
export interface PrivyKeyQuorumRecord extends PrivyKeyQuorumOwner {
  /** Privy's `key_quorum_ids`. Must be empty: a nested quorum's members cannot be checked here. */
  readonly nestedKeyQuorumIds?: readonly string[];
}

/** The Privy intent types the core lists: raw signs, key quorum updates, and wallet, policy and rule changes. */
export type PrivyListedIntentType =
  "RAW_SIGN" | "KEY_QUORUM" | "WALLET" | "POLICY" | "RULE";

/** A Privy policy as `policies.get` reports it, for who approves its changes. */
export interface PrivyPolicyRecord {
  /** Privy's policy ID. */
  readonly policyId: string;
  /** The key quorum that owns it (Privy's `owner_id`; a key owner is a quorum of that key), absent when none. */
  readonly ownerId?: string;
}

/** The status of a Privy intent (`intents.get`). */
export type PrivyIntentStatus =
  | "pending"
  | "processing"
  | "executed"
  | "failed"
  | "expired"
  | "rejected"
  | "dismissed";

/**
 * One quorum Privy asks to approve an intent (`authorization_details`): its threshold, how many of its members approved
 * so far, and which. The core counts `signedUserIds` and `signedAuthorizationPublicKeysDer` against the wallet's
 * current key quorum before it executes a signed intent, so an adapter must report them (empty when nobody signed).
 */
export interface PrivyIntentApproval {
  /** How many members must approve. */
  readonly threshold: number;
  /** How many members approved so far. */
  readonly approved: number;
  /** The key quorum this entry is, when Privy names it (the wallet's owner quorum or one of its additional signers). */
  readonly keyQuorumId?: string;
  /**
   * The user members that approved (a numeric `signed_at`), as Privy names them: an intent's `authorization_details`
   * names a user without `did:privy:` (seen live on DevNet), the quorum with it. The core compares both forms as one.
   */
  readonly signedUserIds: readonly string[];
  /** The key members that approved (a `signed_at`), P-256 SPKI DER base64. */
  readonly signedAuthorizationPublicKeysDer: readonly string[];
  /**
   * Every user member Privy lists for this entry, signed or not (as Privy names them). Privy keeps an intent's members
   * as they were when it was opened (a member removed since is still listed), so these and
   * {@link memberAuthorizationPublicKeysDer} tell an intent opened under an organization's old signers apart. Absent
   * when the adapter cannot tell (a nested quorum, an adapter that does not report them): such an intent is treated
   * as opened under other signers.
   */
  readonly memberUserIds?: readonly string[];
  /** Every key member Privy lists for this entry, signed or not, P-256 SPKI DER base64. */
  readonly memberAuthorizationPublicKeysDer?: readonly string[];
}

/** A Privy raw-sign intent, as a {@link CantonPrivyServerWalletAdapter} maps Privy's `RawSignIntentResponse`. */
export interface PrivyRawSignIntentRecord {
  /** `intent_id`. */
  readonly intentId: string;
  readonly intentType: "RAW_SIGN";
  /** `resource_id`: the wallet the intent signs with. */
  readonly walletId: string;
  /** `request_details.body.params.hash`, hex (with or without `0x`): the exact bytes the wallet signs. */
  readonly hashHex: string;
  readonly status: PrivyIntentStatus;
  /** `expires_at`, milliseconds since the epoch. */
  readonly expiresAtMs: number;
  /** `created_at`, milliseconds since the epoch. */
  readonly createdAtMs: number;
  /** `action_result.response_body.data.signature` once `executed`. */
  readonly signatureHex?: string;
  /**
   * `action_result.status_code` once Privy ran the request (`executed` or `failed`). A `failed` intent with a 400 is
   * Privy's policy for the wallet refusing the signature (seen live on DevNet): `PRIVY_POLICY_DENIED`, never transient.
   */
  readonly actionStatusCode?: number;
  /**
   * `authorization_details`, per quorum, with who signed. Required: a signed intent executes only once the core counted
   * these against the wallet's current signers, and an answer without them is `PRIVY_INVALID_RESPONSE`.
   */
  readonly approvals: readonly PrivyIntentApproval[];
}

/**
 * A Privy key-quorum update intent (`intent_type: "KEY_QUORUM"`, a `PATCH` of the quorum), as a
 * {@link CantonPrivyServerWalletAdapter} maps Privy's `KeyQuorumUpdateIntentResponse`. A key-quorum delete intent is a
 * {@link PrivyOtherIntentRecord}.
 */
export interface PrivyKeyQuorumUpdateIntentRecord {
  readonly intentId: string;
  readonly intentType: "KEY_QUORUM";
  /** `resource_id`: the key quorum the intent updates. */
  readonly keyQuorumId: string;
  /**
   * `request_details.body`: the fields the update sets (`authorization_threshold`, `user_ids`, `public_keys`,
   * `key_quorum_ids`, `display_name`). A field the body does not carry is absent here.
   */
  readonly update: {
    readonly threshold?: number;
    readonly userIds?: readonly string[];
    /** P-256 SPKI DER base64. */
    readonly authorizationPublicKeysDer?: readonly string[];
    readonly nestedKeyQuorumIds?: readonly string[];
    readonly displayName?: string;
  };
  readonly status: PrivyIntentStatus;
  /** `expires_at`, milliseconds since the epoch. */
  readonly expiresAtMs: number;
  /** `created_at`, milliseconds since the epoch. */
  readonly createdAtMs: number;
  /** `action_result.status_code` once Privy ran the update (`executed` or `failed`). */
  readonly actionStatusCode?: number;
  /**
   * `action_result.executed_at` once Privy ran the update, milliseconds since the epoch. Adopting the change supersedes
   * only the intents created before it (an intent created later was opened under the new signers); without it, every
   * pending intent is superseded.
   */
  readonly executedAtMs?: number;
  /** `authorization_details`, per quorum, with who signed. Required, as for a raw-sign intent. */
  readonly approvals: readonly PrivyIntentApproval[];
}

/**
 * Any other Privy intent (a raw sign of `bytes`, a key-quorum delete, a wallet or policy request this SDK does not read,
 * another type): only what superseding it needs. It never matches a ticket.
 */
export interface PrivyOtherIntentRecord {
  readonly intentId: string;
  readonly intentType: "OTHER";
  /** Privy's own `intent_type`. */
  readonly privyIntentType: string;
  /** `resource_id`; for a `RULE` intent, its policy (Privy lists it among the policy's intents). */
  readonly resourceId: string;
  readonly status: PrivyIntentStatus;
  readonly expiresAtMs: number;
  /** `created_at`, milliseconds since the epoch. */
  readonly createdAtMs: number;
}

/**
 * A change of an organization wallet's Privy resources other than its signers, as one Privy intent requests it:
 *
 * - `wallet.owner`: the wallet's owner becomes another key quorum (`intents.updateWallet(walletId, { owner_id })`).
 * - `wallet.additionalSigners`: the wallet's additional signers become exactly `signerIds`, with no override policies
 *   (`intents.updateWallet(walletId, { additional_signers })`).
 * - `policy.update`: a policy's name and/or its whole rule set (`intents.updatePolicy(policyId, { name?, rules? })`).
 * - `policy.owner`: a policy's owner becomes another key quorum (`intents.updatePolicy(policyId, { owner_id })`).
 * - `rule.create`, `rule.update`, `rule.delete`: one rule of a policy (`intents.createPolicyRule`,
 *   `intents.updatePolicyRule`, `intents.deletePolicyRule`).
 */
export type PrivyResourceChange =
  | {
      readonly type: "wallet.owner";
      readonly walletId: string;
      readonly keyQuorumId: string;
    }
  | {
      readonly type: "wallet.additionalSigners";
      readonly walletId: string;
      readonly signerIds: readonly string[];
    }
  | {
      readonly type: "policy.update";
      readonly policyId: string;
      readonly name?: string;
      readonly rules?: readonly PrivyPolicyRule[];
    }
  | {
      readonly type: "policy.owner";
      readonly policyId: string;
      readonly keyQuorumId: string;
    }
  | {
      readonly type: "rule.create";
      readonly policyId: string;
      readonly rule: PrivyPolicyRule;
    }
  | {
      readonly type: "rule.update";
      readonly policyId: string;
      readonly ruleId: string;
      readonly rule: PrivyPolicyRule;
    }
  | {
      readonly type: "rule.delete";
      readonly policyId: string;
      readonly ruleId: string;
    };

/**
 * A Privy wallet, policy or rule intent (`intent_type` `WALLET`, `POLICY` or `RULE`) whose request reads as exactly one
 * {@link PrivyResourceChange}, as a {@link CantonPrivyServerWalletAdapter} maps it. Any other such intent (another field,
 * another method) is a {@link PrivyOtherIntentRecord}, which never matches a ticket.
 */
export interface PrivyChangeIntentRecord {
  readonly intentId: string;
  readonly intentType: "CHANGE";
  /** Privy's `intent_type`. */
  readonly privyIntentType: "WALLET" | "POLICY" | "RULE";
  /**
   * The resource whose intents list this one: `resource_id` for a wallet or policy change; for a `RULE` intent its
   * policy, which Privy names in the intent's `policy` object and URL (its `resource_id` is the rule, or empty for a
   * create). The core also accepts the rule of a rule update or delete here.
   */
  readonly resourceId: string;
  /** What `request_details` (method, URL path and body) asks for. */
  readonly change: PrivyResourceChange;
  readonly status: PrivyIntentStatus;
  readonly expiresAtMs: number;
  readonly createdAtMs: number;
  /** `action_result.status_code` once Privy ran the request (`executed` or `failed`). */
  readonly actionStatusCode?: number;
  /** `action_result.executed_at`, milliseconds since the epoch. */
  readonly executedAtMs?: number;
  /** `authorization_details`, per quorum, with who signed. Required, as for a raw-sign intent. */
  readonly approvals: readonly PrivyIntentApproval[];
}

/** A Privy intent, as a {@link CantonPrivyServerWalletAdapter} maps Privy's `IntentResponse`. */
export type PrivyIntentRecord =
  | PrivyRawSignIntentRecord
  | PrivyKeyQuorumUpdateIntentRecord
  | PrivyChangeIntentRecord
  | PrivyOtherIntentRecord;

/**
 * Privy's managed-wallet API as the server uses it: what `privyServerWallets(client, { authorizationKey })` of
 * `@fairmint/canton-privy-sdk/privy-node` returns. Pass it to `createCantonPrivyServer` as it is. A minor release may
 * change its members and records.
 */
export interface CantonPrivyServerWalletAdapter {
  /** The `canton` wallet whose external ID is exactly `externalId` (archived ones included), or null. */
  readonly findWalletByExternalId: (input: {
    readonly externalId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyServerWalletRecord | null>;
  /**
   * The `canton` wallet `walletId` (`wallets().get`), or null when Privy has none. For standalone signers
   * (`createPrivyCantonSigner({ wallet: { walletId } })`) and the Wallet Gateway driver. Optional.
   */
  readonly getWallet?: (input: {
    readonly walletId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyServerWalletRecord | null>;
  /**
   * The key quorum `keyQuorumId` (`keyQuorums.get`), or null when Privy has none. For an organization change that names
   * another key quorum as an owner (`propose({ kind: "change" })`): its members are checked against Privy's before the
   * change is judged, opened or approved. Optional.
   */
  readonly getKeyQuorum?: (input: {
    readonly keyQuorumId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyKeyQuorumRecord | null>;
  /**
   * The policy `policyId` (`policies.get`), or null when Privy has none. For an organization change of a policy or its
   * rules (who approves it) and of the wallet's owner (whom the wallet's policies belong to). Optional.
   */
  readonly getPolicy?: (input: {
    readonly policyId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyPolicyRecord | null>;
  /** Creates a Privy `canton` wallet. */
  readonly createWallet: (input: {
    readonly externalId: string;
    readonly displayName: string;
    readonly ownerAuthorizationPublicKeyDer: string;
    readonly policyIds: PrivyPolicyIds;
    readonly idempotencyKey: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyServerWalletRecord>;
  /**
   * Signs `payloadHex` with the wallet at once (`wallets().rawSign`), under the authorization key `authorizationKeyRef`
   * names.
   */
  readonly rawSign: (input: {
    readonly walletId: string;
    readonly authorizationKeyRef: string;
    /** The exact bytes to sign, hex: a 32-byte hash, a 34-byte multi-hash or a message. */
    readonly payloadHex: string;
    /** The same for every retry of one signature, so a retry after a lost answer is the same request at Privy. */
    readonly idempotencyKey: string;
    /** When Privy must stop signing (`request_expiry`), in Unix milliseconds. */
    readonly expiresAtMs: number;
    readonly signal?: AbortSignal;
  }) => Promise<{
    /** The raw 64-byte Ed25519 signature, hex, with or without `0x`; the core verifies it against the wallet's key. */
    readonly signatureHex: string;
  }>;
  /**
   * Creates a `canton` wallet owned by a key quorum (`owner_id`), for `server.organization(spec).createWallet()`.
   * Optional: without it, an organization wallet must already exist.
   */
  readonly createKeyQuorumWallet?: (input: {
    readonly externalId: string;
    readonly displayName: string;
    readonly ownerKeyQuorumId: string;
    readonly additionalSignerIds: readonly string[];
    readonly policyIds: PrivyPolicyIds;
    readonly idempotencyKey: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyServerWalletRecord>;
  /**
   * Organization approval over time (Privy intents), for `server.organization(spec).propose({ kind: "transaction" })` and the calls that
   * follow it. `createRawSignIntent` is `intents.rawSign(walletId, { params: { hash: "0x" + payloadHex },
   * request_expiry })`; Privy offers no idempotency key for intents, so the core first looks for a pending intent over
   * the same bytes, expiry and signers with `listIntentPage` (when the adapter has it) and opens one only when none is
   * listed. A second intent for the same bytes is harmless (both sign one operation, which executes once).
   */
  readonly createRawSignIntent?: (input: {
    readonly walletId: string;
    readonly payloadHex: string;
    /** The prepared operation's expiry, in Unix milliseconds: the intent's custom expiry. */
    readonly expiresAtMs: number;
    readonly idempotencyKey: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /** `intents.get(intentId)`: any intent type. */
  readonly getIntent?: (input: {
    readonly intentId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * One member's approval of an intent, exactly one of: the app's key (`authorizationKeyRef`), a member's access token
   * (`userJwt`, with `mfaToken` when the member completed MFA: Privy's `user_auth`), both through
   * `intents.authorize(intentId, { authorization_context })`; or a member's signature computed elsewhere (`signature`,
   * over {@link intentAuthorizationRequest}'s payload) through `intents._authorize(intentId, { signature, timestamp })`.
   * Tokens and signatures go to Privy only, never into an error.
   */
  readonly authorizeIntent?: (input: {
    readonly intentId: string;
    readonly authorizationKeyRef?: string;
    readonly userJwt?: string;
    readonly mfaToken?: string;
    readonly signature?: {
      readonly signature: string;
      /** When the member signed, in Unix milliseconds (Privy refuses one more than 5 minutes from its clock). */
      readonly timestamp: number;
    };
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * Verifies a member's Privy access token locally (`utils().auth().verifyAccessToken`: signature against the app's
   * verification key, issuer `privy.io`, audience the app ID, not expired) and returns the user it names (`sub`, as
   * Privy writes it). The core asks it before relaying a `{ userId, jwt }` approval, and refuses the approval unless the
   * token names that member: Privy counts whoever the token belongs to and is never told `userId`. Throws (anything)
   * for a token it does not accept; the core then refuses without quoting the token or the error. Required for
   * approvals with an access token (`privyServerWallets` has it); without it they are refused.
   */
  readonly verifyUserJwt?: (input: {
    readonly jwt: string;
    readonly signal?: AbortSignal;
  }) => Promise<{ readonly userId: string }>;
  /**
   * The exact request a member signs to approve an intent elsewhere (a browser, with Privy's
   * `generateAuthorizationSignature`): the intent's `request_details`, its ID, the app ID and its custom expiry, at
   * `timestamp`, serialized with `@privy-io/node`'s `formatRequestForAuthorizationSignature`. Returns the intent it
   * read, which the core checks against the proposal before it hands the request out.
   */
  readonly intentAuthorizationRequest?: (input: {
    readonly intentId: string;
    /** The signature's time, in Unix milliseconds. */
    readonly timestamp: number;
    readonly signal?: AbortSignal;
  }) => Promise<{
    readonly intent: PrivyIntentRecord;
    readonly request: PrivyAuthorizationRequest;
  }>;
  /** `intents.reject(intentId)` with the app secret: any intent type. */
  readonly rejectIntent?: (input: {
    readonly intentId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * A signers change of an organization wallet (`server.organization(spec).propose({ kind: "signers" })`):
   * `intents.updateKeyQuorum(keyQuorumId, { authorization_threshold, user_ids, public_keys, key_quorum_ids: [],
   * request_expiry })`, always the quorum's whole end state and never `display_name`.
   */
  readonly createKeyQuorumUpdateIntent?: (input: {
    readonly keyQuorumId: string;
    readonly threshold: number;
    readonly userIds: readonly string[];
    /** P-256 SPKI DER base64. */
    readonly authorizationPublicKeysDer: readonly string[];
    /** The intent's custom expiry, in Unix milliseconds. */
    readonly expiresAtMs: number;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * A change of an organization wallet's owner, additional signers, policy or policy rule
   * (`server.organization(spec).propose({ kind: "change" })`), as the one Privy intent `change.type` names:
   * `intents.updateWallet`, `updatePolicy`, `createPolicyRule`, `updatePolicyRule` or `deletePolicyRule`, with
   * `request_expiry`. Additional signers are sent with `override_policy_ids: []`.
   */
  readonly createChangeIntent?: (input: {
    readonly change: PrivyResourceChange;
    /** The intent's custom expiry, in Unix milliseconds. */
    readonly expiresAtMs: number;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * `intents.list({ resource_id, status, intent_type })`, every page: the intents on one resource (a wallet, a key
   * quorum or a policy). For superseding the intents opened under an organization's old signers and recovering a signers
   * change the app did not record.
   */
  readonly listIntents?: (input: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: PrivyListedIntentType;
    readonly signal?: AbortSignal;
  }) => Promise<readonly PrivyIntentRecord[]>;
  /**
   * One page of `intents.list({ resource_id, status, intent_type, sort_by: "created_at_desc", cursor })`, newest
   * first, for `server.organization(spec).listIntents()`. `next` is Privy's cursor of the following page, absent on the
   * last.
   */
  readonly listIntentPage?: (input: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: PrivyListedIntentType;
    readonly cursor?: string;
    readonly signal?: AbortSignal;
  }) => Promise<{
    readonly intents: readonly PrivyIntentRecord[];
    readonly next?: string;
  }>;
  /**
   * The app's own authorization key: a reference the adapter's other methods sign with, and its P-256 public key (SPKI
   * DER base64), which names a server wallet's owner. Server and organization wallets need it; `privyServerWallets`
   * derives it from the key it was given (a KMS key must name its `publicKeyDer`).
   */
  readonly appAuthorizationKey?: (input: {
    readonly signal?: AbortSignal;
  }) => Promise<PrivyAuthorizationKeyRef>;
  /**
   * The app's earlier authorization keys, by the references `rawSign` knows them by, while wallets move to a new key.
   * Asked only for a single-key server wallet the current key does not own: one of these may own it, and then signs for
   * it. Nothing else uses them. Absent or empty: only the current key may own a wallet.
   */
  readonly previousAuthorizationKeys?: (input: {
    readonly signal?: AbortSignal;
  }) => Promise<readonly PrivyAuthorizationKeyRef[]>;
  /**
   * The user's unarchived `canton` wallet at `address`, from Privy's listing of the user's wallets
   * (`wallets().list({ user_id, chain_type: "canton" })`), or null. For delegated wallets.
   */
  readonly findUserWallet?: (input: {
    /** Canonical (without `did:privy:`). */
    readonly userId: string;
    readonly address: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyUserWalletRecord | null>;
}

/**
 * A user's `canton` wallet as a {@link CantonPrivyServerWalletAdapter} reports it for a delegated wallet: one Privy listed
 * under the user (`wallets().list({ user_id })`). Privy's wallet names no user, so that listing, and the owner quorum
 * when Privy names one, are the ownership. The adapter refuses one whose key was exported, imported or derived, and an
 * archived one (`WALLET_OWNERSHIP_MISMATCH`); the core checks the rest exactly.
 */
export interface PrivyUserWalletRecord {
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Privy's `address`: the key's Canton fingerprint (checked exactly). */
  readonly address: string;
  /** The wallet's Ed25519 key, raw or DER base64. */
  readonly publicKeyDer: string;
  /**
   * The owner quorum when Privy names one (`owner_id`): it must be exactly that user (threshold 1, no keys, no nested
   * quorums). Absent when Privy names no owner quorum: the user's listing is then the ownership.
   */
  readonly ownerKeyQuorum?: PrivyKeyQuorumRecord;
  /** Privy's `additional_signers`, each with its `override_policy_ids` (`[]` when none). */
  readonly additionalSigners: readonly {
    readonly signerId: string;
    readonly overridePolicyIds: readonly string[];
  }[];
}

/** A wallet policy's answer: `decisionId` is the app's own ID for an allow; `reason` says why it denied. */
export type PrivyServerWalletPolicyDecision =
  | { readonly allow: true; readonly decisionId: string }
  | { readonly allow: false; readonly reason: string };

/**
 * The app's policy for a managed wallet: there is no user in the loop, so it approves every signature. It judges the
 * intent (the prepared transaction, the party topology, or the message) and must deny anything it does not recognize.
 */
export interface PrivyServerWalletPolicy {
  /** The policy's stable ID, in every signature's idempotency key. */
  readonly id: string;
  /** The Privy policy IDs the wallet must carry, exactly. */
  readonly privyPolicyIds: PrivyPolicyIds;
  /** Allows or denies one signature. A throw refuses it (`MANAGED_POLICY_INVALID`). */
  readonly authorize: (
    intent: CantonPrivySigningIntent,
    options: { readonly signal?: AbortSignal },
  ) => Promise<PrivyServerWalletPolicyDecision>;
}

/**
 * A server wallet (`server.serverWallet(spec)`): a Privy `canton` wallet the app's server signs with, owned by the app's
 * authorization key (the one `privyServerWallets(client, { authorizationKey })` was given), under the app's policy, with
 * no user in the loop. Found (or created) by the external ID the SDK derives from `resourceKey`, and checked exactly:
 * key, address, external ID, owner key, additional signers and policy set.
 */
export interface CantonPrivyManagedWalletSpec<TCaller = unknown> {
  readonly kind?: "server";
  /**
   * The app's stable key for this wallet's owner: one Privy `canton` wallet per resource key, whose external ID the SDK
   * derives from it alone (apps never derive it).
   */
  readonly resourceKey: string;
  /** Approves every signature: there is no user in the loop. */
  readonly policy: PrivyServerWalletPolicy;
  /**
   * The caller the server's policy (`policy.account`) sees for this wallet's party: the app's own job, never derived
   * from request input. Or a function of the account that returns it, called only once the wallet passed every check.
   */
  readonly auth: CantonPrivyServerWalletAuth<TCaller>;
  /** `canton:<name>`: when given, it must be the server's `networkId` (a wallet configured for another network is refused). */
  readonly networkId?: string;
  /** Privy's display name for a wallet the SDK creates. Defaults to `"Canton server wallet"`. */
  readonly displayName?: string;
  /** The wallet's additional signers (Privy key quorum IDs), exactly. Defaults to none. */
  readonly additionalSignerIds?: readonly string[];
}

/**
 * The app's policy for a delegated wallet: as a server wallet's, without Privy policy IDs (the user's wallet carries
 * its own; the app's signer is held to `signer.policyIds` instead).
 */
export type CantonPrivyDelegatedWalletPolicy = Pick<
  PrivyServerWalletPolicy,
  "id" | "authorize"
>;

/**
 * A delegated wallet (`server.serverWallet({ kind: "delegated", ... })`): the user's own Privy `canton` wallet, which the
 * user let the app's server sign with by adding the app's key quorum as its additional signer
 * (`grantCantonPrivyServerSigner` in `/browser`). Found by Privy's listing of the user's wallets and checked exactly:
 * the owner is that user, the key matches the address, the app's signer is present, and its override policy is
 * `signer.policyIds` (none when not given). Every signature is approved by `policy` first, as for a server wallet.
 */
export interface CantonPrivyDelegatedWalletSpec<TCaller = unknown> {
  readonly kind: "delegated";
  /** The Privy user who owns the wallet (with or without `did:privy:`). */
  readonly userId: string;
  /** The wallet's Privy `canton` address: its key's Canton fingerprint. */
  readonly address: string;
  /**
   * The app's key quorum the user added as the wallet's signer (Privy's `signer_id`); the app's authorization key signs
   * for it. `policyIds` is the override policy the grant set (`override_policy_ids`), exactly; when not given, a signer
   * with any override policy is refused.
   */
  readonly signer: {
    /** Privy's key quorum ID. */
    readonly keyQuorumId: string;
    /** The override policy the grant set, exactly; none when left out. */
    readonly policyIds?: readonly string[];
  };
  /** Approves every signature: the user is not asked. */
  readonly policy: CantonPrivyDelegatedWalletPolicy;
  /** As for {@link CantonPrivyManagedWalletSpec.auth}. */
  readonly auth: CantonPrivyServerWalletAuth<TCaller>;
  /** As for {@link CantonPrivyManagedWalletSpec.networkId}. */
  readonly networkId?: string;
}

/** What `server.serverWallet(spec)` takes: a server wallet, or a user's wallet delegated to the server. */
export type CantonPrivyServerWalletSpec<TCaller = unknown> =
  | CantonPrivyManagedWalletSpec<TCaller>
  | CantonPrivyDelegatedWalletSpec<TCaller>;

/**
 * An organization's wallet (`server.organization({ wallet })`): a server wallet owned by a Privy key quorum, checked
 * against it exactly (quorum ID, threshold, user and key members). The app's authorization key approves as one member
 * when its public key is among `keyQuorum.authorizationPublicKeysDer`, and never otherwise.
 */
export interface CantonPrivyOrganizationWalletSpec {
  /**
   * The app's stable key for the organization: one Privy `canton` wallet per key, whose external ID the SDK derives.
   */
  readonly resourceKey: string;
  /** Approves every signature before its Privy intent is opened. */
  readonly policy: PrivyServerWalletPolicy;
  /** The organization's signers as the app declares them now; Privy's quorum must match exactly. */
  readonly keyQuorum: PrivyKeyQuorumOwner;
  /** As for {@link CantonPrivyManagedWalletSpec.networkId}. */
  readonly networkId?: string;
  /** As for {@link CantonPrivyManagedWalletSpec.displayName}. */
  readonly displayName?: string;
  /** The wallet's additional signers (Privy key quorum IDs), exactly. Defaults to none. */
  readonly additionalSignerIds?: readonly string[];
}

/**
 * A managed wallet as the core's functions take it, with the Privy adapter it uses (the server's `privy` option).
 * Internal: the facades build it from a spec.
 */
export interface ManagedWalletConfig {
  readonly kind: "server";
  readonly resourceKey: string;
  readonly displayName: string;
  /**
   * The app's authorization key. Absent: the adapter's `appAuthorizationKey()` (the key `privyServerWallets` was given),
   * read once per call.
   */
  readonly authorizationKey?: PrivyAuthorizationKeyRef;
  readonly policy: PrivyServerWalletPolicy;
  readonly keyQuorum?: PrivyKeyQuorumOwner;
  readonly additionalSignerIds?: readonly string[];
  readonly privy: CantonPrivyServerWalletAdapter;
}

/** A {@link ManagedWalletConfig} with its authorization key configured, not read from the adapter. Internal. */
export interface ServerWalletConfig extends ManagedWalletConfig {
  readonly authorizationKey: PrivyAuthorizationKeyRef;
}

/**
 * The backend `auth` a managed provider passes for its party, or a function of the account that returns it. The
 * function is called only after the managed wallet passed every check, so it may carry the key that was checked
 * against Privy. Never derive it from request input.
 */
export type CantonPrivyServerWalletAuth<TAuth> =
  TAuth | ((account: Cip103Account) => TAuth);

export interface ManagedSpec {
  readonly resourceKey: string;
  readonly displayName: string;
  readonly authorizationKey?: PrivyAuthorizationKeyRef;
  readonly privy: CantonPrivyServerWalletAdapter;
  readonly policy: PrivyServerWalletPolicy;
  readonly policyId: string;
  readonly policyIds: PrivyPolicyIds;
  readonly keyQuorum?: PrivyKeyQuorumOwner;
  readonly additionalSignerIds: readonly string[];
}
